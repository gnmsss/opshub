package backup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/agent/control"
	"opshub/internal/common/tunnel"
	"opshub/internal/server/hub"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

const publicationFixtureTLSName = "pg-publication.example.test"
const publicationFixtureDB = "opshub_fixture_src"
const publicationFixtureRole = "opshub_fixture_dump"

var publicationFixtureArchive = regexp.MustCompile(`^OPSHUB_ARCHIVE=opshub-postgres-[0-9a-f]{32}\.sql\.gz$`)

type publicationFixtureExec struct {
	agentv1.UnimplementedAgentControlServiceServer
	delegate       *control.Service // nil for transport-only checks
	port           int
	dir, password  string
	calls, guarded atomic.Int32
}

func (f *publicationFixtureExec) Exec(r *agentv1.ExecRequest, stream agentv1.AgentControlService_ExecServer) error {
	f.calls.Add(1)
	env := r.GetEnv()
	if f.calls.Load() != 1 || r.GetDir() != "/" || r.GetTimeoutSeconds() != 6*3600 ||
		!slices.Equal(r.GetArgv(), []string{"/bin/sh", "-c", publishPostgresArchive}) ||
		!bytes.Equal(r.GetStdin(), []byte(f.password+"\n")) || len(env) != 5 ||
		!slices.Equal(env[:4], []string{
			"OPSHUB_DBUSER=" + publicationFixtureRole,
			"OPSHUB_DBPORT=" + strconv.Itoa(f.port),
			"OPSHUB_DB=" + publicationFixtureDB,
			"OPSHUB_BACKUP_DIR=" + f.dir,
		}) || !publicationFixtureArchive.MatchString(env[4]) {
		return status.Error(codes.PermissionDenied, "not the exact synthetic publishing operation")
	}
	f.guarded.Add(1)
	if f.delegate == nil {
		return status.Error(codes.FailedPrecondition, "transport-only fixture never starts a process")
	}
	return f.delegate.Exec(r, stream)
}

func publicationFixtureTLS(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("fixture key generation")
	}
	now := time.Now()
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: publicationFixtureTLSName},
		DNSNames: []string{publicationFixtureTLSName}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(5 * time.Minute),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, c, c, pub, key)
	if err != nil {
		t.Fatal("fixture cert")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal("fixture root")
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}},
		&tls.Config{MinVersion: tls.VersionTLS13, ServerName: publicationFixtureTLSName, RootCAs: roots}
}

// Use the real Hub Register/Connect/Tunnel RPCs over in-memory TLS and the
// production tunnel adapter. No ordinary server/Agent listeners or collectors
// run. A deliberately narrowed control server permits only the fixed test Exec.
func newPublicationWire(t *testing.T, ctx context.Context, tlsOn bool, target *publicationFixtureExec) (*Manager, Spec, store.DBInstance, store.Storage) {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s, err := store.Open(filepath.Join(t.TempDir(), "fixture.sqlite"))
	if err != nil {
		t.Fatal("fixture store")
	}
	t.Cleanup(func() { _ = s.Close() })
	h := hub.New(s, log)
	root, clientTLS := publicationFixtureTLS(t)
	opts := []grpc.ServerOption{}
	var clientCreds credentials.TransportCredentials = insecure.NewCredentials()
	if tlsOn {
		opts = append(opts, grpc.Creds(credentials.NewTLS(root)))
		clientCreds = credentials.NewTLS(clientTLS)
	}
	l := bufconn.Listen(256 << 10)
	grpcHub := grpc.NewServer(opts...)
	agentv1.RegisterAgentServiceServer(grpcHub, h)
	hubDone := make(chan struct{})
	go func() { defer close(hubDone); _ = grpcHub.Serve(l) }()
	t.Cleanup(func() { grpcHub.Stop(); _ = l.Close(); <-hubDone })
	dial := func(creds credentials.TransportCredentials) *grpc.ClientConn {
		t.Helper()
		cc, err := grpc.NewClient("passthrough:///"+publicationFixtureTLSName,
			grpc.WithTransportCredentials(creds), grpc.WithContextDialer(func(c context.Context, _ string) (net.Conn, error) { return l.DialContext(c) }),
			grpc.WithDisableRetry())
		if err != nil {
			t.Fatal("fixture dial setup")
		}
		t.Cleanup(func() { _ = cc.Close() })
		return cc
	}
	api := agentv1.NewAgentServiceClient(dial(clientCreds))
	if tlsOn {
		check, cancel := context.WithTimeout(ctx, 2*time.Second)
		unknownRoot := clientTLS.Clone()
		unknownRoot.RootCAs = x509.NewCertPool()
		_, err := agentv1.NewAgentServiceClient(dial(credentials.NewTLS(unknownRoot))).Register(check, &agentv1.RegisterRequest{Token: "invalid-fixture-token"})
		cancel()
		if status.Code(err) != codes.Unavailable {
			t.Fatal("untrusted TLS got as far as application authentication")
		}
	}
	u, err := s.CreateUser(ctx, "publication-fixture", "not-a-login")
	if err != nil {
		t.Fatal("fixture identity")
	}
	token, _, err := s.CreateEnrollToken(ctx, u.ID, time.Minute)
	if err != nil {
		t.Fatal("fixture enrollment token")
	}
	registered, err := api.Register(ctx, &agentv1.RegisterRequest{Token: token, Host: &agentv1.HostInfo{Hostname: "synthetic-publication"}})
	if err != nil || registered.GetAgentId() == "" || registered.GetSecret() == "" {
		t.Fatal("registered fixture not authenticated")
	}
	connect := func(c context.Context) error {
		stream, err := api.Connect(c)
		if err != nil {
			return err
		}
		if err := stream.Send(&agentv1.ConnectRequest{Payload: &agentv1.ConnectRequest_Hello{Hello: &agentv1.Hello{Host: &agentv1.HostInfo{Hostname: "synthetic-publication"}}}}); err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		got, err := stream.Recv()
		if err == nil && got.GetWelcome().GetServerId() != registered.GetAgentId() {
			return errors.New("fixture identity mismatch")
		}
		return err
	}
	wrong, cancelWrong := context.WithCancel(metadata.AppendToOutgoingContext(ctx, "x-agent-id", registered.GetAgentId(), "x-agent-secret", "incorrect-fixture-secret"))
	err = connect(wrong)
	cancelWrong()
	if status.Code(err) != codes.Unauthenticated {
		t.Fatal("wrong registered secret did not fail")
	}
	session, cancel := context.WithCancel(metadata.AppendToOutgoingContext(ctx, "x-agent-id", registered.GetAgentId(), "x-agent-secret", registered.GetSecret()))
	t.Cleanup(cancel)
	if err := connect(session); err != nil {
		t.Fatal("registered fixture did not connect")
	}
	stream, err := api.Tunnel(session)
	if err != nil {
		t.Fatal("reverse fixture tunnel")
	}
	wire := tunnel.New(tunnel.FromClient(stream), cancel)
	listener := tunnel.NewListener(wire)
	grpcAgent := grpc.NewServer()
	agentv1.RegisterAgentControlServiceServer(grpcAgent, target)
	agentDone := make(chan struct{})
	go func() { defer close(agentDone); _ = grpcAgent.Serve(listener) }()
	t.Cleanup(func() { cancel(); grpcAgent.Stop(); _ = listener.Close(); <-agentDone })
	for {
		if _, err := h.Control(registered.GetAgentId()); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("fixture control tunnel did not attach")
		case <-time.After(5 * time.Millisecond):
		}
	}
	if _, _, err := h.VerifiedPublicationControl(registered.GetAgentId()); (err == nil) != tlsOn {
		t.Fatal("authenticated transport type was not respected")
	}
	box, err := secret.New(bytes.Repeat([]byte{87}, 32))
	if err != nil {
		t.Fatal("fixture credential encryption")
	}
	inst := store.DBInstance{ServerID: registered.GetAgentId(), Name: "synthetic-database", Type: "postgres", Mode: "host", Host: "127.0.0.1", Port: target.port,
		Username: publicationFixtureRole, Password: box.Encrypt(target.password)}
	if err := s.SaveDBInstance(ctx, &inst); err != nil {
		t.Fatal("fixture database registration", err)
	}
	dest := store.Storage{Name: "synthetic-backup", Type: "server", Config: store.StorageConfig{Dir: target.dir}}
	if err := s.SaveStorage(ctx, &dest); err != nil {
		t.Fatal("fixture storage")
	}
	spec := Spec{ServerID: inst.ServerID, Kind: "postgres", Source: store.BackupSource{InstanceID: inst.ID, Database: publicationFixtureDB}, StorageID: dest.ID}
	return NewManager(s, h, box, log), spec, inst, dest
}

func TestPostgresPublicationAuthenticatedTransportOnly(t *testing.T) {
	for _, tc := range []struct {
		name  string
		tls   bool
		calls int32
	}{{"verified_tls", true, 1}, {"authenticated_plaintext", false, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			target := &publicationFixtureExec{port: 42741, dir: t.TempDir(), password: "transport-only-fixture"}
			m, spec, inst, dest := newPublicationWire(t, ctx, tc.tls, target)
			id, err := m.publishPostgresWithEvidence(ctx, spec)
			if err == nil || id <= 0 || target.calls.Load() != tc.calls || target.guarded.Load() != tc.calls {
				t.Fatal("actual controller-to-Agent transport boundary was not observed")
			}
			row, err := m.store.GetRecord(ctx, id)
			if err != nil || row == nil || row.Status != "failed" || row.Size != 0 || row.Location != "" {
				t.Fatal("unconfirmed attempt appeared published")
			}
			check := store.PostgresPublicationTarget{RecordID: id, ServerID: spec.ServerID, InstanceID: inst.ID, StorageID: dest.ID, Database: publicationFixtureDB}
			if err := m.preflightPostgresArchive(ctx, check, bytes.NewReader(nil)); err == nil {
				t.Fatal("unconfirmed attempt passed preflight")
			}
		})
	}
}
