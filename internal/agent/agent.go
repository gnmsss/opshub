// Package agent implements opshub-agent: registration with the server and
// the long-lived connection over which the server manages this host.
package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/agent/control"
	"opshub/internal/agent/sysinfo"
	"opshub/internal/common/tunnel"
	"opshub/internal/platform/mtls"
)

// Config is persisted after registration (mode 0600, contains credentials).
type Config struct {
	Server          string `json:"server"`
	AgentID         string `json:"agent_id"`
	Secret          string `json:"secret,omitempty"`
	CACertPEM       string `json:"ca_cert_pem,omitempty"`
	ClientCertPEM   string `json:"client_cert_pem,omitempty"`
	ClientKeyPEM    string `json:"client_key_pem,omitempty"`
	CertNotAfter    int64  `json:"cert_not_after,omitempty"`
	CertFingerprint string `json:"cert_fingerprint,omitempty"`
	ConfigPath      string `json:"-"`
}

// HasMTLS reports whether this config carries an mTLS client certificate bundle.
func (c *Config) HasMTLS() bool {
	return c != nil && c.ClientCertPEM != "" && c.ClientKeyPEM != "" && c.CACertPEM != ""
}

func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := &Config{}
	if err := json.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if c.Server == "" || c.AgentID == "" || (c.Secret == "" && !c.HasMTLS()) {
		return nil, fmt.Errorf("%s is incomplete", path)
	}
	c.ConfigPath = path
	return c, nil
}

func (c *Config) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	c.ConfigPath = path
	return os.Rename(tmp, path)
}

// DialOptions customizes TLS trust roots and runtime paths for the agent.
type DialOptions struct {
	RootCAs          *x509.CertPool
	ServerName       string
	TrashDir         string
	DisableIMDSProbe bool
}

// dial connects to the server URL (http:// = plaintext h2c, https:// = TLS/mTLS).
func dial(server string, cfg *Config, opts *DialOptions) (*grpc.ClientConn, error) {
	u, err := url.Parse(server)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid server URL %q", server)
	}
	target := u.Host
	if u.Port() == "" {
		if u.Scheme == "https" {
			target += ":443"
		} else {
			target += ":80"
		}
	}
	var creds credentials.TransportCredentials
	switch u.Scheme {
	case "https":
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if opts != nil && opts.ServerName != "" {
			tlsCfg.ServerName = opts.ServerName
		} else if h := u.Hostname(); h != "" {
			tlsCfg.ServerName = h
		}
		if opts != nil && opts.RootCAs != nil {
			tlsCfg.RootCAs = opts.RootCAs
		} else if cfg != nil && cfg.CACertPEM != "" {
			pool, err := x509.SystemCertPool()
			if err != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			pool.AppendCertsFromPEM([]byte(cfg.CACertPEM))
			tlsCfg.RootCAs = pool
		}
		if cfg != nil && cfg.ClientCertPEM != "" && cfg.ClientKeyPEM != "" {
			cert, err := tls.X509KeyPair([]byte(cfg.ClientCertPEM), []byte(cfg.ClientKeyPEM))
			if err != nil {
				return nil, fmt.Errorf("load agent mTLS keypair: %w", err)
			}
			tlsCfg.Certificates = []tls.Certificate{cert}
			tlsCfg.MinVersion = tls.VersionTLS13
		}
		creds = credentials.NewTLS(tlsCfg)
	case "http":
		creds = insecure.NewCredentials()
	default:
		return nil, fmt.Errorf("server URL must start with http:// or https://")
	}
	return grpc.NewClient(target,
		grpc.WithTransportCredentials(creds),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 30 * time.Second, Timeout: 10 * time.Second}),
	)
}

// Register exchanges an enrollment token for agent credentials (mTLS cert bundle
// when the server's built-in CA is active, or legacy secret in plaintext dev mode).
func Register(ctx context.Context, server, token string) (*Config, error) {
	return RegisterWithOptions(ctx, server, token, nil)
}

// RegisterWithOptions registers an agent with optional TLS trust roots.
func RegisterWithOptions(ctx context.Context, server, token string, opts *DialOptions) (*Config, error) {
	cc, err := dial(server, nil, opts)
	if err != nil {
		return nil, err
	}
	defer cc.Close()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	var csrPEM, keyPEM []byte
	if u, parseErr := url.Parse(server); parseErr == nil && u.Scheme == "https" {
		csrPEM, keyPEM, err = mtls.GenerateAgentCSR("bootstrap")
		if err != nil {
			return nil, fmt.Errorf("generate agent CSR: %w", err)
		}
	}

	resp, err := agentv1.NewAgentServiceClient(cc).Register(ctx, &agentv1.RegisterRequest{
		Token:  token,
		Host:   sysinfo.Host(ctx),
		CsrPem: csrPEM,
	})
	if err != nil {
		return nil, err
	}
	cfg := &Config{
		Server:  server,
		AgentID: resp.GetAgentId(),
		Secret:  resp.GetSecret(),
	}
	if len(resp.GetClientCertPem()) > 0 {
		cfg.CACertPEM = string(resp.GetCaCertPem())
		cfg.ClientCertPEM = string(resp.GetClientCertPem())
		cfg.ClientKeyPEM = string(keyPEM)
		cfg.CertNotAfter = resp.GetCertNotAfter()
		cfg.CertFingerprint = resp.GetCertFingerprint()
	}
	return cfg, nil
}

type Agent struct {
	cfgMu     sync.RWMutex
	cfg       *Config
	opts      *DialOptions
	log       *slog.Logger
	control   *control.Service
	addresses atomic.Pointer[sysinfo.AddressObservation]
}

func New(cfg *Config, log *slog.Logger) *Agent {
	return &Agent{cfg: cfg, log: log, control: control.New(log)}
}

// NewWithOptions creates an Agent with custom TLS dial options (e.g. custom CA root) and paths.
func NewWithOptions(cfg *Config, opts *DialOptions, log *slog.Logger) *Agent {
	ctrl := control.New(log)
	if opts != nil && opts.TrashDir != "" {
		ctrl.SetTrashDir(opts.TrashDir)
	}
	return &Agent{cfg: cfg, opts: opts, log: log, control: ctrl}
}

// SetTrashDir overrides the recycle-bin storage root on the agent's control service.
func (a *Agent) SetTrashDir(dir string) {
	if a != nil && a.control != nil {
		a.control.SetTrashDir(dir)
	}
}

func (a *Agent) configSnapshot() Config {
	a.cfgMu.RLock()
	c := *a.cfg
	a.cfgMu.RUnlock()
	return c
}

// RotateCertificate requests a freshly signed Ed25519 client certificate from
// the server, atomically updates the in-memory config (clearing any legacy
// secret), and persists the updated config if ConfigPath is set.
func (a *Agent) RotateCertificate(ctx context.Context, client agentv1.AgentServiceClient) error {
	cfg := a.configSnapshot()
	csrPEM, keyPEM, err := mtls.GenerateAgentCSR(cfg.AgentID)
	if err != nil {
		return err
	}
	rpcCtx := ctx
	if cfg.Secret != "" {
		rpcCtx = metadata.AppendToOutgoingContext(rpcCtx, "x-agent-id", cfg.AgentID, "x-agent-secret", cfg.Secret)
	}
	resp, err := client.RotateCertificate(rpcCtx, &agentv1.RotateCertificateRequest{
		CsrPem:             csrPEM,
		CurrentFingerprint: cfg.CertFingerprint,
	})
	if err != nil {
		return err
	}
	a.cfgMu.Lock()
	a.cfg.CACertPEM = string(resp.GetCaCertPem())
	a.cfg.ClientCertPEM = string(resp.GetClientCertPem())
	a.cfg.ClientKeyPEM = string(keyPEM)
	a.cfg.CertNotAfter = resp.GetCertNotAfter()
	a.cfg.CertFingerprint = resp.GetCertFingerprint()
	a.cfg.Secret = ""
	savePath := a.cfg.ConfigPath
	updated := *a.cfg
	a.cfgMu.Unlock()
	if savePath != "" {
		return updated.Save(savePath)
	}
	return nil
}

// Run keeps the agent connected until ctx is cancelled, reconnecting with
// exponential backoff.
func (a *Agent) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go sysinfo.WatchHostAddresses(ctx, a.opts != nil && a.opts.DisableIMDSProbe, a.addresses.Store)
	backoff := time.Second
	for {
		cfg := a.configSnapshot()
		cc, err := dial(cfg.Server, &cfg, a.opts)
		if err != nil {
			return err
		}
		client := agentv1.NewAgentServiceClient(cc)

		start := time.Now()
		err = a.session(ctx, client)
		_ = cc.Close()
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, errCertRotated) {
			a.log.Info("agent certificate rotated; reconnecting with new mTLS certificate")
			backoff = time.Second
			continue
		}
		if status.Code(err) == codes.Unauthenticated {
			a.log.Error("server rejected credentials (was this server removed from OpsHub?)", "err", err)
		} else {
			a.log.Warn("disconnected from server", "err", err)
		}
		if time.Since(start) > time.Minute {
			backoff = time.Second // was a healthy session; reconnect quickly
		}
		a.log.Info("reconnecting", "in", backoff)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, time.Minute)
	}
}

var errCertRotated = errors.New("agent certificate rotated")

func (a *Agent) session(ctx context.Context, client agentv1.AgentServiceClient) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cfg := a.configSnapshot()
	if cfg.Secret != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "x-agent-id", cfg.AgentID, "x-agent-secret", cfg.Secret)
	}

	stream, err := client.Connect(ctx)
	if err != nil {
		return err
	}
	host := sysinfo.Host(ctx)
	sentAddresses := a.addresses.Load()
	if host.PublicIp == "" && sentAddresses != nil && sentAddresses.Source == "imds" {
		host.PublicIp, host.PublicIpSource = sentAddresses.Public, sentAddresses.Source
	}
	if err := stream.Send(&agentv1.ConnectRequest{Payload: &agentv1.ConnectRequest_Hello{
		Hello: &agentv1.Hello{Host: host},
	}}); err != nil {
		return err
	}
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	welcome := first.GetWelcome()
	if welcome == nil {
		return errors.New("expected welcome from server")
	}
	interval := time.Duration(welcome.GetHeartbeatIntervalSeconds()) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}
	a.log.Info("connected to server", "server", cfg.Server, "id", welcome.GetServerId(), "heartbeat", interval)

	tunnelErr := make(chan error, 1)
	go func() {
		err := a.serveTunnel(ctx, client)
		if status.Code(err) == codes.Unimplemented {
			// Older server without the tunnel: stay connected for monitoring.
			a.log.Warn("server does not support remote control (terminal/files); upgrade opshub-server")
			return
		}
		tunnelErr <- err
	}()

	rotateCh := make(chan struct{}, 1)
	recvErr := make(chan error, 1)
	go func() {
		for {
			msg, err := stream.Recv()
			if err != nil {
				recvErr <- err
				return
			}
			if a.handle(ctx, client, msg) {
				select {
				case rotateCh <- struct{}{}:
				default:
				}
			}
		}
	}()

	collector := sysinfo.NewCollector(ctx)
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		var update *agentv1.HostInfo
		if current := a.addresses.Load(); current != nil && current != sentAddresses {
			update = proto.CloneOf(host)
			current.SetHost(update)
			sentAddresses = current
		}
		hb := &agentv1.ConnectRequest{Payload: &agentv1.ConnectRequest_Heartbeat{Heartbeat: &agentv1.Heartbeat{
			Metrics:   collector.Collect(ctx),
			Timestamp: sysinfo.Now(),
			Host:      update,
		}}}
		if err := stream.Send(hb); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-rotateCh:
			return errCertRotated
		case err := <-recvErr:
			return err
		case err := <-tunnelErr:
			return fmt.Errorf("tunnel: %w", err)
		case <-tick.C:
		}
	}
}

// serveTunnel opens the reverse tunnel and serves AgentControlService on it
// until ctx is cancelled or the tunnel breaks.
func (a *Agent) serveTunnel(parent context.Context, client agentv1.AgentServiceClient) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	stream, err := client.Tunnel(ctx) // ctx carries the agent credentials
	if err != nil {
		return err
	}
	conn := tunnel.New(tunnel.FromClient(stream), cancel)
	lis := tunnel.NewListener(conn)
	srv := grpc.NewServer()
	agentv1.RegisterAgentControlServiceServer(srv, a.control)
	go func() { _ = srv.Serve(lis) }()

	select {
	case <-ctx.Done():
	case <-conn.Done():
	}
	srv.Stop()
	conn.Close()
	// Check the parent: closing conn cancels our own ctx.
	if parent.Err() != nil {
		return parent.Err()
	}
	if err := conn.Err(); err != nil {
		return err
	}
	return errors.New("closed by server")
}

func (a *Agent) handle(ctx context.Context, client agentv1.AgentServiceClient, msg *agentv1.ConnectResponse) bool {
	switch p := msg.GetPayload().(type) {
	case *agentv1.ConnectResponse_RotateCert:
		a.log.Info("received certificate rotation notice", "reason", p.RotateCert.GetReason())
		if err := a.RotateCertificate(ctx, client); err != nil {
			a.log.Error("certificate rotation failed", "err", err)
			return false
		}
		return true
	default:
		a.log.Debug("ignoring server message", "type", fmt.Sprintf("%T", msg.GetPayload()))
		return false
	}
}
