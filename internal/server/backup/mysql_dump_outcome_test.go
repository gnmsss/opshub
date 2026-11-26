package backup

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/store"
)

type mysqlDumpWireFixture struct {
	agentv1.UnimplementedAgentControlServiceServer
	frames                       []*agentv1.ExecResponse
	trailer                      codes.Code
	publicationFrames            []*agentv1.ExecResponse
	publicationTrailer           codes.Code
	dumpCalls, mkdirs, publishes atomic.Int32
	cleanup, unexpectedCleanup   atomic.Int32
}

func (f *mysqlDumpWireFixture) Exec(req *agentv1.ExecRequest, stream agentv1.AgentControlService_ExecServer) error {
	argv := req.GetArgv()
	if len(argv) != 3 || len(req.GetStdin()) != 0 || req.GetDir() != "/" {
		return status.Error(codes.PermissionDenied, "unexpected synthetic call")
	}
	if argv[0] == "mkdir" && argv[1] == "-p" && strings.HasPrefix(argv[2], "/synthetic/original/") {
		f.mkdirs.Add(1)
		return stream.Send(artifactExecReply(0, "").frames[0])
	}
	if slices.Equal(argv, []string{"sh", "-c", publishServerBackup}) && slices.Contains(req.GetEnv(), "OPSHUB_BACKUP_SIZE=42") {
		if req.GetTimeoutSeconds() != 3600 || len(req.GetEnv()) != 4 {
			return status.Error(codes.PermissionDenied, "unexpected publication envelope")
		}
		f.publishes.Add(1)
		for _, frame := range f.publicationFrames {
			if err := stream.Send(frame); err != nil {
				return err
			}
		}
		return status.Error(f.publicationTrailer, "private synthetic publication trailer")
	}
	expectedDump := fmt.Sprintf(dumpScript, `"$(command -v mariadb-dump || command -v mysqldump || echo mysqldump)" -u"$OPSHUB_DBUSER" -h "$OPSHUB_DBHOST" -P "$OPSHUB_DBPORT" --protocol=TCP --single-transaction --routines --triggers --events --databases "$OPSHUB_DB"`)
	if !slices.Equal(argv, []string{"sh", "-c", expectedDump}) || req.GetTimeoutSeconds() != 21600 ||
		!slices.Contains(req.GetEnv(), "OPSHUB_DB=fixture_db") || !slices.Contains(req.GetEnv(), "OPSHUB_OKRC=0") {
		return status.Error(codes.PermissionDenied, "unexpected synthetic call")
	}
	f.dumpCalls.Add(1)
	for _, frame := range f.frames {
		if err := stream.Send(frame); err != nil {
			return err
		}
	}
	return status.Error(f.trailer, "private synthetic trailer detail")
}

func (f *mysqlDumpWireFixture) Remove(_ context.Context, r *agentv1.RemoveRequest) (*agentv1.RemoveResponse, error) {
	if len(r.GetPaths()) != 1 || !strings.HasPrefix(r.GetPaths()[0], "/tmp/opshub-backup-r") {
		f.unexpectedCleanup.Add(1)
		return nil, status.Error(codes.PermissionDenied, "unexpected synthetic cleanup")
	}
	f.cleanup.Add(1)
	return &agentv1.RemoveResponse{}, nil
}

func newMySQLDumpWireFixture(t *testing.T, f *mysqlDumpWireFixture) agentv1.AgentControlServiceClient {
	t.Helper()
	l := bufconn.Listen(64 << 10)
	s := grpc.NewServer()
	agentv1.RegisterAgentControlServiceServer(s, f)
	done := make(chan struct{})
	go func() { defer close(done); _ = s.Serve(l) }()
	t.Cleanup(func() { s.Stop(); _ = l.Close(); <-done })
	c, err := grpc.NewClient("passthrough:///synthetic-dump",
		grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithDisableRetry(),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return l.DialContext(ctx) }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return agentv1.NewAgentControlServiceClient(c)
}

func TestMySQLDumpReceiptGuardsPublicationAndRecord(t *testing.T) {
	stdout := func(s string) *agentv1.ExecResponse {
		return &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_Stdout{Stdout: []byte(s)}}
	}
	stderr := func(s string) *agentv1.ExecResponse {
		return &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_Stderr{Stderr: []byte(s)}}
	}
	exit := func(code int32) *agentv1.ExecResponse {
		return &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_ExitCode{ExitCode: code}}
	}
	type wireReply struct {
		frames  []*agentv1.ExecResponse
		trailer codes.Code
	}
	type scenario struct {
		name    string
		dump    wireReply
		publish wireReply
		want    error
	}
	cleanPublish := wireReply{[]*agentv1.ExecResponse{stdout("opshub_backup_"), stdout("published\n"), exit(0)}, codes.OK}
	cleanDump := wireReply{[]*agentv1.ExecResponse{stdout("42\n"), exit(0)}, codes.OK}
	cases := []scenario{
		{"clean fragmented receipts", wireReply{[]*agentv1.ExecResponse{stdout("   4"), stdout("2\n"), exit(0)}, codes.OK}, cleanPublish, nil},
	}
	for _, tc := range []struct {
		name    string
		frames  []*agentv1.ExecResponse
		trailer codes.Code
		want    error
	}{
		{"nonzero and private diagnostic", []*agentv1.ExecResponse{stderr("private synthetic detail"), exit(2)}, codes.OK, errMySQLDumpFailed},
		{"lost grpc completion even after zero", []*agentv1.ExecResponse{stdout("42\n"), exit(0)}, codes.Unavailable, errMySQLDumpUnconfirmed},
		{"eof without exit", []*agentv1.ExecResponse{stdout("42\n")}, codes.OK, errMySQLDumpUnconfirmed},
		{"unexpected stderr with zero", []*agentv1.ExecResponse{stderr("private synthetic detail"), stdout("42\n"), exit(0)}, codes.OK, errMySQLDumpUnconfirmed},
		{"exit then competing exit", []*agentv1.ExecResponse{stdout("42\n"), exit(0), exit(1)}, codes.OK, errMySQLDumpUnconfirmed},
		{"exit then stdout", []*agentv1.ExecResponse{stdout("42\n"), exit(0), stdout("43\n")}, codes.OK, errMySQLDumpUnconfirmed},
		{"overlong count across frames", []*agentv1.ExecResponse{stdout(strings.Repeat(" ", 60)), stdout("     42\n"), exit(0)}, codes.OK, errMySQLDumpUnconfirmed},
		{"overlong diagnostic", []*agentv1.ExecResponse{stderr(strings.Repeat("X", 4097)), exit(1)}, codes.OK, errMySQLDumpUnconfirmed},
		{"two lines", []*agentv1.ExecResponse{stdout("42\n43\n"), exit(0)}, codes.OK, errMySQLDumpUnconfirmed},
		{"missing count newline", []*agentv1.ExecResponse{stdout("42"), exit(0)}, codes.OK, errMySQLDumpUnconfirmed},
		{"int64 overflow", []*agentv1.ExecResponse{stdout("9223372036854775808\n"), exit(0)}, codes.OK, errMySQLDumpUnconfirmed},
		{"zero size", []*agentv1.ExecResponse{stdout("0\n"), exit(0)}, codes.OK, errMySQLDumpUnconfirmed},
	} {
		cases = append(cases, scenario{"dump/" + tc.name, wireReply{tc.frames, tc.trailer}, wireReply{}, tc.want})
	}
	for _, tc := range []struct {
		name    string
		frames  []*agentv1.ExecResponse
		trailer codes.Code
	}{
		{"marker and zero but failed trailer", artifactExecReply(0, backupPublishedMarker+"\n").frames, codes.Unavailable},
		{"marker without exit", []*agentv1.ExecResponse{stdout(backupPublishedMarker + "\n")}, codes.OK},
		{"marker then two exits", []*agentv1.ExecResponse{stdout(backupPublishedMarker + "\n"), exit(0), exit(1)}, codes.OK},
		{"marker then late stdout", []*agentv1.ExecResponse{stdout(backupPublishedMarker + "\n"), exit(0), stdout("private late frame")}, codes.OK},
		{"marker and nonzero", artifactExecReply(1, backupPublishedMarker+"\n").frames, codes.OK},
		{"missing marker", artifactExecReply(0, "").frames, codes.OK},
		{"invalid marker", artifactExecReply(0, backupPublishedMarker+"\n\n").frames, codes.OK},
		{"oversized marker", artifactExecReply(0, strings.Repeat("X", 65)).frames, codes.OK},
		{"stderr preceding marker", []*agentv1.ExecResponse{stderr("private publication diagnostic"), stdout(backupPublishedMarker + "\n"), exit(0)}, codes.OK},
	} {
		cases = append(cases, scenario{"publication/" + tc.name, cleanDump, wireReply{tc.frames, tc.trailer}, errMySQLPublishUnconfirmed})
	}
	cases = append(cases, scenario{"startup recovery after lost publication completion", cleanDump,
		wireReply{artifactExecReply(0, backupPublishedMarker+"\n").frames, codes.Unavailable},
		errMySQLPublishUnconfirmed})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			m, spec, _, _ := newDatabasePlanFixture(t, "mysql", 3306)
			job := store.BackupJob{Name: "synthetic", ServerID: spec.ServerID, Kind: spec.Kind, Source: spec.Source,
				StorageID: spec.StorageID, Schedule: store.Schedule{Kind: "daily"}, Keep: 1}
			if err := m.store.SaveJob(ctx, &job); err != nil {
				t.Fatal(err)
			}
			spec.JobID = &job.ID
			plan, err := m.prepareBackupPlan(ctx, spec)
			if err != nil {
				t.Fatal(err)
			}
			newRecord := func(status string, started int64) store.BackupRecord {
				t.Helper()
				r := store.BackupRecord{JobID: spec.JobID, ServerID: spec.ServerID, Kind: spec.Kind, Source: spec.Source,
					StorageID: spec.StorageID, Status: status, StartedAt: started, Label: "synthetic"}
				if err := m.store.SaveRecord(ctx, &r); err != nil {
					t.Fatal(err)
				}
				return r
			}
			// More than the retained 10 failures, to prove a failed and
			// unconfirmed dump cannot trigger historical pruning.
			old := newRecord("failed", 1)
			for i := int64(2); i <= 11; i++ {
				newRecord("failed", i)
			}
			rec := newRecord("running", 12)
			f := &mysqlDumpWireFixture{frames: tc.dump.frames, trailer: tc.dump.trailer,
				publicationFrames: tc.publish.frames, publicationTrailer: tc.publish.trailer}
			ctrl := newMySQLDumpWireFixture(t, f)
			err = m.executeBackupWithControl(ctx, plan, &rec, func(id string) (agentv1.AgentControlServiceClient, error) {
				if id != spec.ServerID {
					t.Fatal("wrong selected synthetic control")
				}
				return ctrl, nil
			})
			if err != tc.want || f.dumpCalls.Load() != 1 || f.cleanup.Load() != 1 || f.unexpectedCleanup.Load() != 0 {
				t.Fatalf("unexpected dump outcome or retry: %v, dump=%d cleanup=%d", err, f.dumpCalls.Load(), f.cleanup.Load())
			}
			wantRecordedError := ""
			if tc.want != nil {
				wantRecordedError = tc.want.Error()
			}
			if tc.name == "startup recovery after lost publication completion" {
				// Model stopping between the uncertain RPC and finalizing:
				// the still-running exact row must remain unconfirmed at startup.
				wantRecordedError = "主控重启，备份中断"
			} else {
				m.finishBackup(ctx, plan, &rec, err)
			}
			if err := m.store.FailStaleRunning(ctx); err != nil {
				t.Fatal(err)
			}
			row, err := m.store.GetRecord(ctx, rec.ID)
			if err != nil || row.ArtifactSHA256 != "" || row.StorageRevision != 0 {
				t.Fatal("record missing or dishonest SHA evidence")
			}
			if tc.want == nil {
				if f.mkdirs.Load() != 1 || f.publishes.Load() != 1 || row.Status != "success" || row.Size != 42 || !strings.HasSuffix(row.Location, ".sql.gz") {
					t.Fatal("clean receipt did not follow original publication path")
				}
			} else {
				var calls int32
				if tc.want == errMySQLPublishUnconfirmed {
					calls = 1 // a final pathname may have been published
				}
				if f.mkdirs.Load() != calls || f.publishes.Load() != calls || row.Status != "failed" ||
					row.Size != 0 || row.Location != "" || row.Error != wantRecordedError {
					t.Fatal("untrusted receipt published, reported success, or leaked diagnostic")
				}
				if tc.want == errMySQLDumpUnconfirmed || tc.want == errMySQLPublishUnconfirmed {
					if _, err := m.store.GetRecord(ctx, old.ID); err != nil {
						t.Fatal("unconfirmed receipt pruned history")
					}
				}
			}
		})
	}
}

func TestMySQLDumpLegacyReceiptIsCompressedByteCount(t *testing.T) {
	// Use the exact shell wrapper with printf as the only producer; no DB,
	// SQL, host, Agent process, or user-provided command/data.
	dir := t.TempDir()
	path := filepath.Join(dir, "fixture.gz")
	const payload = "synthetic placeholder only"
	run := func(producer string) ([]byte, error) {
		cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", fmt.Sprintf(dumpScript, producer))
		cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "OPSHUB_OUT=" + path, "OPSHUB_OKRC=0"}
		return cmd.Output()
	}
	out, err := run(`printf '%s' 'synthetic placeholder only'`)
	if err != nil {
		t.Fatal("synthetic wrapper failed", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	count, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if err != nil || !strings.HasSuffix(string(out), "\n") || count != info.Size() || count == int64(len(payload)) {
		t.Fatal("receipt is not the compressed output byte count")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	data, err := io.ReadAll(z)
	if err != nil || string(data) != payload {
		t.Fatal("unexpected owned fixture content")
	}
	// The producer emits a valid-looking payload before failing, and gzip
	// would otherwise succeed. The shell must not emit a size receipt.
	out, err = run(`(printf '%s' 'synthetic placeholder only'; exit 1)`)
	if err == nil || len(out) != 0 {
		t.Fatal("nonzero synthetic producer was hidden by compressor status")
	}
}
