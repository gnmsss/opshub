package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"

	agentv1 "opshub/gen/opshub/agent/v1"
	automationdomain "opshub/internal/modules/automation/domain"
	"opshub/internal/server/hub"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

func TestBackupCustomCronScheduleAndLegacyCompat(t *testing.T) {
	// Custom 5-field cron schedule
	cronSched := store.Schedule{Kind: "cron", CronExpr: "15 2 * * 1-5"}
	if err := ValidateSchedule(cronSched); err != nil {
		t.Fatalf("ValidateSchedule(cron) failed: %v", err)
	}
	base := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC) // Sunday
	got := Next(cronSched, base)
	want := time.Date(2026, 5, 11, 2, 15, 0, 0, time.UTC) // Monday 02:15
	if !got.Equal(want) {
		t.Fatalf("Next(cron) = %s, want %s", got, want)
	}

	// CronExpr set even without Kind="cron"
	if err := ValidateSchedule(store.Schedule{CronExpr: "*/10 * * * *"}); err != nil {
		t.Fatalf("ValidateSchedule(CronExpr only) failed: %v", err)
	}

	// Invalid cron rejected
	if err := ValidateSchedule(store.Schedule{Kind: "cron", CronExpr: "bad cron"}); err == nil {
		t.Fatal("expected invalid cron error")
	}

	// Legacy 3 presets still valid
	for _, s := range []store.Schedule{
		{Kind: "hourly", Every: 6, Minute: 30},
		{Kind: "daily", Hour: 3, Minute: 0},
		{Kind: "weekly", Weekday: 0, Hour: 4, Minute: 15},
	} {
		if err := ValidateSchedule(s); err != nil {
			t.Fatalf("legacy schedule %+v rejected: %v", s, err)
		}
		if Next(s, base).IsZero() {
			t.Fatalf("legacy schedule %+v returned zero Next", s)
		}
	}
}

type fakeReadFileStream struct {
	grpc.ClientStream
	chunks [][]byte
	idx    int
}

func (s *fakeReadFileStream) Recv() (*agentv1.ReadFileResponse, error) {
	if s.idx >= len(s.chunks) {
		return nil, io.EOF
	}
	c := s.chunks[s.idx]
	s.idx++
	return &agentv1.ReadFileResponse{Data: c}, nil
}

type fakeExecStream struct {
	grpc.ClientStream
	stdout   []byte
	stderr   []byte
	exitCode int32
	step     int
}

func (s *fakeExecStream) Recv() (*agentv1.ExecResponse, error) {
	switch s.step {
	case 0:
		s.step++
		if len(s.stdout) > 0 {
			return &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_Stdout{Stdout: s.stdout}}, nil
		}
		return s.Recv()
	case 1:
		s.step++
		if len(s.stderr) > 0 {
			return &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_Stderr{Stderr: s.stderr}}, nil
		}
		return s.Recv()
	case 2:
		s.step++
		return &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_ExitCode{ExitCode: s.exitCode}}, nil
	default:
		return nil, io.EOF
	}
}

type fakeControlClient struct {
	agentv1.AgentControlServiceClient
	mu           sync.Mutex
	files        map[string][]byte
	execRequests []*agentv1.ExecRequest
	execExit     int32
	execStdout   []byte
	execStderr   []byte
}

func (c *fakeControlClient) ReadFile(_ context.Context, in *agentv1.ReadFileRequest, _ ...grpc.CallOption) (agentv1.AgentControlService_ReadFileClient, error) {
	c.mu.Lock()
	data, ok := c.files[in.Path]
	c.mu.Unlock()
	if !ok {
		return nil, errors.New("file not found: " + in.Path)
	}
	return &fakeReadFileStream{chunks: [][]byte{data}}, nil
}

func (c *fakeControlClient) Exec(_ context.Context, in *agentv1.ExecRequest, _ ...grpc.CallOption) (agentv1.AgentControlService_ExecClient, error) {
	c.mu.Lock()
	c.execRequests = append(c.execRequests, in)
	stdout := c.execStdout
	stderr := c.execStderr
	code := c.execExit
	c.mu.Unlock()
	return &fakeExecStream{stdout: stdout, stderr: stderr, exitCode: code}, nil
}

func openWave2CTestManager(t *testing.T) (*store.Store, *secret.Box, *Manager, string) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	box, err := secret.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("secret.New: %v", err)
	}
	h := hub.New(st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	mgr := NewManager(st, h, box, slog.New(slog.NewTextHandler(io.Discard, nil)))
	u, err := st.CreateUser(context.Background(), "admin", "hash")
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	tok, _, err := st.CreateEnrollToken(context.Background(), u.ID, time.Hour)
	if err != nil {
		t.Fatalf("create enroll token: %v", err)
	}
	srv, _, err := st.RegisterServer(context.Background(), tok, store.HostInfo{Hostname: "redis-node-1"})
	if err != nil {
		t.Fatalf("register server: %v", err)
	}
	return st, box, mgr, srv.ID
}

func TestRedisOnlineRestoreAndSHA256FailClosed(t *testing.T) {
	st, box, mgr, srvID := openWave2CTestManager(t)

	storage := &store.Storage{
		Name:   "local-bk",
		Type:   "server",
		Config: store.StorageConfig{Dir: "/opt/backups"},
	}
	if err := st.SaveStorage(context.Background(), storage); err != nil {
		t.Fatalf("save storage: %v", err)
	}

	// Test both container mode and native host mode.
	for _, mode := range []string{"container", "host"} {
		t.Run("mode_"+mode, func(t *testing.T) {
			inst := &store.DBInstance{
				ServerID:  srvID,
				Name:      "redis-" + mode,
				Type:      "redis",
				Mode:      mode,
				Container: "my-redis",
				Host:      "127.0.0.1",
				Port:      6379,
				Password:  box.Encrypt("SecretPass123!"),
			}
			if err := st.SaveDBInstance(context.Background(), inst); err != nil {
				t.Fatalf("save redis instance: %v", err)
			}

			rdbBytes := []byte("REDIS0011fake-rdb-payload")
			sum := sha256.Sum256(rdbBytes)
			goodSHA := hex.EncodeToString(sum[:])

			artifactPath := "/opt/backups/redis/dump.rdb"
			ctrl := &fakeControlClient{
				files:      map[string][]byte{artifactPath: rdbBytes},
				execStdout: []byte("redis_restore_ok dbsize=42\n"),
				execExit:   0,
			}

			rec := store.BackupRecord{
				ID:        10,
				ServerID:  srvID,
				Kind:      "redis",
				Source:    store.BackupSource{InstanceID: inst.ID},
				StorageID: storage.ID,
				Location:  artifactPath,
				Size:      int64(len(rdbBytes)),
				Status:    "success",
				SHA256:    goodSHA,
			}

			// 1. Matching SHA-256 dispatches restore script with correct env.
			if err := mgr.restoreRedis(context.Background(), rec,
				func(string) (agentv1.AgentControlServiceClient, error) { return ctrl, nil },
				mgr.Target,
			); err != nil {
				t.Fatalf("restoreRedis(%s) unexpected error: %v", mode, err)
			}
			if len(ctrl.execRequests) != 1 {
				t.Fatalf("expected 1 Exec call, got %d", len(ctrl.execRequests))
			}
			envJoined := strings.Join(ctrl.execRequests[0].Env, "\n")
			if !strings.Contains(envJoined, "OPSHUB_REDIS_MODE="+mode) ||
				!strings.Contains(envJoined, "OPSHUB_FILE="+artifactPath) ||
				!strings.Contains(envJoined, "REDISCLI_AUTH=SecretPass123!") {
				t.Fatalf("missing expected env vars in restoreRedis(%s): %v", mode, ctrl.execRequests[0].Env)
			}
			script := strings.Join(ctrl.execRequests[0].Argv, " ")
			if !strings.Contains(script, "PING") || !strings.Contains(script, "DBSIZE") || !strings.Contains(script, "appendonly") {
				t.Fatalf("restore script missing expected Redis health/AOF steps")
			}

			// 2. Tampered file triggers SHA-256 fail-closed BEFORE any Exec dispatch!
			ctrlTampered := &fakeControlClient{
				files: map[string][]byte{artifactPath: []byte("REDIS0011TAMPERED")},
			}
			err := mgr.restoreRedis(context.Background(), rec,
				func(string) (agentv1.AgentControlServiceClient, error) { return ctrlTampered, nil },
				mgr.Target,
			)
			if !errors.Is(err, ErrBackupDigestMismatch) {
				t.Fatalf("expected ErrBackupDigestMismatch, got %v", err)
			}
			if len(ctrlTampered.execRequests) != 0 {
				t.Fatalf("tampered artifact must NOT dispatch restore Exec; got %d calls", len(ctrlTampered.execRequests))
			}
		})
	}
}

func TestMySQLRestoreSHA256MismatchFailClosed(t *testing.T) {
	st, box, mgr, srvID := openWave2CTestManager(t)

	storage := &store.Storage{
		Name:   "local-mysql",
		Type:   "server",
		Config: store.StorageConfig{Dir: "/opt/backups"},
	}
	if err := st.SaveStorage(context.Background(), storage); err != nil {
		t.Fatalf("save storage: %v", err)
	}
	inst := &store.DBInstance{
		ServerID:  srvID,
		Name:      "mysql-1",
		Type:      "mysql",
		Mode:      "container",
		Container: "mysql-ctr",
		Username:  "root",
		Password:  box.Encrypt("SecretPass123!"),
	}
	if err := st.SaveDBInstance(context.Background(), inst); err != nil {
		t.Fatalf("save mysql instance: %v", err)
	}

	goodPayload := []byte("-- mysql dump ok")
	goodSum := sha256.Sum256(goodPayload)
	goodHex := hex.EncodeToString(goodSum[:])

	rec := &store.BackupRecord{
		ServerID:  srvID,
		Kind:      "mysql",
		Source:    store.BackupSource{InstanceID: inst.ID, Database: "app"},
		Label:     "mysql-1 / app",
		StorageID: storage.ID,
		Status:    "running",
		StartedAt: 1000,
	}
	if err := st.SaveRecord(context.Background(), rec); err != nil {
		t.Fatalf("save running rec: %v", err)
	}
	rec.Location = "/opt/backups/app.sql.gz"
	rec.Size = int64(len(goodPayload))
	rec.Status = "success"
	rec.FinishedAt = 1010
	rec.SHA256 = goodHex
	rec.VerifyOutcome = "verified"
	if err := st.SaveRecord(context.Background(), rec); err != nil {
		t.Fatalf("complete rec: %v", err)
	}

	ctrl := &fakeControlClient{
		files: map[string][]byte{rec.Location: []byte("-- CORRUPTED BYTES")},
	}
	err := mgr.restoreMySQL(context.Background(), *rec,
		func(string) (agentv1.AgentControlServiceClient, error) { return ctrl, nil },
		mgr.Target,
	)
	if !errors.Is(err, ErrBackupDigestMismatch) {
		t.Fatalf("expected ErrBackupDigestMismatch on MySQL restore, got %v", err)
	}
	if obs := MySQLRestoreObservation(err); obs != MySQLRestoreNotDispatched {
		t.Fatalf("expected MySQLRestoreNotDispatched, got %q", obs)
	}
	if len(ctrl.execRequests) != 0 {
		t.Fatalf("corrupted MySQL backup must not dispatch Exec; got %d", len(ctrl.execRequests))
	}
}

func TestS3UploadGrantProviderIssuesPresignedPutAndGet(t *testing.T) {
	st, box, _, _ := openWave2CTestManager(t)

	// Start a minimal mock S3 server just in case minio-go queries bucket region.
	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer s3Srv.Close()

	s3Storage := &store.Storage{
		Name: "minio-bk",
		Type: "s3",
		Config: store.StorageConfig{
			Endpoint:  s3Srv.URL,
			Region:    "us-east-1",
			Bucket:    "opshub-backups",
			AccessKey: "minioadmin",
			SecretKey: box.Encrypt("miniosecretkey"),
			Prefix:    "prod",
			Insecure:  true,
			PathStyle: true,
		},
	}
	if err := st.SaveStorage(context.Background(), s3Storage); err != nil {
		t.Fatalf("save s3 storage: %v", err)
	}

	localStorage := &store.Storage{
		Name:   "local-only",
		Type:   "server",
		Config: store.StorageConfig{Dir: "/opt/backups"},
	}
	if err := st.SaveStorage(context.Background(), localStorage); err != nil {
		t.Fatalf("save local storage: %v", err)
	}

	provider := NewS3UploadGrantProvider(st, box)

	// Non-S3 storage rejected with ErrUploadGrantUnsupported.
	if _, err := provider.IssueUploadGrant(context.Background(), automationdomain.UploadGrantRequest{
		StorageID: localStorage.ID,
		ObjectKey: "host1/dir/a.tar.gz",
	}); !errors.Is(err, automationdomain.ErrUploadGrantUnsupported) {
		t.Fatalf("expected ErrUploadGrantUnsupported for server storage, got %v", err)
	}

	// Path traversal key rejected.
	if _, err := provider.IssueUploadGrant(context.Background(), automationdomain.UploadGrantRequest{
		StorageID: s3Storage.ID,
		ObjectKey: "../escape.tar.gz",
	}); !errors.Is(err, automationdomain.ErrInvalidGrantRequest) {
		t.Fatalf("expected ErrInvalidGrantRequest for traversal key, got %v", err)
	}

	// Valid presigned PUT grant
	upGrant, err := provider.IssueUploadGrant(context.Background(), automationdomain.UploadGrantRequest{
		StorageID:   s3Storage.ID,
		ObjectKey:   "srv1/redis/dump.rdb.gz",
		ContentType: "application/gzip",
		MaxBytes:    10 * 1024 * 1024,
		TTL:         5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("IssueUploadGrant failed: %v", err)
	}
	if upGrant.Method != http.MethodPut || upGrant.ObjectKey != "prod/srv1/redis/dump.rdb.gz" {
		t.Fatalf("unexpected upload grant metadata: %+v", upGrant)
	}
	parsedUp, err := url.Parse(upGrant.URL)
	if err != nil {
		t.Fatalf("parse upload URL: %v", err)
	}
	if !strings.Contains(parsedUp.RawQuery, "X-Amz-Signature=") || !strings.Contains(parsedUp.Path, "opshub-backups/prod/srv1/redis/dump.rdb.gz") {
		t.Fatalf("presigned PUT URL missing signature or path: %s", upGrant.URL)
	}

	// Valid presigned GET grant with ExpectedSHA256
	fakeSHA := strings.Repeat("a", 64)
	dlGrant, err := provider.IssueDownloadGrant(context.Background(), automationdomain.DownloadGrantRequest{
		StorageID:      s3Storage.ID,
		ObjectKey:      upGrant.ObjectKey,
		ExpectedSHA256: fakeSHA,
		MaxBytes:       10 * 1024 * 1024,
		TTL:            10 * time.Minute,
	})
	if err != nil {
		t.Fatalf("IssueDownloadGrant failed: %v", err)
	}
	if dlGrant.Method != http.MethodGet || dlGrant.ExpectedSHA256 != fakeSHA {
		t.Fatalf("unexpected download grant: %+v", dlGrant)
	}
	parsedDl, err := url.Parse(dlGrant.URL)
	if err != nil {
		t.Fatalf("parse download URL: %v", err)
	}
	if !strings.Contains(parsedDl.RawQuery, "X-Amz-Signature=") || !strings.Contains(parsedDl.Path, "opshub-backups/prod/srv1/redis/dump.rdb.gz") {
		t.Fatalf("presigned GET URL missing signature or path: %s", dlGrant.URL)
	}
}
