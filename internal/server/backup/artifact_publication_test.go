package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"path"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/store"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type artifactExecStream struct {
	agentv1.AgentControlService_ExecClient
	frames []*agentv1.ExecResponse
}

func (e *artifactExecStream) Recv() (*agentv1.ExecResponse, error) {
	if len(e.frames) == 0 {
		return nil, io.EOF
	}
	out := e.frames[0]
	e.frames = e.frames[1:]
	return out, nil
}

func artifactExecReply(code int32, ack string) *artifactExecStream {
	s := &artifactExecStream{}
	if ack != "" {
		s.frames = append(s.frames, &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_Stdout{Stdout: []byte(ack)}})
	}
	s.frames = append(s.frames, &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_ExitCode{ExitCode: code}})
	return s
}

type artifactReadStream struct {
	agentv1.AgentControlService_ReadFileClient
	response *agentv1.ReadFileResponse
}

func (s *artifactReadStream) Recv() (*agentv1.ReadFileResponse, error) {
	if s.response == nil {
		return nil, io.EOF
	}
	res := s.response
	s.response = nil
	return res, nil
}

type artifactControl struct {
	agentv1.AgentControlServiceClient
	t               *testing.T
	files           map[string][]byte
	occupied        map[string]string
	scenario        string
	publishes       int
	evidenceCalls   int
	receiptOverride string
	reads           int
}

func (f *artifactControl) ReadFile(_ context.Context, req *agentv1.ReadFileRequest, _ ...grpc.CallOption) (agentv1.AgentControlService_ReadFileClient, error) {
	f.reads++
	data, ok := f.files[req.GetPath()]
	if !ok {
		return nil, status.Error(codes.NotFound, "synthetic artifact missing")
	}
	return &artifactReadStream{response: &agentv1.ReadFileResponse{
		Info: &agentv1.FileInfo{Size: int64(len(data))}, Data: bytes.Clone(data),
	}}, nil
}

func (f *artifactControl) Rename(context.Context, *agentv1.RenameRequest, ...grpc.CallOption) (*agentv1.RenameResponse, error) {
	f.t.Fatal("publication must not invoke a replaceable rename")
	return nil, status.Error(codes.InvalidArgument, "unexpected fixture RPC")
}

func (f *artifactControl) Exec(_ context.Context, req *agentv1.ExecRequest, _ ...grpc.CallOption) (agentv1.AgentControlService_ExecClient, error) {
	argv := req.GetArgv()
	if len(argv) == 3 && argv[0] == "mkdir" && argv[1] == "-p" && strings.HasPrefix(argv[2], "/synthetic-backup/") {
		return artifactExecReply(0, ""), nil
	}
	evidence := reflect.DeepEqual(argv, []string{"sh", "-c", publishServerBackupWithEvidence})
	if (!evidence && !reflect.DeepEqual(argv, []string{"sh", "-c", publishServerBackup})) ||
		req.GetTimeoutSeconds() != 3600 || len(req.GetEnv()) != 4 || len(req.GetStdin()) != 0 {
		f.t.Fatal("publication must use the one bounded, static, env-only operation")
	}
	f.publishes++
	if evidence {
		f.evidenceCalls++
	}
	env := map[string]string{}
	for _, raw := range req.GetEnv() {
		k, v, ok := strings.Cut(raw, "=")
		if !ok || k == "" || v == "" || env[k] != "" {
			f.t.Fatal("invalid fixture env")
		}
		env[k] = v
	}
	src, dst := env["OPSHUB_BACKUP_SRC"], env["OPSHUB_BACKUP_DST"]
	size, err := strconv.ParseInt(env["OPSHUB_BACKUP_SIZE"], 10, 64)
	if err != nil || size <= 0 || !strings.HasPrefix(src, "/tmp/fixture-") ||
		!strings.HasPrefix(dst, "/synthetic-backup/") || env["OPSHUB_BACKUP_DIR"] != path.Dir(dst) {
		f.t.Fatal("unexpected fixture arguments")
	}
	// Model the remote shell's defined outcomes; the test never runs a
	// shell, starts an Agent, or reaches even a loopback listener.
	if _, exists := f.files[dst]; exists || f.occupied[dst] != "" || int64(len(f.files[src])) != size || f.scenario == "partial-copy" {
		return artifactExecReply(1, ""), nil
	}
	sourceDigest := sha256.Sum256(f.files[src])
	candidate := f.files[src]
	if evidence && (f.scenario == "copy-fallback" || f.scenario == "stage-same-size") {
		candidate = bytes.Clone(candidate)
		if f.scenario == "stage-same-size" {
			candidate[0] ^= 1
		}
		if sha256.Sum256(candidate) != sourceDigest {
			return artifactExecReply(1, ""), nil
		}
	}
	f.files[dst] = bytes.Clone(candidate)
	ack := "opshub_backup_published\n"
	if evidence {
		switch f.scenario {
		case "final-same-size":
			f.files[dst][0] ^= 1
		case "source-same-size":
			f.files[src][0] ^= 1
		}
		finalDigest := sha256.Sum256(f.files[dst])
		if sha256.Sum256(f.files[src]) != sourceDigest || finalDigest != sourceDigest {
			return artifactExecReply(1, ""), nil
		}
		ack = archiveEvidenceMarker + hex.EncodeToString(finalDigest[:]) + "\n"
		if f.receiptOverride != "" {
			ack = f.receiptOverride
		}
	}
	switch f.scenario {
	case "lost-receipt":
		return &artifactExecStream{}, nil
	case "no-marker":
		return artifactExecReply(0, ""), nil
	case "nonzero-with-marker":
		return artifactExecReply(1, ack), nil
	case "marker-without-exit":
		return &artifactExecStream{frames: artifactExecReply(0, ack).frames[:1]}, nil
	default:
		return artifactExecReply(0, ack), nil
	}
}

func TestServerBackupPreservesExistingArtifact(t *testing.T) {
	const key = "fixture-server/dir/source_20300101_000000.tar.gz"
	const src = "/tmp/fixture-finished-dump.tar.gz"
	const dst = "/synthetic-backup/" + key
	for _, kind := range []string{"regular", "directory", "symlink-to-directory", "dangling-symlink"} {
		t.Run(kind, func(t *testing.T) {
			f := &artifactControl{t: t, files: map[string][]byte{src: []byte("second synthetic archive")}, occupied: map[string]string{}}
			if kind == "regular" {
				f.files[dst] = []byte("first synthetic archive")
			} else {
				f.occupied[dst] = kind
			}
			before := bytes.Clone(f.files[dst])
			loc, err := (serverTarget{dir: "/synthetic-backup"}).Store(t.Context(), f, src, key, int64(len(f.files[src])))
			if err == nil || loc != "" || !bytes.Equal(f.files[dst], before) || kind != "regular" && f.occupied[dst] != kind || f.publishes != 1 {
				t.Fatal("collision published or changed prior artifact")
			}
		})
	}
}

func TestServerBackupChecksBytesAndPublicationReceipt(t *testing.T) {
	const key = "fixture-server/dir/new.tar.gz"
	const src = "/tmp/fixture-finished-dump.tar.gz"
	for _, tc := range []struct {
		scenario  string
		size      int64
		published bool
	}{
		{"partial-copy", 10, false},
		{"wrong-size", 11, false},
		{"lost-receipt", 10, true},
		{"no-marker", 10, true},
	} {
		t.Run(tc.scenario, func(t *testing.T) {
			f := &artifactControl{t: t, scenario: tc.scenario, files: map[string][]byte{src: []byte("archive-01")}}
			got, err := (serverTarget{dir: "/synthetic-backup"}).Store(t.Context(), f, src, key, tc.size)
			_, exists := f.files["/synthetic-backup/"+key]
			if got != "" || err == nil || exists != tc.published || f.publishes != 1 {
				t.Fatal("unconfirmed publication reported success, retried, or removed possible artifact")
			}
		})
	}
	for _, bad := range []string{"", "0", "-1", "1 extra", "2\n3", "99999999999999999999"} {
		if size, err := backupDumpSize([]byte(bad)); err == nil || size != 0 {
			t.Fatal("malformed dump size accepted")
		}
	}

	// Assertion of the actual static command's guards, in addition to the
	// modeled RPC outcomes. This is not a live GNU/coreutils execution.
	guards := []string{
		`wc -c < "$OPSHUB_BACKUP_SRC"`,
		`if ln -T -- "$OPSHUB_BACKUP_SRC" "$OPSHUB_BACKUP_DST"`,
		`[ ! -e "$OPSHUB_BACKUP_DST" ] && [ ! -L "$OPSHUB_BACKUP_DST" ] || exit 1`,
		`mktemp -- "$OPSHUB_BACKUP_DIR/.opshub-backup-stage.XXXXXXXX"`,
		`wc -c < "$stage"`,
		`ln -T -- "$stage" "$OPSHUB_BACKUP_DST"`,
	}
	tail := publishServerBackup
	for _, guard := range guards {
		_, rest, found := strings.Cut(tail, guard)
		if !found {
			t.Fatal("missing ordered no-clobber guard")
		}
		tail = rest
	}
	if strings.Contains(publishServerBackup, "mv ") || strings.Contains(publishServerBackup, `rm -f -- "$OPSHUB_BACKUP_DST"`) {
		t.Fatal("publication contains a destination replacement path")
	}
}

func syntheticTarGzip(t *testing.T, body string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "sample.txt", Mode: 0600, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(tw, body); err != nil {
		t.Fatal(err)
	}
	if tw.Close() != nil || gz.Close() != nil {
		t.Fatal("finish synthetic archive")
	}
	return buf.Bytes()
}

func TestBackupSameSecondRecordsReadDistinctArtifacts(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(filepath.Join(t.TempDir(), "synthetic.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	user, err := st.CreateUser(ctx, "synthetic-backup-user", "unused")
	if err != nil {
		t.Fatal(err)
	}
	enroll, _, err := st.CreateEnrollToken(ctx, user.ID, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	server, _, err := st.RegisterServer(ctx, enroll, store.HostInfo{Hostname: "fixture-server"})
	if err != nil {
		t.Fatal(err)
	}
	storage := &store.Storage{Name: "fixture-storage", Type: "server", Config: store.StorageConfig{Dir: "/synthetic-backup"}}
	if err = st.SaveStorage(ctx, storage); err != nil {
		t.Fatal(err)
	}
	target := serverTarget{dir: storage.Config.Dir}
	f := &artifactControl{t: t, files: map[string][]byte{}}
	at := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	bodies := []string{"first synthetic tar record", "different second synthetic tar record"}
	var records []*store.BackupRecord
	for i, body := range bodies {
		rec := &store.BackupRecord{ServerID: server.ID, Kind: "dir", Source: store.BackupSource{Path: "/synthetic/source"}, Label: "source", StorageID: storage.ID, Status: "running", StartedAt: at.Unix()}
		if err = st.SaveRecord(ctx, rec); err != nil {
			t.Fatal(err)
		}
		identity, err := backupArtifactIdentity(rec.ID)
		if err != nil || !strings.HasPrefix(identity, "r"+strconv.FormatInt(rec.ID, 10)+"_") {
			t.Fatal("missing durable identity")
		}
		file := backupArtifactFilename(rec.Label, rec.Kind, "tar.gz", identity, at)
		if !strings.HasPrefix(file, "source_20300101_000000_") || !strings.HasSuffix(file, ".tar.gz") {
			t.Fatal("filename shape")
		}
		key := path.Join("fixture-server", "dir", file)
		dump := syntheticTarGzip(t, body)
		src := "/tmp/fixture-" + strconv.Itoa(i)
		f.files[src] = dump
		rec.Location, rec.ArtifactSHA256, rec.StorageRevision, err = storePublishedBackup(ctx, f, target, storage.Revision, rec.Kind, src, key, int64(len(dump)))
		if err != nil {
			t.Fatal(err)
		}
		rec.Size, rec.Status, rec.FinishedAt = int64(len(dump)), "success", at.Unix()+1
		if err = st.SaveRecord(ctx, rec); err != nil {
			t.Fatal(err)
		}
		records = append(records, rec)
	}
	if records[0].ID == records[1].ID || records[0].Location == records[1].Location {
		t.Fatal("same-second records collided")
	}
	for i, rec := range records {
		stored, err := st.GetRecord(ctx, rec.ID)
		if err != nil || stored.Status != "success" || stored.Location != rec.Location ||
			stored.StorageRevision != storage.Revision || stored.ArtifactSHA256 != rec.ArtifactSHA256 {
			t.Fatal("incorrect stored receipt")
		}
		reader, size, err := target.Open(ctx, f, stored.Location)
		if err != nil || size != stored.Size {
			t.Fatal("could not read original receipt location")
		}
		raw, err := io.ReadAll(reader)
		reader.Close()
		if err != nil || !bytes.Equal(raw, syntheticTarGzip(t, bodies[i])) {
			t.Fatal("wrong or partial compressed payload read back")
		}
		sum := sha256.Sum256(raw)
		if stored.ArtifactSHA256 != hex.EncodeToString(sum[:]) {
			t.Fatal("durable digest does not match the exact compressed bytes")
		}
	}
	if f.evidenceCalls != 2 || records[0].ArtifactSHA256 == records[1].ArtifactSHA256 {
		t.Fatal("distinct attempts did not retain distinct evidence")
	}
}

func TestS3BackupSizeMismatchStopsBeforeClient(t *testing.T) {
	const src = "/tmp/fixture-finished-dump.tar.gz"
	f := &artifactControl{t: t, files: map[string][]byte{src: []byte("short")}}
	// A nil client proves that the mismatch stops before any provider call.
	target := &s3Target{}
	if loc, err := target.Store(t.Context(), f, src, "fixture/test.tar.gz", 6); loc != "" || err == nil || f.reads != 1 {
		t.Fatal("invalid artifact reached object storage")
	}
}

func TestServerArchiveEvidencePublication(t *testing.T) {
	const src = "/tmp/fixture-evidence.tar.gz"
	const key = "fixture-server/dir/evidence.tar.gz"
	const dst = "/synthetic-backup/" + key
	target := serverTarget{dir: "/synthetic-backup"}
	dump := syntheticTarGzip(t, "only synthetic evidence")
	sum := sha256.Sum256(dump)
	const adopted int64 = 73

	for _, tc := range []struct {
		name, scenario           string
		size                     int64
		ok, published, collision bool
	}{
		{"direct", "", int64(len(dump)), true, true, false},
		{"fallback", "copy-fallback", int64(len(dump)), true, true, false},
		{"stage mutation", "stage-same-size", int64(len(dump)), false, false, false},
		{"source mutation", "source-same-size", int64(len(dump)), false, true, false},
		{"final mutation", "final-same-size", int64(len(dump)), false, true, false},
		{"wrong length", "", int64(len(dump)) + 1, false, false, false},
		{"collision", "", int64(len(dump)), false, true, true},
		{"missing marker", "no-marker", int64(len(dump)), false, true, false},
		{"lost marker", "lost-receipt", int64(len(dump)), false, true, false},
		{"marker but no exit", "marker-without-exit", int64(len(dump)), false, true, false},
		{"nonzero exit with marker", "nonzero-with-marker", int64(len(dump)), false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &artifactControl{t: t, scenario: tc.scenario, files: map[string][]byte{src: bytes.Clone(dump)}}
			old := []byte("existing archive")
			if tc.collision {
				f.files[dst] = bytes.Clone(old)
			}
			loc, digest, revision, err := storePublishedBackup(t.Context(), f, target, adopted, "dir", src, key, tc.size)
			if f.publishes != 1 || f.evidenceCalls != 1 || (f.files[dst] != nil) != tc.published || f.reads != 0 {
				t.Fatal("unexpected publication, retry, or transfer")
			}
			if tc.ok {
				if err != nil || loc != dst || digest != hex.EncodeToString(sum[:]) || revision != adopted || !bytes.Equal(f.files[dst], dump) {
					t.Fatalf("verified receipt not returned: %v", err)
				}
			} else if err == nil || loc != "" || digest != "" || revision != 0 {
				t.Fatal("unconfirmed publication returned evidence")
			}
			if tc.collision && !bytes.Equal(f.files[dst], old) {
				t.Fatal("existing archive overwritten")
			}
		})
	}

	for _, receipt := range []string{
		"opshub_backup_published\n",
		archiveEvidenceMarker + strings.Repeat("A", 64) + "\n",
		archiveEvidenceMarker + strings.Repeat("g", 64) + "\n",
		archiveEvidenceMarker + strings.Repeat("0", 64) + "\n",
		archiveEvidenceMarker + strings.Repeat("a", 63) + "\n",
		archiveEvidenceMarker + strings.Repeat("a", 64),
		archiveEvidenceMarker + strings.Repeat("a", 64) + "\n\n",
	} {
		f := &artifactControl{t: t, receiptOverride: receipt, files: map[string][]byte{src: bytes.Clone(dump)}}
		loc, digest, err := target.storeArchiveEvidence(t.Context(), f, src, key, int64(len(dump)))
		if err == nil || loc != "" || digest != "" || !bytes.Equal(f.files[dst], dump) || f.publishes != 1 {
			t.Fatal("malformed marker returned evidence or triggered retry/cleanup")
		}
	}
	for _, revision := range []int64{0, -1, store.MaxBackupStorageRevision + 1} {
		f := &artifactControl{t: t}
		loc, digest, gotRevision, err := storePublishedBackup(t.Context(), f, target, revision, "dir", src, key, int64(len(dump)))
		if err == nil || loc != "" || digest != "" || gotRevision != 0 || f.publishes != 0 {
			t.Fatal("invalid revision was allowed or silently downgraded")
		}
	}
	{
		f := &artifactControl{t: t, files: map[string][]byte{src: bytes.Clone(dump)}}
		loc, digest, revision, err := storePublishedBackup(t.Context(), f, target, adopted, "mysql", src, key, int64(len(dump)))
		if err != nil || loc != dst || digest != "" || revision != 0 || f.publishes != 1 || f.evidenceCalls != 0 {
			t.Fatal("non-directory backup did not follow legacy publication")
		}
	}
	{
		f := &artifactControl{t: t, files: map[string][]byte{src: bytes.Clone(dump)}}
		// The fake refuses the size mismatch after confirming dispatch went to
		// the legacy script. It never allocates over 1 GiB.
		_, digest, revision, _ := storePublishedBackup(t.Context(), f, target, adopted, "dir", src, key, maxArchiveEvidenceSize+1)
		if digest != "" || revision != 0 || f.publishes != 1 || f.evidenceCalls != 0 {
			t.Fatal("oversize backup did not follow legacy publication")
		}
	}
}

func TestServerArchiveEvidenceScriptGuards(t *testing.T) {
	guards := []string{
		`[ -f "$1" ] && [ ! -L "$1" ]`,
		`before=$(stat -c '%s|%d|%i|%y|%z' -- "$1")`,
		`[ "${before%%|*}" = "$OPSHUB_BACKUP_SIZE" ]`,
		`output=$(sha256sum < "$1")`,
		`after=$(stat -c '%s|%d|%i|%y|%z' -- "$1")`,
		`[ "$after" = "$before" ]`,
		`source_digest=$(digest_file "$OPSHUB_BACKUP_SRC")`,
		`ln -T -- "$OPSHUB_BACKUP_SRC" "$OPSHUB_BACKUP_DST"`,
		`[ ! -e "$OPSHUB_BACKUP_DST" ] && [ ! -L "$OPSHUB_BACKUP_DST" ]`,
		`stage=$(mktemp --`,
		`cp -- "$OPSHUB_BACKUP_SRC" "$stage"`,
		`stage_digest=$(digest_file "$stage")`,
		`[ "$stage_digest" = "$source_digest" ]`,
		`ln -T -- "$stage" "$OPSHUB_BACKUP_DST"`,
		`source_after=$(digest_file "$OPSHUB_BACKUP_SRC")`,
		`[ "$source_after" = "$source_digest" ]`,
		`final_digest=$(digest_file "$OPSHUB_BACKUP_DST")`,
		`[ "$final_digest" = "$source_digest" ]`,
		archiveEvidenceMarker,
	}
	tail := publishServerBackupWithEvidence
	for i, guard := range guards {
		_, rest, ok := strings.Cut(tail, guard)
		if !ok {
			t.Fatalf("missing ordered evidence guard %d", i)
		}
		tail = rest
	}
	if strings.Contains(publishServerBackupWithEvidence, "mv ") || strings.Contains(publishServerBackupWithEvidence, `rm -f -- "$OPSHUB_BACKUP_DST"`) {
		t.Fatal("evidence publication can replace or remove a destination")
	}
}
