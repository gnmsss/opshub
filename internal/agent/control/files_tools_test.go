package control

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
)

func newTestControlService(t *testing.T) *Service {
	t.Helper()
	svc := New(slog.New(slog.NewTextHandler(io.Discard, nil)))
	svc.SetTrashDir(filepath.Join(t.TempDir(), "trash"))
	return svc
}

func TestCompressAndExtractRoundTrip(t *testing.T) {
	svc := newTestControlService(t)
	ctx := context.Background()
	work := t.TempDir()

	srcDir := filepath.Join(work, "src")
	if err := os.MkdirAll(filepath.Join(srcDir, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "hello.txt"), []byte("hello opshub"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "nested", "data.json"), []byte(`{"ok":true}`), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		format string
		ext    string
	}{
		{"zip", ".zip"},
		{"tar.gz", ".tar.gz"},
	} {
		t.Run(tc.format, func(t *testing.T) {
			archivePath := filepath.Join(work, "bundle"+tc.ext)
			comp, err := svc.CompressFiles(ctx, CompressRequest{
				SourcePaths:     []string{srcDir},
				DestinationPath: archivePath,
				Format:          tc.format,
			})
			if err != nil {
				t.Fatalf("CompressFiles(%s): %v", tc.format, err)
			}
			if comp.BytesWritten <= 0 || comp.EntriesCount < 2 {
				t.Fatalf("unexpected compress response: %+v", comp)
			}

			outDir := filepath.Join(work, "out-"+tc.format)
			ext, err := svc.ExtractArchive(ctx, ExtractRequest{
				ArchivePath:    archivePath,
				DestinationDir: outDir,
				Overwrite:      true,
			})
			if err != nil {
				t.Fatalf("ExtractArchive(%s): %v", tc.format, err)
			}
			if ext.EntriesCount < 2 || ext.ExpandedBytes == 0 {
				t.Fatalf("unexpected extract response: %+v", ext)
			}
			got, err := os.ReadFile(filepath.Join(outDir, "src", "nested", "data.json"))
			if err != nil || string(got) != `{"ok":true}` {
				t.Fatalf("extracted content mismatch: err=%v got=%q", err, got)
			}
		})
	}
}

func writeMaliciousZip(t *testing.T, p string, entries []struct {
	name string
	body string
	mode os.FileMode
}) {
	t.Helper()
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		if e.mode != 0 {
			h.SetMode(e.mode)
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(e.body))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
}

func writeMaliciousTarGz(t *testing.T, p string, entries []struct {
	name     string
	body     string
	typeflag byte
	linkname string
}) {
	t.Helper()
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     0o644,
			Size:     int64(len(e.body)),
			Typeflag: tf,
			Linkname: e.linkname,
		}
		if tf != tar.TypeReg {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if tf == tar.TypeReg {
			_, _ = tw.Write([]byte(e.body))
		}
	}
	_ = tw.Close()
	_ = gz.Close()
}

func TestExtractArchiveZipSlipSymlinkAndCaps(t *testing.T) {
	svc := newTestControlService(t)
	ctx := context.Background()
	work := t.TempDir()

	// 1. Zip-Slip traversal in .zip
	zipSlipPath := filepath.Join(work, "zipslip.zip")
	writeMaliciousZip(t, zipSlipPath, []struct {
		name string
		body string
		mode os.FileMode
	}{
		{name: "../../pwned.txt", body: "evil"},
	})
	_, err := svc.ExtractArchive(ctx, ExtractRequest{
		ArchivePath:    zipSlipPath,
		DestinationDir: filepath.Join(work, "dest1"),
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for zip-slip, got %v", err)
	}

	// 2. Absolute path & symlink escape in .zip
	zipSymlinkPath := filepath.Join(work, "symlink.zip")
	writeMaliciousZip(t, zipSymlinkPath, []struct {
		name string
		body string
		mode os.FileMode
	}{
		{name: "escape", body: "/etc/passwd", mode: os.ModeSymlink | 0o777},
	})
	_, err = svc.ExtractArchive(ctx, ExtractRequest{
		ArchivePath:    zipSymlinkPath,
		DestinationDir: filepath.Join(work, "dest2"),
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for zip symlink escape, got %v", err)
	}

	// 3. Relative symlink escape in .tar.gz
	tarSymlinkPath := filepath.Join(work, "symlink.tar.gz")
	writeMaliciousTarGz(t, tarSymlinkPath, []struct {
		name     string
		body     string
		typeflag byte
		linkname string
	}{
		{name: "sub/link", typeflag: tar.TypeSymlink, linkname: "../../../etc/hosts"},
	})
	_, err = svc.ExtractArchive(ctx, ExtractRequest{
		ArchivePath:    tarSymlinkPath,
		DestinationDir: filepath.Join(work, "dest3"),
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for tar.gz symlink escape, got %v", err)
	}

	// 4. Hardlink escape in .tar.gz
	tarHardlinkPath := filepath.Join(work, "hardlink.tar.gz")
	writeMaliciousTarGz(t, tarHardlinkPath, []struct {
		name     string
		body     string
		typeflag byte
		linkname string
	}{
		{name: "hl", typeflag: tar.TypeLink, linkname: "../../etc/passwd"},
	})
	_, err = svc.ExtractArchive(ctx, ExtractRequest{
		ArchivePath:    tarHardlinkPath,
		DestinationDir: filepath.Join(work, "dest4"),
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for tar.gz hardlink escape, got %v", err)
	}

	// 5. max_entries enforcement
	manyZip := filepath.Join(work, "many.zip")
	writeMaliciousZip(t, manyZip, []struct {
		name string
		body string
		mode os.FileMode
	}{
		{name: "a.txt", body: "1"},
		{name: "b.txt", body: "2"},
		{name: "c.txt", body: "3"},
		{name: "d.txt", body: "4"},
	})
	_, err = svc.ExtractArchive(ctx, ExtractRequest{
		ArchivePath:    manyZip,
		DestinationDir: filepath.Join(work, "dest5"),
		MaxEntries:     3,
	})
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("expected ResourceExhausted for max_entries, got %v", err)
	}

	// 6. max_expanded_bytes (zip-bomb) enforcement
	bombTar := filepath.Join(work, "bomb.tar.gz")
	writeMaliciousTarGz(t, bombTar, []struct {
		name     string
		body     string
		typeflag byte
		linkname string
	}{
		{name: "big.txt", body: strings.Repeat("A", 4096)},
	})
	_, err = svc.ExtractArchive(ctx, ExtractRequest{
		ArchivePath:      bombTar,
		DestinationDir:   filepath.Join(work, "dest6"),
		MaxExpandedBytes: 1024,
	})
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("expected ResourceExhausted for max_expanded_bytes, got %v", err)
	}
}

func TestCopyMoveAndProtectedPaths(t *testing.T) {
	svc := newTestControlService(t)
	ctx := context.Background()
	work := t.TempDir()

	src := filepath.Join(work, "a.txt")
	if err := os.WriteFile(src, []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	copied := filepath.Join(work, "b.txt")
	if _, err := svc.CopyPath(ctx, CopyMoveRequest{From: src, To: copied}); err != nil {
		t.Fatalf("CopyPath: %v", err)
	}
	if b, err := os.ReadFile(copied); err != nil || string(b) != "payload" {
		t.Fatalf("copied content mismatch: %v %q", err, b)
	}

	moved := filepath.Join(work, "c.txt")
	if _, err := svc.MovePath(ctx, CopyMoveRequest{From: copied, To: moved}); err != nil {
		t.Fatalf("MovePath: %v", err)
	}
	if _, err := os.Stat(copied); !os.IsNotExist(err) {
		t.Fatalf("expected source to be removed after move")
	}

	// Protected system paths & symlink escape into /etc must be rejected.
	linkEtc := filepath.Join(work, "etc-link")
	if err := os.Symlink("/etc", linkEtc); err != nil {
		t.Fatal(err)
	}
	for _, dst := range []string{"/etc", "/usr", filepath.Join(linkEtc, "evil.conf")} {
		if _, err := svc.CopyPath(ctx, CopyMoveRequest{From: src, To: dst, Overwrite: true}); status.Code(err) != codes.PermissionDenied {
			t.Errorf("CopyPath to %q: expected PermissionDenied, got %v", dst, err)
		}
		if _, err := svc.MovePath(ctx, CopyMoveRequest{From: src, To: dst, Overwrite: true}); status.Code(err) != codes.PermissionDenied {
			t.Errorf("MovePath to %q: expected PermissionDenied, got %v", dst, err)
		}
	}
}

func TestSearchFilesSymlinkSizeAndExcludeLimits(t *testing.T) {
	svc := newTestControlService(t)
	ctx := context.Background()
	work := t.TempDir()
	outside := t.TempDir()

	if err := os.MkdirAll(filepath.Join(work, "node_modules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "app.conf"), []byte("server_name example.com\n"+strings.Repeat("x", 400)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "huge.conf"), []byte("server_name huge\n"+strings.Repeat("y", 2048)), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "node_modules", "ignored.conf"), []byte("server_name ignored\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "secret.conf"), []byte("server_name leaked\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(work, "symdir")); err != nil {
		t.Fatal(err)
	}

	res, err := svc.SearchFiles(ctx, SearchRequest{
		RootDir:        work,
		NamePattern:    "*.conf",
		ContentQuery:   "server_name",
		MaxFileBytes:   1024, // skips huge.conf
		ExcludeGlobs:   []string{"node_modules"},
		FollowSymlinks: false,
	})
	if err != nil {
		t.Fatalf("SearchFiles: %v", err)
	}
	if len(res.Hits) != 1 || res.Hits[0].Name != "app.conf" || res.Hits[0].LineNumber != 1 {
		t.Fatalf("expected only app.conf line 1, got %+v", res.Hits)
	}

	// Verify line preview truncation at 256 bytes.
	longRes, err := svc.SearchFiles(ctx, SearchRequest{
		RootDir:      work,
		ContentQuery: "xxx",
		MaxFileBytes: 1024,
	})
	if err != nil || len(longRes.Hits) != 1 || len(longRes.Hits[0].LinePreview) != MaxSearchLinePreviewBytes {
		t.Fatalf("expected 256-byte preview truncation, err=%v hits=%+v", err, longRes.Hits)
	}
}

func TestDownloadURLSSRFAndRedirectDefense(t *testing.T) {
	svc := newTestControlService(t)
	ctx := context.Background()
	work := t.TempDir()

	// 1. Reject private, loopback, metadata, IPv6 loopback/link-local, and non-HTTP schemes.
	blockedURLs := []string{
		"http://127.0.0.1/secret",
		"http://localhost/secret",
		"http://10.0.0.1/internal",
		"http://172.16.0.5/internal",
		"http://192.168.1.10/internal",
		"http://169.254.169.254/latest/meta-data/",
		"http://[::1]/secret",
		"http://[fe80::1]/secret",
		"http://[::ffff:169.254.169.254]/latest/meta-data/",
		"http://metadata.google.internal/computeMetadata/v1/",
	}
	for _, u := range blockedURLs {
		_, err := svc.DownloadURL(ctx, DownloadURLRequest{
			URL:             u,
			DestinationPath: filepath.Join(work, "out.bin"),
		})
		if status.Code(err) != codes.PermissionDenied {
			t.Errorf("DownloadURL(%q): expected PermissionDenied (SSRF), got %v", u, err)
		}
	}

	if _, err := svc.DownloadURL(ctx, DownloadURLRequest{
		URL:             "file:///etc/passwd",
		DestinationPath: filepath.Join(work, "out.bin"),
	}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("expected InvalidArgument for file:// scheme, got %v", err)
	}

	// 2. Redirect to metadata IP 169.254.169.254 must be blocked on redirect!
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect-ssrf":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
		case "/redirect-loop":
			http.Redirect(w, r, "http://public.example.test/redirect-loop", http.StatusFound)
		case "/ok":
			_, _ = w.Write([]byte("trusted-artifact-body"))
		case "/big":
			_, _ = w.Write([]byte(strings.Repeat("Z", 2048)))
		}
	}))
	defer srv.Close()

	// Route "public.example.test" to a public IP (93.184.216.34) for SSRF validation,
	// while the test dialer actually connects to the local httptest.Server!
	fakeLookup := func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "public.example.test" {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}
		return nil, fmt.Errorf("unexpected host %s", host)
	}
	testAddr := srv.Listener.Addr().String()
	fakeDial := func(dctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(dctx, network, testAddr)
	}

	// Redirect to 169.254.169.254 must fail with PermissionDenied!
	_, err := svc.downloadURLWithDialer(ctx, DownloadURLRequest{
		URL:             "http://public.example.test/redirect-ssrf",
		DestinationPath: filepath.Join(work, "redir.bin"),
	}, fakeLookup, fakeDial)
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied on SSRF redirect, got %v", err)
	}

	// Max redirects exceeded must fail.
	_, err = svc.downloadURLWithDialer(ctx, DownloadURLRequest{
		URL:             "http://public.example.test/redirect-loop",
		DestinationPath: filepath.Join(work, "loop.bin"),
		MaxRedirects:    2,
	}, fakeLookup, fakeDial)
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("expected FailedPrecondition on max_redirects, got %v", err)
	}

	// Max bytes exceeded must fail with ResourceExhausted.
	_, err = svc.downloadURLWithDialer(ctx, DownloadURLRequest{
		URL:             "http://public.example.test/big",
		DestinationPath: filepath.Join(work, "big.bin"),
		MaxBytes:        512,
	}, fakeLookup, fakeDial)
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("expected ResourceExhausted on max_bytes, got %v", err)
	}

	// Valid public download with matching SHA-256 succeeds!
	wantSum := sha256.Sum256([]byte("trusted-artifact-body"))
	wantHex := hex.EncodeToString(wantSum[:])
	okDest := filepath.Join(work, "ok.bin")
	resp, err := svc.downloadURLWithDialer(ctx, DownloadURLRequest{
		URL:             "http://public.example.test/ok",
		DestinationPath: okDest,
		ExpectedSHA256:  wantHex,
	}, fakeLookup, fakeDial)
	if err != nil {
		t.Fatalf("valid DownloadURL failed: %v", err)
	}
	if resp.SHA256 != wantHex || resp.BytesWritten != uint64(len("trusted-artifact-body")) {
		t.Fatalf("unexpected download response: %+v", resp)
	}
}

type fakeExecStream struct {
	grpc.ServerStream
	ctx  context.Context
	msgs []*agentv1.ExecResponse
}

func (f *fakeExecStream) Context() context.Context { return f.ctx }
func (f *fakeExecStream) Send(m *agentv1.ExecResponse) error {
	f.msgs = append(f.msgs, m)
	return nil
}

func TestRecycleBinAndBuiltinExecDispatch(t *testing.T) {
	svc := newTestControlService(t)
	ctx := context.Background()
	work := t.TempDir()

	// Protected system paths must never be trashed.
	for _, p := range []string{"/", "/etc", "/usr"} {
		_, err := svc.TrashFiles(ctx, TrashFilesRequest{
			Items: []TrashItemSpec{{ID: "tr_protected01", Path: p}},
		})
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("TrashFiles(%q): expected PermissionDenied, got %v", p, err)
		}
	}

	// Normal trash -> restore -> trash -> delete via BuiltinFileOpsCmd over Exec!
	target := filepath.Join(work, "notes.txt")
	if err := os.WriteFile(target, []byte("important"), 0o644); err != nil {
		t.Fatal(err)
	}

	payload, _ := json.Marshal(TrashFilesRequest{
		Items: []TrashItemSpec{{ID: "tr_item_0001", Path: target}},
	})
	stream := &fakeExecStream{ctx: ctx}
	if err := svc.Exec(&agentv1.ExecRequest{
		Argv:  []string{BuiltinFileOpsCmd, "trash"},
		Stdin: payload,
	}, stream); err != nil {
		t.Fatalf("Exec builtin trash: %v", err)
	}
	var trashResp TrashFilesResponse
	if len(stream.msgs) < 2 || json.Unmarshal(stream.msgs[0].GetStdout(), &trashResp) != nil || len(trashResp.Items) != 1 {
		t.Fatalf("unexpected trash exec output: %+v", stream.msgs)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("expected original file to be moved to trash")
	}

	// Restore back.
	if _, err := svc.RestoreTrash(ctx, RestoreTrashRequest{
		TrashPath:    trashResp.Items[0].TrashPath,
		OriginalPath: target,
	}); err != nil {
		t.Fatalf("RestoreTrash: %v", err)
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "important" {
		t.Fatalf("restored content mismatch: %v %q", err, b)
	}

	// DeleteTrash outside trashBase must be blocked.
	if _, err := svc.DeleteTrash(ctx, DeleteTrashRequest{TrashPaths: []string{target}}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("DeleteTrash outside trash dir: expected PermissionDenied, got %v", err)
	}
}

func TestValidateTrashDirAndEnvFallback(t *testing.T) {
	// Reject relative, traversal, and protected system directories.
	for _, bad := range []string{"relative/trash", "/", "/etc", "/usr", "/tmp/../etc", "/var/lib/opshub/trash\n"} {
		if _, err := ValidateTrashDir(bad); err == nil {
			t.Errorf("expected ValidateTrashDir(%q) to fail", bad)
		}
	}
	if clean, err := ValidateTrashDir(""); err != nil || clean != "" {
		t.Fatalf("empty trash dir should succeed as default: clean=%q err=%v", clean, err)
	}

	customDir := filepath.Join(t.TempDir(), "custom-trash")
	clean, err := ValidateTrashDir(customDir)
	if err != nil || clean != customDir {
		t.Fatalf("ValidateTrashDir(%q) failed: clean=%q err=%v", customDir, clean, err)
	}

	// OPSHUB_TRASH_DIR env var is honored when SetTrashDir was not explicitly called.
	t.Setenv("OPSHUB_TRASH_DIR", customDir)
	svc := New(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if got := svc.trashBaseDir(); got != customDir {
		t.Fatalf("expected trashBaseDir()=%q from OPSHUB_TRASH_DIR, got %q", customDir, got)
	}

	work := t.TempDir()
	sample := filepath.Join(work, "env-trash.txt")
	if err := os.WriteFile(sample, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	resp, err := svc.TrashFiles(context.Background(), TrashFilesRequest{
		Items: []TrashItemSpec{{ID: "tr_env_0001", Path: sample}},
	})
	if err != nil {
		t.Fatalf("TrashFiles with OPSHUB_TRASH_DIR: %v", err)
	}
	if len(resp.Items) != 1 || filepath.Dir(resp.Items[0].TrashPath) != customDir {
		t.Fatalf("expected file trashed under %q, got %+v", customDir, resp.Items)
	}
}
