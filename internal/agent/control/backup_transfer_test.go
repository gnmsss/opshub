package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestDirectUploadAndDownloadOverHTTPAndCustomCA(t *testing.T) {
	dir := t.TempDir()
	payload := bytes.Repeat([]byte("opshub-backup-artifact-stream-"), 1024)
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	srcPath := filepath.Join(dir, "backup.tar.gz")
	if err := os.WriteFile(srcPath, payload, 0o600); err != nil {
		t.Fatalf("write src: %v", err)
	}

	var mu sync.Mutex
	stored := map[string][]byte{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPut:
			b, err := io.ReadAll(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			mu.Lock()
			stored[r.URL.Path] = b
			mu.Unlock()
			w.Header().Set("ETag", `"etag-`+r.URL.Path+`"`)
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			mu.Lock()
			b, ok := stored[r.URL.Path]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(b)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	// Encode test TLS server's certificate as PEM for custom CA verification.
	caPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: srv.Certificate().Raw,
	})

	// 1. Single PUT upload with custom CA succeeds and returns exact SHA-256.
	upRes, err := UploadBackupArtifactDirect(context.Background(), DirectUploadOptions{
		URL:            srv.URL + "/single.tar.gz",
		Headers:        map[string]string{"Content-Type": "application/gzip"},
		LocalPath:      srcPath,
		MaxBytes:       int64(len(payload)) + 1024,
		TimeoutSeconds: 30,
		CACertPEM:      caPEM,
	})
	if err != nil {
		t.Fatalf("UploadBackupArtifactDirect failed: %v", err)
	}
	if upRes.BytesSent != int64(len(payload)) || upRes.SHA256 != wantSHA || upRes.ETag == "" {
		t.Fatalf("unexpected upload result: %+v", upRes)
	}

	// 2. MaxBytes exceeded fails closed before uploading.
	if _, err := UploadBackupArtifactDirect(context.Background(), DirectUploadOptions{
		URL:       srv.URL + "/too-big.tar.gz",
		LocalPath: srcPath,
		MaxBytes:  100,
		CACertPEM: caPEM,
	}); err == nil || !strings.Contains(err.Error(), "exceeds max_bytes") {
		t.Fatalf("expected max_bytes error, got %v", err)
	}

	// 3. Symlink local_path is rejected.
	linkPath := filepath.Join(dir, "link.tar.gz")
	if err := os.Symlink(srcPath, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := UploadBackupArtifactDirect(context.Background(), DirectUploadOptions{
		URL:       srv.URL + "/link.tar.gz",
		LocalPath: linkPath,
		CACertPEM: caPEM,
	}); err == nil || !strings.Contains(err.Error(), "regular non-symlink") {
		t.Fatalf("expected symlink rejection, got %v", err)
	}

	// 4. Multipart PUT upload streams parts, collects ETags, and hashes full stream.
	mpRes, err := UploadBackupArtifactDirect(context.Background(), DirectUploadOptions{
		LocalPath: srcPath,
		MultipartPartURLs: []string{
			srv.URL + "/part1",
			srv.URL + "/part2",
			srv.URL + "/part3",
		},
		MultipartPartSize: 12000,
		TimeoutSeconds:    30,
		CACertPEM:         caPEM,
	})
	if err != nil {
		t.Fatalf("multipart upload failed: %v", err)
	}
	if mpRes.BytesSent != int64(len(payload)) || mpRes.SHA256 != wantSHA || len(mpRes.PartETags) != 3 {
		t.Fatalf("unexpected multipart result: %+v", mpRes)
	}
	reassembled := append(append(append([]byte{}, stored["/part1"]...), stored["/part2"]...), stored["/part3"]...)
	if !bytes.Equal(reassembled, payload) {
		t.Fatalf("reassembled multipart payload mismatch (%d vs %d)", len(reassembled), len(payload))
	}

	// 5. Direct download with matching SHA-256 writes atomically.
	destPath := filepath.Join(dir, "restored.tar.gz")
	dlRes, err := DownloadBackupArtifactDirect(context.Background(), DirectDownloadOptions{
		URL:            srv.URL + "/single.tar.gz",
		DestPath:       destPath,
		ExpectedSHA256: wantSHA,
		MaxBytes:       int64(len(payload)) + 1024,
		TimeoutSeconds: 30,
		CACertPEM:      caPEM,
	})
	if err != nil {
		t.Fatalf("DownloadBackupArtifactDirect failed: %v", err)
	}
	if dlRes.BytesWritten != int64(len(payload)) || dlRes.SHA256 != wantSHA {
		t.Fatalf("unexpected download result: %+v", dlRes)
	}
	gotBytes, err := os.ReadFile(destPath)
	if err != nil || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("downloaded file content mismatch: err=%v len=%d", err, len(gotBytes))
	}

	// 6. Download with mismatched SHA-256 fails closed and does NOT create dest file.
	badDest := filepath.Join(dir, "bad.tar.gz")
	if _, err := DownloadBackupArtifactDirect(context.Background(), DirectDownloadOptions{
		URL:            srv.URL + "/single.tar.gz",
		DestPath:       badDest,
		ExpectedSHA256: strings.Repeat("0", 64),
		CACertPEM:      caPEM,
	}); err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch error, got %v", err)
	}
	if _, err := os.Stat(badDest); !os.IsNotExist(err) {
		t.Fatalf("badDest should not exist after SHA-256 mismatch")
	}

	// 7. Download exceeding max_bytes fails closed.
	overDest := filepath.Join(dir, "over.tar.gz")
	if _, err := DownloadBackupArtifactDirect(context.Background(), DirectDownloadOptions{
		URL:       srv.URL + "/single.tar.gz",
		DestPath:  overDest,
		MaxBytes:  512,
		CACertPEM: caPEM,
	}); err == nil || !strings.Contains(err.Error(), "exceed") {
		t.Fatalf("expected max_bytes failure on download, got %v", err)
	}
}
