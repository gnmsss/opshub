package domain

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func buildTarGz(t *testing.T, entries map[string]string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range entries {
		if err := tw.WriteHeader(&tar.Header{
			Name: name,
			Mode: 0o644,
			Size: int64(len(body)),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

func buildSqlGz(t *testing.T, content string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

func TestVerifyTarGzipAndFile(t *testing.T) {
	raw, digest := buildTarGz(t, map[string]string{"app/config.yaml": "port: 8080\n"})
	v := DefaultArchiveVerifier{}

	res := v.VerifyStream(context.Background(), bytes.NewReader(raw), VerifyOptions{
		Format:         FormatTarGzip,
		ExpectedBytes:  int64(len(raw)),
		ExpectedSHA256: digest,
	})
	if !res.OK() || res.Outcome != OutcomeDigestVerified || res.MemberCount != 1 {
		t.Fatalf("unexpected verify result: %+v", res)
	}

	// Wrong digest fails
	bad := v.VerifyStream(context.Background(), bytes.NewReader(raw), VerifyOptions{
		Format:         FormatTarGzip,
		ExpectedSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	})
	if bad.Outcome != OutcomeDigestMismatch {
		t.Fatalf("expected OutcomeDigestMismatch, got %+v", bad)
	}

	// Trailing multistream garbage rejected
	trailing := append(append([]byte(nil), raw...), raw...)
	tr := v.VerifyStream(context.Background(), bytes.NewReader(trailing), VerifyOptions{Format: FormatTarGzip})
	if tr.Outcome != OutcomeStructureInvalid {
		t.Fatalf("expected OutcomeStructureInvalid on multistream, got %+v", tr)
	}

	// File verification
	p := filepath.Join(t.TempDir(), "backup.tar.gz")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	fileRes := v.VerifyFile(context.Background(), p, VerifyOptions{
		Format:         FormatTarGzip,
		ExpectedBytes:  int64(len(raw)),
		ExpectedSHA256: digest,
	})
	if !fileRes.OK() {
		t.Fatalf("expected file verify OK, got %+v", fileRes)
	}
}

func TestVerifyGzipStreamAndCanonicalReceipt(t *testing.T) {
	raw, digest := buildSqlGz(t, "CREATE TABLE t(id INT);\n")
	v := DefaultArchiveVerifier{}

	res := v.VerifyStream(context.Background(), bytes.NewReader(raw), VerifyOptions{
		Format:         FormatGzip,
		ExpectedBytes:  int64(len(raw)),
		ExpectedSHA256: digest,
	})
	if !res.OK() || res.Outcome != OutcomeDigestVerified {
		t.Fatalf("unexpected gzip verify result: %+v", res)
	}

	// Empty gzip rejected
	emptyRaw, _ := buildSqlGz(t, "")
	emptyRes := v.VerifyStream(context.Background(), bytes.NewReader(emptyRaw), VerifyOptions{Format: FormatGzip})
	if emptyRes.Outcome != OutcomeStructureInvalid {
		t.Fatalf("expected OutcomeStructureInvalid for empty gzip, got %+v", emptyRes)
	}

	// Canonical receipt validation
	scope := ComputeScopeHash("opshub:backup-receipt:v1", sha256.Sum256([]byte("profile")), 1, 2)
	rec := BackupReceipt{
		Version: 1,
		Status:  "published",
		Scope:   scope,
		Archive: "db_20261125.sql.gz",
		Bytes:   int64(len(raw)),
		SHA256:  digest,
	}
	line, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	parsed, ok := ParseCanonicalReceipt(append(line, '\n'), 1, "published", scope, DefaultMaxCompressedBytes)
	if !ok || parsed != rec {
		t.Fatalf("expected valid canonical receipt, ok=%v parsed=%+v", ok, parsed)
	}
	// Extra field rejected
	nonCanonical := append([]byte(`{"extra":1,`), line[1:]...)
	if _, ok := ParseCanonicalReceipt(nonCanonical, 1, "published", scope, DefaultMaxCompressedBytes); ok {
		t.Fatalf("expected non-canonical receipt to be rejected")
	}
}
