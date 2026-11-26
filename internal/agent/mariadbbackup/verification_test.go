package mariadbbackup

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func evidenceFixture(t *testing.T) (Receipt, []byte, []byte) {
	t.Helper()
	emit := func(text string) []byte {
		var buf bytes.Buffer
		gz, err := gzip.NewWriterLevel(&buf, gzip.NoCompression)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = gz.Write([]byte(text)); err != nil || gz.Close() != nil {
			t.Fatal("could not create owned inert gzip")
		}
		return buf.Bytes()
	}
	a, b := emit("fixture AA"), emit("fixture BB")
	if bytes.Equal(a, b) || len(a) != len(b) {
		t.Fatal("expected independently valid equal-length substitutes")
	}
	sum := sha256.Sum256(a)
	scope := scopeHash(sha256.Sum256([]byte("loaded local immutable profile bytes")), 1, 2)
	return Receipt{
		Status: LocalPublished, Version: receiptVersion, Scope: scope,
		Archive: "opshub-mariadb-00000000000000000000000000000001.sql.gz",
		Bytes:   int64(len(a)), SHA256: hex.EncodeToString(sum[:]),
	}, a, b
}

func TestManualMariaDBVerificationReceiptScopeAndVersion(t *testing.T) {
	r, _, _ := evidenceFixture(t)
	temp, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	raw := string(temp) + "\n"
	if result, ok := readReceipt([]byte(raw), r.Scope, receiptVersion); !ok || result != r {
		t.Fatal("exact versioned success receipt refused")
	}
	for _, trial := range []string{
		strings.Replace(raw, `"version":1,`, "", 1),
		strings.Replace(raw, `"version":1`, `"version":2`, 1),
		strings.Replace(raw, `"version":1`, `"version":999,"version":1`, 1),
		strings.Replace(raw, `"version":1`, `"version":1,"nope":false`, 1),
		strings.Replace(raw, `"local_archive_published"`, `"local_archive_publication_unknown"`, 1),
		strings.Replace(raw, r.Archive, "../"+r.Archive, 1),
		strings.Replace(raw, r.SHA256, strings.Repeat("0", 64), 1),
		strings.TrimSuffix(raw, "\n"),
		raw + raw,
	} {
		if _, ok := readReceipt([]byte(trial), r.Scope, receiptVersion); ok {
			t.Fatal("invalid or ambiguous receipt accepted")
		}
	}
	for _, scope := range []string{
		scopeHash(sha256.Sum256([]byte("loaded local immutable profile bytes")), 1, 3),
		scopeHash(sha256.Sum256([]byte("loaded local immutable profile bytes")), 2, 2),
		scopeHash(sha256.Sum256([]byte("different profile bytes")), 1, 2),
	} {
		if _, ok := readReceipt([]byte(raw), scope, receiptVersion); ok {
			t.Fatal("receipt accepted for another configuration or archive directory identity")
		}
	}
}

func TestManualMariaDBVerificationRejectsEqualSizeReplacement(t *testing.T) {
	r, a, b := evidenceFixture(t)
	var staged bytes.Buffer
	if !copyReceiptBytes(t.Context(), &staged, bytes.NewReader(a), r) ||
		!verifyReceiptSnapshot(t.Context(), bytes.NewReader(staged.Bytes()), r, 64) ||
		!verifySnapshotGzip(t.Context(), bytes.NewReader(b), 64) {
		t.Fatal("fixture is not a valid single gzip member")
	}
	if copyReceiptBytes(t.Context(), new(bytes.Buffer), bytes.NewReader(b), r) ||
		verifyReceiptSnapshot(t.Context(), bytes.NewReader(b), r, 64) {
		t.Fatal("equal-length replacement satisfied the trusted receipt")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	crc := bytes.Clone(a)
	crc[len(crc)-8] ^= 1
	for _, x := range []struct {
		body []byte
		ctx  context.Context
		max  int64
	}{
		{a, canceled, 64}, {a, t.Context(), 5}, {a[:len(a)-1], t.Context(), 64},
		{crc, t.Context(), 64}, {append(bytes.Clone(a), b...), t.Context(), 64},
		{append(bytes.Clone(a), 0), t.Context(), 64},
	} {
		if verifyReceiptSnapshot(x.ctx, bytes.NewReader(x.body), r, x.max) {
			t.Fatal("unconfirmed snapshot must not be promoted")
		}
	}
}

func TestMariaDBStageDecodeChecksOriginalReceiptAndBound(t *testing.T) {
	r, original, changed := evidenceFixture(t)
	for _, test := range []struct {
		in    []byte
		limit int64
		pass  bool
	}{
		{original, 10, true}, {original, 9, false}, {changed, 10, false}, {original[:len(original)-1], 10, false},
	} {
		var dst bytes.Buffer
		n, ok := decodeReceiptSnapshot(t.Context(), bytes.NewReader(test.in), &dst, r, test.limit)
		if ok != test.pass || dst.Len() > int(test.limit) || ok && (n != 10 || dst.String() != "fixture AA") {
			t.Fatal("complete exact SQL or bounds violated")
		}
	}
}
