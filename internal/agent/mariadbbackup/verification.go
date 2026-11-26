package mariadbbackup

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"regexp"
	"strings"
)

const receiptVersion = 1
const pinnedReceiptVersion = 2
const maxReceiptBytes = 1024

const (
	LocalSnapshotVerified Status = "local_archive_snapshot_verified"
	ReceiptRejected       Status = "local_trusted_receipt_rejected"
	SnapshotRejected      Status = "local_archive_snapshot_rejected"
)

type Verification struct {
	Status          Status `json:"status"`
	Archive         string `json:"archive,omitempty"`
	Bytes           int64  `json:"bytes,omitempty"`
	RestoreExecuted bool   `json:"restore_executed"`
}

var generatedArchive = regexp.MustCompile(`^opshub-mariadb-[0-9a-f]{32}\.sql\.gz$`)
var sha256LowerHex = regexp.MustCompile(`^[0-9a-f]{64}$`)

func scopeHash(profileSHA [sha256.Size]byte, dev, ino uint64) string {
	digest := sha256.New()
	_, _ = io.WriteString(digest, "opshub:mariadb-local-receipt:v1\x00")
	_, _ = digest.Write(profileSHA[:])
	var ids [16]byte
	binary.BigEndian.PutUint64(ids[0:8], dev)
	binary.BigEndian.PutUint64(ids[8:16], ino)
	_, _ = digest.Write(ids[:])
	return hex.EncodeToString(digest.Sum(nil))
}

// Only the exact producer JSON line is a versioned success receipt; no
// reinterpretation of unversioned output, duplicate keys, or unknown fields.
func readReceipt(raw []byte, scope string, expectedVersion int) (Receipt, bool) {
	var r Receipt
	if len(raw) == 0 || len(raw) > maxReceiptBytes ||
		(expectedVersion != receiptVersion && expectedVersion != pinnedReceiptVersion) ||
		json.Unmarshal(raw, &r) != nil || r.Status != LocalPublished || r.Version != expectedVersion ||
		!sha256LowerHex.MatchString(scope) || r.Scope != scope ||
		!generatedArchive.MatchString(r.Archive) || r.Bytes < 1 || r.Bytes > maxArchiveBytes ||
		!sha256LowerHex.MatchString(r.SHA256) || strings.Trim(r.SHA256, "0") == "" {
		return Receipt{}, false
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(raw, append(canonical, '\n')) {
		return Receipt{}, false
	}
	return r, true
}

type cancellableReader struct {
	ctx context.Context
	src io.Reader
}

func (r cancellableReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.src.Read(p)
}

func copyReceiptBytes(ctx context.Context, dst io.Writer, src io.Reader, receipt Receipt) bool {
	if receipt.Bytes < 1 || receipt.Bytes > maxArchiveBytes {
		return false
	}
	w := &exactWriter{dst: dst, sum: sha256.New(), max: receipt.Bytes}
	n, err := io.Copy(w, io.LimitReader(cancellableReader{ctx, src}, receipt.Bytes+1))
	return err == nil && !w.failed && ctx.Err() == nil && n == receipt.Bytes && w.n == receipt.Bytes &&
		hex.EncodeToString(w.sum.Sum(nil)) == receipt.SHA256
}

func verifySnapshotGzip(ctx context.Context, source io.Reader, maxRaw int64) bool {
	_, ok := decodeSnapshotGzip(ctx, source, io.Discard, maxRaw)
	return ok
}

func decodeSnapshotGzip(ctx context.Context, source io.Reader, sink io.Writer, maxRaw int64) (int64, bool) {
	if maxRaw < 1 || maxRaw > maxDumpBytes || sink == nil {
		return 0, false
	}
	raw := bufio.NewReader(cancellableReader{ctx, source})
	z, err := gzip.NewReader(raw)
	if err != nil {
		return 0, false
	}
	defer z.Close()
	z.Multistream(false)
	// Never write the sentinel byte for an oversize stream.
	n, err := io.Copy(sink, io.LimitReader(cancellableReader{ctx, z}, maxRaw))
	if err == nil && n == maxRaw {
		var b [1]byte
		if got, end := io.ReadFull(cancellableReader{ctx, z}, b[:]); got != 0 || end != io.EOF {
			return 0, false
		}
	}
	if err != nil || n < 1 || n > maxRaw {
		return 0, false
	}
	_, err = raw.ReadByte()
	if err != io.EOF || ctx.Err() != nil {
		return 0, false
	}
	return n, true
}

// Check the compressed SHA again as part of reading the sealed snapshot.
// Bytes observed while copying cannot substitute for post-seal evidence.
func verifyReceiptSnapshot(ctx context.Context, source io.Reader, r Receipt, maxRaw int64) bool {
	_, ok := decodeReceiptSnapshot(ctx, source, io.Discard, r, maxRaw)
	return ok
}

func decodeReceiptSnapshot(ctx context.Context, source io.Reader, sink io.Writer, r Receipt, maxRaw int64) (int64, bool) {
	if r.Bytes < 1 || r.Bytes > maxArchiveBytes {
		return 0, false
	}
	sum := sha256.New()
	bounded := &io.LimitedReader{R: source, N: r.Bytes + 1}
	n, ok := decodeSnapshotGzip(ctx, io.TeeReader(bounded, sum), sink, maxRaw)
	if !ok || bounded.N != 1 || hex.EncodeToString(sum.Sum(nil)) != r.SHA256 {
		return 0, false
	}
	return n, true
}
