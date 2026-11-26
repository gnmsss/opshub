package mariadbbackup

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
)

const (
	maxArchiveBytes = 64 << 20
	maxDumpBytes    = 256 << 20
)

const (
	LocalPublished     Status = "local_archive_published"
	PasswordRejected   Status = "local_password_input_rejected"
	TLSCARejected      Status = "local_database_ca_rejected"
	StageRejected      Status = "local_archive_stage_rejected"
	DumpUnconfirmed    Status = "local_dump_unconfirmed"
	PublishCollision   Status = "local_archive_name_collision"
	PublicationUnknown Status = "local_archive_publication_unknown"
)

type Receipt struct {
	Status  Status `json:"status"`
	Version int    `json:"version,omitempty"`
	Scope   string `json:"scope,omitempty"`
	// Opaque single basename, not a path. On uncertain publication it is
	// supplied solely to help independently check the candidate later.
	Archive string `json:"archive,omitempty"`
	Bytes   int64  `json:"bytes,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
}

var errCapture = errors.New("archive stream not confirmed")

type exactWriter struct {
	dst    io.Writer
	sum    hash.Hash
	n      int64
	max    int64
	failed bool
}

func (w *exactWriter) Write(p []byte) (int, error) {
	if w.failed || int64(len(p)) > w.max-w.n {
		w.failed = true
		return 0, errCapture
	}
	n, err := w.dst.Write(p)
	if n < 0 || n > len(p) {
		w.failed = true
		return 0, errCapture
	}
	w.n += int64(n)
	_, _ = w.sum.Write(p[:n])
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	w.failed = err != nil
	return n, err
}

type rawBound struct {
	dst    io.Writer
	n      int64
	max    int64
	failed bool
}

func (w *rawBound) Write(p []byte) (int, error) {
	if w.failed || int64(len(p)) > w.max-w.n {
		w.failed = true
		return 0, errCapture
	}
	n, err := w.dst.Write(p)
	w.n += int64(n)
	if n != len(p) && err == nil {
		err = io.ErrShortWrite
	}
	w.failed = err != nil
	return n, err
}

// Capture only in an unpublished sink. A failed, canceled or incomplete
// producer cannot yield a receipt. Hash exactly what the sink accepted,
// including gzip's header and trailer, with independent raw/gzip limits.
func capture(ctx context.Context, dst io.Writer, rawLimit, compressedLimit int64, produce func(io.Writer) error) (Receipt, error) {
	sink := &exactWriter{dst: dst, sum: sha256.New(), max: compressedLimit}
	gz := gzip.NewWriter(sink)
	raw := &rawBound{dst: gz, max: rawLimit}
	if ctx.Err() != nil {
		return Receipt{}, errCapture
	}
	err := produce(raw)
	closed := gz.Close()
	if err != nil || closed != nil || raw.failed || sink.failed || ctx.Err() != nil || raw.n <= 0 || sink.n <= 0 {
		return Receipt{}, errCapture
	}
	return Receipt{Bytes: sink.n, SHA256: hex.EncodeToString(sink.sum.Sum(nil))}, nil
}
