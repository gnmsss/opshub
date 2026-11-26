// Package domain defines backup archive integrity verification interfaces and
// reusable helpers extracted from OpsHub's backup verification pipeline.
package domain

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
)

const (
	DefaultMaxCompressedBytes int64 = 1 << 30 // 1 GiB
	DefaultMaxExpandedBytes   int64 = 4 << 30 // 4 GiB
	DefaultMaxTarMembers            = 100_000
	maxReceiptBytes                 = 1024
)

// BackupFormat classifies the archive envelope format of a backup artifact.
type BackupFormat string

const (
	FormatTarGzip BackupFormat = "tar.gz"
	FormatGzip    BackupFormat = "gz"
)

// VerifyOutcome is a finite verification classification.
type VerifyOutcome string

const (
	OutcomeVerified          VerifyOutcome = "structure_and_size_verified"
	OutcomeDigestVerified    VerifyOutcome = "structure_size_and_digest_verified"
	OutcomeDigestMismatch    VerifyOutcome = "sha256_mismatch"
	OutcomeSizeMismatch      VerifyOutcome = "size_mismatch"
	OutcomeStructureInvalid  VerifyOutcome = "structure_invalid"
	OutcomeLimitReached      VerifyOutcome = "verification_limit_reached"
	OutcomeUnsupportedFormat VerifyOutcome = "unsupported_format"
	OutcomeUnreadable        VerifyOutcome = "unreadable"
)

// VerifyOptions controls bounded archive/stream verification.
type VerifyOptions struct {
	Format             BackupFormat
	ExpectedBytes      int64 // 0 disables exact compressed-size check
	ExpectedSHA256     string
	MaxCompressedBytes int64
	MaxExpandedBytes   int64
	MaxMembers         int
}

// VerifyResult summarizes the verification evidence for one backup artifact.
type VerifyResult struct {
	Outcome         VerifyOutcome `json:"outcome"`
	CompressedBytes int64         `json:"compressed_bytes"`
	ExpandedBytes   int64         `json:"expanded_bytes"`
	MemberCount     int           `json:"member_count,omitempty"`
	SHA256          string        `json:"sha256,omitempty"`
}

// OK reports whether the artifact passed all requested structural and digest checks.
func (r VerifyResult) OK() bool {
	return r.Outcome == OutcomeVerified || r.Outcome == OutcomeDigestVerified
}

// ArchiveVerifier checks backup archive integrity without executing or extracting payloads.
type ArchiveVerifier interface {
	VerifyStream(ctx context.Context, src io.Reader, opts VerifyOptions) VerifyResult
	VerifyFile(ctx context.Context, path string, opts VerifyOptions) VerifyResult
}

// DefaultArchiveVerifier performs bounded single-pass gzip/tar integrity and SHA-256 verification.
type DefaultArchiveVerifier struct{}

var sha256HexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ValidSHA256Hex reports whether s is a non-zero 64-char lowercase SHA-256 hex digest.
func ValidSHA256Hex(s string) bool {
	return sha256HexRe.MatchString(s) && strings.Trim(s, "0") != ""
}

func (opts VerifyOptions) normalized() VerifyOptions {
	if opts.MaxCompressedBytes <= 0 {
		opts.MaxCompressedBytes = DefaultMaxCompressedBytes
	}
	if opts.MaxExpandedBytes <= 0 {
		opts.MaxExpandedBytes = DefaultMaxExpandedBytes
	}
	if opts.MaxMembers <= 0 {
		opts.MaxMembers = DefaultMaxTarMembers
	}
	return opts
}

// VerifyFile opens a regular local file and verifies its structure and optional SHA-256.
func (v DefaultArchiveVerifier) VerifyFile(ctx context.Context, path string, opts VerifyOptions) VerifyResult {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return VerifyResult{Outcome: OutcomeUnreadable}
	}
	f, err := os.Open(path)
	if err != nil {
		return VerifyResult{Outcome: OutcomeUnreadable}
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return VerifyResult{Outcome: OutcomeUnreadable}
	}
	if opts.ExpectedBytes > 0 && opened.Size() != opts.ExpectedBytes {
		return VerifyResult{Outcome: OutcomeSizeMismatch, CompressedBytes: opened.Size()}
	}
	return v.VerifyStream(ctx, f, opts)
}

// VerifyStream validates a compressed backup stream in a single pass with strict size/member budgets.
func (v DefaultArchiveVerifier) VerifyStream(ctx context.Context, src io.Reader, opts VerifyOptions) VerifyResult {
	if ctx == nil {
		ctx = context.Background()
	}
	if src == nil {
		return VerifyResult{Outcome: OutcomeUnreadable}
	}
	opts = opts.normalized()
	if opts.ExpectedSHA256 != "" && !ValidSHA256Hex(opts.ExpectedSHA256) {
		return VerifyResult{Outcome: OutcomeDigestMismatch}
	}
	if opts.ExpectedBytes < 0 {
		return VerifyResult{Outcome: OutcomeSizeMismatch}
	}
	if opts.ExpectedBytes > opts.MaxCompressedBytes {
		return VerifyResult{Outcome: OutcomeLimitReached}
	}

	limit := opts.MaxCompressedBytes
	if opts.ExpectedBytes > 0 && opts.ExpectedBytes < limit {
		limit = opts.ExpectedBytes
	}

	hasher := sha256.New()
	tee := io.TeeReader(src, hasher)
	compressed := &boundedReader{ctx: ctx, reader: tee, left: limit}

	var res VerifyResult
	switch opts.Format {
	case FormatTarGzip:
		res = verifyTarGzip(ctx, compressed, opts)
	case FormatGzip:
		res = verifyGzipPayload(ctx, compressed, opts)
	default:
		return VerifyResult{Outcome: OutcomeUnsupportedFormat}
	}

	res.CompressedBytes = compressed.n
	if !res.OK() {
		return res
	}
	if opts.ExpectedBytes > 0 && compressed.n != opts.ExpectedBytes {
		res.Outcome = OutcomeSizeMismatch
		return res
	}
	res.SHA256 = hex.EncodeToString(hasher.Sum(nil))
	if opts.ExpectedSHA256 != "" {
		if res.SHA256 != opts.ExpectedSHA256 {
			res.Outcome = OutcomeDigestMismatch
			return res
		}
		res.Outcome = OutcomeDigestVerified
	}
	return res
}

var errBudget = errors.New("verification budget exhausted")

type boundedReader struct {
	ctx           context.Context
	reader        io.Reader
	left          int64
	n             int64
	requireTarEnd bool
}

func (r *boundedReader) Read(p []byte) (int, error) {
	if r.ctx.Err() != nil {
		return 0, errBudget
	}
	if len(p) == 0 {
		return 0, nil
	}
	if int64(len(p)) > r.left+1 {
		p = p[:r.left+1]
	}
	n, err := r.reader.Read(p)
	r.n += int64(n)
	r.left -= int64(n)
	if r.left < 0 {
		return 0, errBudget
	}
	if err == io.EOF && r.requireTarEnd {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

func verifyTarGzip(ctx context.Context, compressed *boundedReader, opts VerifyOptions) VerifyResult {
	buf := bufio.NewReader(compressed)
	gz, err := gzip.NewReader(buf)
	if err != nil {
		return VerifyResult{Outcome: streamOutcome(ctx, err, compressed, opts.ExpectedBytes)}
	}
	defer gz.Close()
	gz.Multistream(false)

	plain := &boundedReader{ctx: ctx, reader: gz, left: opts.MaxExpandedBytes, requireTarEnd: true}
	tr := tar.NewReader(plain)
	var logical int64
	count := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			if count == 0 {
				return VerifyResult{Outcome: OutcomeStructureInvalid}
			}
			break
		}
		if errors.Is(err, tar.ErrInsecurePath) && hdr != nil {
			err = nil
		}
		if err != nil {
			return VerifyResult{Outcome: streamOutcome(ctx, err, compressed, opts.ExpectedBytes)}
		}
		if hdr.Size < 0 {
			return VerifyResult{Outcome: OutcomeStructureInvalid}
		}
		if count >= opts.MaxMembers || hdr.Size > opts.MaxExpandedBytes-logical {
			return VerifyResult{Outcome: OutcomeLimitReached}
		}
		logical += hdr.Size
		count++
	}
	plain.requireTarEnd = false
	var window [32 << 10]byte
	for {
		n, err := plain.Read(window[:])
		for _, b := range window[:n] {
			if b != 0 {
				return VerifyResult{Outcome: OutcomeStructureInvalid}
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return VerifyResult{Outcome: streamOutcome(ctx, err, compressed, opts.ExpectedBytes)}
		}
	}
	if plain.n%512 != 0 {
		return VerifyResult{Outcome: OutcomeStructureInvalid}
	}
	out := finishGzip(ctx, buf, compressed, opts.ExpectedBytes)
	return VerifyResult{
		Outcome:       out,
		ExpandedBytes: plain.n,
		MemberCount:   count,
	}
}

func verifyGzipPayload(ctx context.Context, compressed *boundedReader, opts VerifyOptions) VerifyResult {
	buf := bufio.NewReader(compressed)
	gz, err := gzip.NewReader(buf)
	if err != nil {
		return VerifyResult{Outcome: streamOutcome(ctx, err, compressed, opts.ExpectedBytes)}
	}
	defer gz.Close()
	gz.Multistream(false)

	plain := &boundedReader{ctx: ctx, reader: gz, left: opts.MaxExpandedBytes}
	n, err := io.Copy(io.Discard, plain)
	if err != nil {
		return VerifyResult{Outcome: streamOutcome(ctx, err, compressed, opts.ExpectedBytes)}
	}
	if n == 0 {
		return VerifyResult{Outcome: OutcomeStructureInvalid}
	}
	out := finishGzip(ctx, buf, compressed, opts.ExpectedBytes)
	return VerifyResult{
		Outcome:       out,
		ExpandedBytes: n,
	}
}

func finishGzip(ctx context.Context, buf *bufio.Reader, compressed *boundedReader, expectedBytes int64) VerifyOutcome {
	// Reject multistream / trailing bytes after the first gzip member.
	if _, err := buf.ReadByte(); err != io.EOF {
		if err == nil {
			return OutcomeStructureInvalid
		}
		return streamOutcome(ctx, err, compressed, expectedBytes)
	}
	if expectedBytes > 0 && compressed.n != expectedBytes {
		return OutcomeSizeMismatch
	}
	if ctx.Err() != nil {
		return OutcomeLimitReached
	}
	return OutcomeVerified
}

func streamOutcome(ctx context.Context, err error, compressed *boundedReader, expectedBytes int64) VerifyOutcome {
	var corrupt flate.CorruptInputError
	switch {
	case ctx.Err() != nil:
		return OutcomeLimitReached
	case expectedBytes > 0 && compressed.n > expectedBytes:
		return OutcomeSizeMismatch
	case errors.Is(err, errBudget):
		return OutcomeLimitReached
	case errors.As(err, &corrupt), errors.Is(err, gzip.ErrChecksum), errors.Is(err, gzip.ErrHeader),
		errors.Is(err, tar.ErrHeader), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return OutcomeStructureInvalid
	default:
		return OutcomeUnreadable
	}
}

// BackupReceipt is a canonical, versioned integrity receipt emitted by backup producers.
type BackupReceipt struct {
	Version int    `json:"version"`
	Status  string `json:"status"`
	Scope   string `json:"scope"`
	Archive string `json:"archive"`
	Bytes   int64  `json:"bytes"`
	SHA256  string `json:"sha256"`
}

// ComputeScopeHash binds a backup profile digest and storage target identity into a scope hash.
func ComputeScopeHash(namespace string, profileSHA [sha256.Size]byte, dev, ino uint64) string {
	digest := sha256.New()
	_, _ = io.WriteString(digest, namespace+"\x00")
	_, _ = digest.Write(profileSHA[:])
	var ids [16]byte
	binary.BigEndian.PutUint64(ids[0:8], dev)
	binary.BigEndian.PutUint64(ids[8:16], ino)
	_, _ = digest.Write(ids[:])
	return hex.EncodeToString(digest.Sum(nil))
}

// ParseCanonicalReceipt verifies that raw is an exact canonical JSON receipt
// matching expectedVersion, expectedStatus, and expectedScope with a valid SHA-256.
func ParseCanonicalReceipt(raw []byte, expectedVersion int, expectedStatus, expectedScope string, maxBytes int64) (BackupReceipt, bool) {
	if len(raw) == 0 || len(raw) > maxReceiptBytes || maxBytes < 1 {
		return BackupReceipt{}, false
	}
	var r BackupReceipt
	if json.Unmarshal(raw, &r) != nil {
		return BackupReceipt{}, false
	}
	if r.Version != expectedVersion || r.Status != expectedStatus ||
		!ValidSHA256Hex(expectedScope) || r.Scope != expectedScope ||
		r.Archive == "" || r.Bytes < 1 || r.Bytes > maxBytes || !ValidSHA256Hex(r.SHA256) {
		return BackupReceipt{}, false
	}
	canonical, err := json.Marshal(r)
	if err != nil {
		return BackupReceipt{}, false
	}
	trimmed := bytes.TrimSuffix(raw, []byte("\n"))
	if !bytes.Equal(trimmed, canonical) {
		return BackupReceipt{}, false
	}
	return r, true
}
