package backup

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"

	"opshub/internal/server/store"
)

var (
	errPostgresPreflightEvidence = errors.New("该 PostgreSQL 归档缺乏匹配的已确认发布证据")
	errPostgresPreflightArchive  = errors.New("PostgreSQL 归档字节或格式与已确认发布不符，或超出离线核验范围")
)

const maxPostgresPreflightExpanded int64 = 4 << 30

// preflightPostgresArchive checks an already-open private input stream against
// the matching ledger row. It never opens paths, calls an Agent, parses SQL,
// validates a destination, or hands over a verified stream for execution.
func (m *Manager) preflightPostgresArchive(ctx context.Context, target store.PostgresPublicationTarget, input io.Reader) error {
	evidence, err := m.store.PostgresPublicationEvidence(ctx, target)
	if err != nil {
		return errPostgresPreflightEvidence
	}
	if input == nil || checkPostgresArchive(ctx, input, evidence, maxPostgresPreflightExpanded) != nil {
		return errPostgresPreflightArchive
	}
	// A bounded inspection can take time. Observe current scope again; a
	// retired target during inspection is not a current match.
	current, err := m.store.PostgresPublicationEvidence(ctx, target)
	if err != nil || current != evidence {
		return errPostgresPreflightEvidence
	}
	return nil
}

type postgresPreflightSource struct {
	ctx context.Context
	in  io.Reader
}

func (r postgresPreflightSource) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.in.Read(p)
}

func checkPostgresArchive(ctx context.Context, input io.Reader, evidence store.PostgresPublicationEvidence, maxExpanded int64) error {
	if evidence.Bytes < 1 || evidence.Bytes > maxArchiveEvidenceSize || maxExpanded < 1 {
		return errPostgresPreflightArchive
	}
	// Hash the exact same compressed bytes fed to gzip, through at most
	// the published byte count plus a single trailing-data probe.
	limited := &io.LimitedReader{R: postgresPreflightSource{ctx, input}, N: evidence.Bytes + 1}
	sum := sha256.New()
	raw := bufio.NewReader(io.TeeReader(limited, sum))
	decoded, err := gzip.NewReader(raw)
	if err != nil {
		return errPostgresPreflightArchive
	}
	defer decoded.Close()
	decoded.Multistream(false)
	count, err := io.Copy(io.Discard, &io.LimitedReader{R: decoded, N: maxExpanded + 1})
	if err != nil || count < 1 || count > maxExpanded {
		return errPostgresPreflightArchive
	}
	if _, err := raw.ReadByte(); err != io.EOF || ctx.Err() != nil || limited.N != 1 || hex.EncodeToString(sum.Sum(nil)) != evidence.SHA256 {
		return errPostgresPreflightArchive
	}
	return nil
}
