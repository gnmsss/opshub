package mariadbbackup

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// CheckRestoreStaging qualifies a strong admission and stages its exact SQL
// bytes without ever giving them to a process, database or output stream.
func CheckRestoreStaging(ctx context.Context, profile, receipt, target string) RestoreAdmission {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	in, r := prepareRestoreAdmission(ctx, profile, receipt, target)
	if in == nil {
		return r
	}
	defer in.close()
	sql, size := in.stageSQL(ctx)
	if sql == nil {
		return RestoreAdmission{Status: RestoreStageRejected}
	}
	defer sql.Close()
	r.Status = RestoreSQLStagedOffline
	r.StagedBytes = size
	return r
}

// The caller owns the returned non-executable descriptor. Until full gzip
// validation, size limits and sealing succeed, no reader can obtain the SQL.
func (s *restoreInput) stageSQL(ctx context.Context) (*os.File, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.attempted || s.policy.version != 2 || s.receipt.Status != LocalPublished ||
		s.receipt.Version != pinnedReceiptVersion || s.receipt.Scope != s.policy.sourceScope ||
		s.receipt.Bytes < 1 || s.receipt.Bytes > maxArchiveBytes || ctx.Err() != nil ||
		!time.Now().Before(s.pinnedUntil) || !strongRestoreSnapshotValid(s.snapshot, s.receipt.Bytes) {
		return nil, 0
	}
	ctx, cancel := context.WithDeadline(ctx, s.pinnedUntil)
	defer cancel()
	fd, err := unix.MemfdCreate("opshub-mariadb-staged-data", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING|unix.MFD_NOEXEC_SEAL)
	if err != nil {
		return nil, 0
	}
	staged := os.NewFile(uintptr(fd), "mariadb-sql-data")
	if staged == nil {
		unix.Close(fd)
		return nil, 0
	}
	keep := false
	defer func() {
		if !keep {
			_ = staged.Close()
		}
	}()
	if staged.Chmod(0600) != nil || !validStage(fd, 0, 0, 0600) {
		return nil, 0
	}
	// Verify the exact protected receipt again while decompressing a SectionReader
	// over the actual held archive. On error, discard only this anonymous staging.
	count, ok := decodeReceiptSnapshot(ctx, io.NewSectionReader(s.snapshot, 0, s.receipt.Bytes), staged, s.receipt, maxDumpBytes)
	if !ok || !sealExactFile(staged) || !strongRestoreSnapshotValid(staged, count) {
		return nil, 0
	}
	if off, err := staged.Seek(0, io.SeekStart); err != nil || off != 0 || ctx.Err() != nil || !time.Now().Before(s.pinnedUntil) {
		return nil, 0
	}
	keep = true
	return staged, count
}

// A future native adapter must get the pin from its independently validated
// live connection, not the profile or rows printed by the SQL client.
type verifiedRestoreGuardSession interface {
	restoreGuardSession
	verifiedPeerLeaf() [sha256.Size]byte
}

// No production caller: this is the integrated boundary for a qualified
// adapter after disposable exclusive-target qualification. It cannot launch
// a process, authenticate, or execute against a DB on its own.
func (s *restoreInput) stageAndHandoff(ctx context.Context, expected restoreClaimIdentity, session verifiedRestoreGuardSession) restoreGuardOutcome {
	if os.Geteuid() == 0 || ctx.Err() != nil || session == nil {
		return restoreGuardDenied
	}
	stage, size := s.stageSQL(ctx)
	if stage == nil {
		return restoreGuardDenied
	}
	defer stage.Close()
	var challenge [16]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return restoreGuardDenied
	}
	dir, _ := openProtected(restoreClaimDir, true, uint32(os.Geteuid()))
	if dir == nil {
		return restoreGuardDispatchProtected
	}
	defer dir.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.attempted {
		return restoreGuardDispatchProtected
	}
	if s.closed || s.policy.version != 2 || session == nil || session.verifiedPeerLeaf() != s.policy.serverHash || s.policy.serverHash == ([sha256.Size]byte{}) ||
		ctx.Err() != nil || !time.Now().Before(s.pinnedUntil) || size < 1 || size > maxDumpBytes || !strongRestoreSnapshotValid(stage, size) {
		return restoreGuardDenied
	}
	ctx, cancel := context.WithDeadline(ctx, s.pinnedUntil)
	defer cancel()
	s.attempted = true
	if !s.claimDispatchAt(ctx, int(dir.Fd()), expected) {
		return restoreGuardDispatchProtected
	}
	result := handoffAfterRestoreGuard(ctx, session, io.NewSectionReader(stage, 0, size), size, s.policy.database, s.policy.username, hex.EncodeToString(challenge[:]))
	if result == restoreGuardDenied {
		return restoreGuardDispatchProtected
	}
	return result
}
