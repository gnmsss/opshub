package mariadbbackup

import (
	"bytes"
	"context"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// One deliberately conservative slot per explicitly provisioned installation.
// No receipt, endpoint, account, profile, certificate, or actor can rename it.
// There is no app operation to remove, overwrite, rotate, or settle this slot.
const restoreClaimDir = "/var/lib/opshub-mariadb-restore-claims"
const restoreClaimSlot = "dispatch-intent-v1"

type restoreClaimIdentity struct {
	dev uint64
	ino uint64
}

func claimRootMatches(dir int, expected restoreClaimIdentity) bool {
	var st unix.Stat_t
	var fs unix.Statfs_t
	if expected.dev == 0 || expected.ino == 0 || unix.Fstat(dir, &st) != nil ||
		uint64(st.Dev) != expected.dev || st.Ino != expected.ino || st.Mode != unix.S_IFDIR|0700 ||
		st.Uid != uint32(os.Geteuid()) || unix.Fstatfs(dir, &fs) != nil {
		return false
	}
	// Do not give the runtime gate a volatile or container-overlay fallback.
	// Stable backing storage and a trusted exclusive owner remain provisioner
	// responsibilities; the fs magic and fsync aren't a storage warranty.
	switch fs.Type {
	case unix.EXT4_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC:
		return true
	}
	return false
}

func (s *restoreInput) claimDispatchAt(ctx context.Context, dir int, expected restoreClaimIdentity) bool {
	if ctx.Err() != nil || !claimRootMatches(dir, expected) {
		return false
	}
	// Marker data binds only the admitted evidence, not configuration material.
	// Any existing inode at this name is a denial, regardless of content.
	r := s.receipt
	if !sha256LowerHex.MatchString(r.Scope) || !sha256LowerHex.MatchString(r.SHA256) ||
		r.Bytes < 1 || r.Bytes > maxArchiveBytes || s.policy.endpoint.Port() < 1024 {
		return false
	}
	payload := []byte(fmt.Sprintf("opshub-mariadb-dispatch-intent-v1\nscope=%s\nsha256=%s\nbytes=%d\nport=%d\n", r.Scope, r.SHA256, r.Bytes, s.policy.endpoint.Port()))
	return publishRestoreClaim(ctx, dir, payload)
}

// The anonymous inode is synced before linking. Any collision or uncertain
// publication prevents dispatch and this code never removes the marker.
func publishRestoreClaim(ctx context.Context, dir int, payload []byte) bool {
	if ctx.Err() != nil || len(payload) < 1 || len(payload) > 256 {
		return false
	}
	proc := openProcFD()
	if proc < 0 {
		return false
	}
	defer unix.Close(proc)
	fd, err := unix.Openat(dir, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if err != nil {
		return false
	}
	stage := os.NewFile(uintptr(fd), "mariadb-dispatch-intent")
	if stage == nil {
		unix.Close(fd)
		return false
	}
	defer stage.Close()
	if n, err := stage.Write(payload); err != nil || n != len(payload) {
		return false
	}
	size := int64(len(payload))
	if publishHeldArchive(ctx, dir, proc, stage, restoreClaimSlot, Receipt{Bytes: size}).Status != LocalPublished {
		return false
	}
	var held, named unix.Stat_t
	got := make([]byte, len(payload))
	n, err := stage.ReadAt(got, 0)
	return err == nil && n == len(payload) && bytes.Equal(payload, got) &&
		unix.Fstat(fd, &held) == nil && unix.Fstatat(dir, restoreClaimSlot, &named, unix.AT_SYMLINK_NOFOLLOW) == nil &&
		held == named && held.Mode == unix.S_IFREG|0400 && held.Nlink == 1 && held.Size == size &&
		ctx.Err() == nil
}
