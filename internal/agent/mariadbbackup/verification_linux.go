package mariadbbackup

import (
	"context"
	"crypto/sha256"
	"io"
	"os"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

func scopeForRoot(profileSHA [sha256.Size]byte, dir int) string {
	var st unix.Stat_t
	if unix.Fstat(dir, &st) != nil || st.Ino == 0 || st.Mode != unix.S_IFDIR|0700 || st.Uid != uint32(os.Geteuid()) {
		return ""
	}
	return scopeHash(profileSHA, uint64(st.Dev), st.Ino)
}

func trustedReceipt(name, scope string, version int) (Receipt, bool) {
	f, before := openProtected(name, false, 0)
	if f == nil {
		return Receipt{}, false
	}
	defer f.Close()
	if before.Size < 1 || before.Size > maxReceiptBytes {
		return Receipt{}, false
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxReceiptBytes+1))
	if err != nil || int64(len(raw)) != before.Size || !stillSame(f, before) {
		return Receipt{}, false
	}
	return readReceipt(raw, scope, version)
}

func VerifyLocal(ctx context.Context, profileName, receiptName string) Verification {
	c, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	f, result := prepareLocalSnapshot(c, profileName, receiptName)
	if f != nil {
		_ = f.Close()
	}
	return result
}

// On success the only verified input is this sealed, rewound descriptor,
// not an on-disk name. Verification discards the handle; a separate future
// consumer would need its own authorization and use the handle directly.
func prepareLocalSnapshot(ctx context.Context, profileName, receiptName string) (*os.File, Verification) {
	decline := func(status Status) (*os.File, Verification) { return nil, Verification{Status: status} }
	p, ok := readLocalConfiguration(profileName)
	if !ok || p.username == "" || p.tlsCA == "" || ctx.Err() != nil {
		return decline(ProfileRejected)
	}
	root, _ := openProtected(p.archiveRoot, true, uint32(os.Geteuid()))
	if root == nil {
		return decline(RootRejected)
	}
	defer root.Close()
	parent := int(root.Fd())
	scope := scopeForRoot(p.fingerprint, parent)
	r, ok := trustedReceipt(receiptName, scope, p.receiptVersion())
	if !ok {
		return decline(ReceiptRejected)
	}

	snapshot := verifiedSnapshotAt(ctx, parent, r)
	if snapshot == nil {
		return decline(SnapshotRejected)
	}
	return snapshot, Verification{Status: LocalSnapshotVerified, Archive: r.Archive, Bytes: r.Bytes}
}

func verifiedSnapshotAt(ctx context.Context, parent int, r Receipt) *os.File {
	return snapshotWithExecPolicyAt(ctx, parent, r, false)
}

func strongRestoreSnapshotAt(ctx context.Context, parent int, r Receipt) *os.File {
	return snapshotWithExecPolicyAt(ctx, parent, r, true)
}

func snapshotWithExecPolicyAt(ctx context.Context, parent int, r Receipt, requireNoExec bool) *os.File {
	source, before := openArchiveFromRoot(parent, r)
	if source == nil {
		return nil
	}
	defer source.Close()
	flags := unix.MFD_CLOEXEC | unix.MFD_ALLOW_SEALING
	if requireNoExec {
		flags |= unix.MFD_NOEXEC_SEAL
	}
	// A strong admission never retries without NOEXEC, regardless of errno.
	dst, err := unix.MemfdCreate("opshub-mariadb-verified-archive", flags)
	if err != nil {
		return nil
	}
	snapshot := os.NewFile(uintptr(dst), "mariadb-archive-snapshot")
	if snapshot == nil {
		_ = unix.Close(dst)
		return nil
	}
	keep := false
	defer func() {
		if !keep {
			_ = snapshot.Close()
		}
	}()
	if snapshot.Chmod(0600) != nil || !copyReceiptBytes(ctx, snapshot, source, r) ||
		!stillSame(source, before) || !sealExactFile(snapshot) ||
		!validStage(int(snapshot.Fd()), r.Bytes, 0, 0600) ||
		requireNoExec && !strongRestoreSnapshotValid(snapshot, r.Bytes) ||
		!verifyReceiptSnapshot(ctx, io.NewSectionReader(snapshot, 0, r.Bytes), r, maxDumpBytes) {
		return nil
	}
	offset, err := snapshot.Seek(0, io.SeekStart)
	if err != nil || offset != 0 || ctx.Err() != nil {
		return nil
	}
	keep = true
	return snapshot
}

func openArchiveFromRoot(parent int, r Receipt) (*os.File, unix.Stat_t) {
	var st unix.Stat_t
	if !generatedArchive.MatchString(r.Archive) {
		return nil, st
	}
	fd, err := unix.Openat2(parent, r.Archive, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC | unix.O_NOFOLLOW,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return nil, st
	}
	defer unix.Close(fd)
	if unix.Fstat(fd, &st) != nil || st.Mode != unix.S_IFREG|0400 ||
		st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Size != r.Bytes {
		return nil, st
	}
	proc := openProcFD()
	if proc < 0 {
		return nil, st
	}
	defer unix.Close(proc)
	readFD, err := unix.Openat(proc, strconv.Itoa(fd), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, st
	}
	f := os.NewFile(uintptr(readFD), "mariadb-archive-input")
	if f == nil {
		_ = unix.Close(readFD)
		return nil, st
	}
	if !stillSame(f, st) {
		_ = f.Close()
		return nil, st
	}
	return f, st
}

const exactSnapshotSeals = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL

func sealExactFile(f *os.File) bool {
	if _, err := unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, exactSnapshotSeals); err != nil {
		return false
	}
	return hasExactSnapshotSeals(f)
}

func hasExactSnapshotSeals(f *os.File) bool {
	mask, err := unix.FcntlInt(f.Fd(), unix.F_GET_SEALS, 0)
	return err == nil && mask&exactSnapshotSeals == exactSnapshotSeals
}

// F_SEAL_EXEC plus a non-executable mode prevents readding execute bits;
// byte seals retain the exact verified payload and prohibit seal changes.
func strongRestoreSnapshotValid(f *os.File, size int64) bool {
	if f == nil || !validStage(int(f.Fd()), size, 0, 0600) {
		return false
	}
	flags, err := unix.FcntlInt(f.Fd(), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		return false
	}
	const required = exactSnapshotSeals | unix.F_SEAL_EXEC
	mask, err := unix.FcntlInt(f.Fd(), unix.F_GET_SEALS, 0)
	return err == nil && mask&required == required
}
