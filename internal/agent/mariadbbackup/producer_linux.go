package mariadbbackup

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

const (
	minPasswordBytes = 16
	maxPasswordBytes = 128
	dumpDeadline     = 10 * time.Minute
)

func BackupLocal(ctx context.Context, name string) Receipt {
	return backupLocal(ctx, name, "", captureOptions)
}

func backupLocal(ctx context.Context, name, exactArchiveRoot string, optionsFor func(profile) *os.File) Receipt {
	decline := func(status Status) Receipt { return Receipt{Status: status} }
	p, status := openLocalForRoot(name, exactArchiveRoot)
	if status != Ready {
		return decline(status)
	}
	defer p.close()
	if p.username == "" || p.tlsCA == "" || ctx.Err() != nil {
		return decline(ProfileRejected)
	}
	ca, identity, sourceStatus := admitBackupSource(p.profile)
	if sourceStatus != Ready {
		return decline(sourceStatus)
	}
	defer ca.Close()

	root := int(p.rootFD.Fd())
	scope := scopeForRoot(p.fingerprint, root)
	if scope == "" {
		return decline(RootRejected)
	}
	var entropy [16]byte
	if _, err := rand.Read(entropy[:]); err != nil ||
		unix.Flock(root, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return decline(StageRejected)
	}
	archive := "opshub-mariadb-" + hex.EncodeToString(entropy[:]) + ".sql.gz"
	proc := openProcFD()
	if proc < 0 {
		return decline(StageRejected)
	}
	defer unix.Close(proc)
	fd, err := unix.Openat(root, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if err != nil {
		return decline(StageRejected)
	}
	stage := os.NewFile(uintptr(fd), "unpublished-mariadb-archive")
	if stage == nil {
		_ = unix.Close(fd)
		return decline(StageRejected)
	}
	defer stage.Close()
	if stage.Chmod(0600) != nil || !validStage(fd, 0, 0, 0600) {
		return decline(StageRejected)
	}
	if !time.Now().Before(identity.until) || ctx.Err() != nil {
		return decline(SourcePinRejected)
	}
	options := optionsFor(p.profile)
	if options == nil {
		return decline(PasswordRejected)
	}
	defer options.Close()
	dumpCtx, cancel := context.WithTimeout(ctx, dumpDeadline)
	defer cancel()
	dumpCtx, expire := context.WithDeadline(dumpCtx, identity.until)
	defer expire()
	if dumpCtx.Err() != nil {
		return decline(SourcePinRejected)
	}
	result, err := capture(dumpCtx, stage, maxDumpBytes, maxArchiveBytes, func(w io.Writer) error {
		// ExtraFiles are 3=sealed options, 4=admitted binary, 5=admitted CA.
		// Linux resolves the child process's own fd 4 for exec, never the
		// original binary path. All controls come from the local profile.
		cmd := exec.CommandContext(dumpCtx, "/proc/self/fd/4",
			"--defaults-file=/proc/self/fd/3",
			"--ssl", "--ssl-verify-server-cert", "--ssl-ca=/proc/self/fd/5", identity.option,
			"--single-transaction", "--quick", "--skip-lock-tables",
			"--databases", p.database,
		)
		cmd.Args[0] = "mariadb-dump"
		cmd.Dir = "/"
		cmd.Env = []string{"LC_ALL=C", "HOME=/nonexistent"}
		cmd.ExtraFiles = []*os.File{options, p.binaryFD, ca}
		cmd.Stdout = w
		cmd.Stderr = denyDiagnostics{}
		cmd.WaitDelay = 2 * time.Second
		return cmd.Run()
	})
	if err != nil {
		return decline(DumpUnconfirmed)
	}
	published := publishHeldArchive(dumpCtx, root, proc, stage, archive, result)
	if published.Status == LocalPublished {
		published.Version, published.Scope = p.receiptVersion(), scope
	}
	return published
}

func openProcFD() int {
	fd, err := unix.Open("/proc/self/fd", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	var fs unix.Statfs_t
	if err != nil || unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
		return -1
	}
	return fd
}

type databaseCAIdentity struct {
	der, key [sha256.Size]byte
	cert     *x509.Certificate
}

func openDatabaseCA(path string) (*os.File, databaseCAIdentity) {
	f, st := openProtected(path, false, 0)
	if f == nil {
		return nil, databaseCAIdentity{}
	}
	offset, seekErr := f.Seek(0, io.SeekCurrent)
	if seekErr != nil || offset != 0 {
		_ = f.Close()
		return nil, databaseCAIdentity{}
	}
	cert := readDBCA(f, st, time.Now())
	offset, seekErr = f.Seek(0, io.SeekStart)
	if cert == nil || seekErr != nil || offset != 0 {
		_ = f.Close()
		return nil, databaseCAIdentity{}
	}
	return f, databaseCAIdentity{sha256.Sum256(cert.Raw), sha256.Sum256(cert.RawSubjectPublicKeyInfo), cert}
}

func readDBCA(f *os.File, st unix.Stat_t, now time.Time) *x509.Certificate {
	if st.Size < 1 || st.Size > maxCABytes {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(f, maxCABytes+1))
	if err != nil || int64(len(b)) != st.Size || !stillSame(f, st) || !bytes.HasPrefix(b, []byte("-----BEGIN CERTIFICATE-----")) {
		return nil
	}
	blk, rest := pem.Decode(b)
	if blk == nil || len(blk.Headers) != 0 || blk.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 ||
		bytes.Count(b, []byte("-----BEGIN CERTIFICATE-----")) != 1 {
		return nil
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil || !validCurrentRoot(cert, now) {
		return nil
	}
	return cert
}

func captureOptions(p profile) *os.File {
	const fd = 3
	var s unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(fd, &s) != nil || s.Mode&unix.S_IFMT != unix.S_IFIFO ||
		unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.PIPEFS_MAGIC {
		return nil
	}
	if unix.SetNonblock(fd, true) != nil {
		_ = unix.Close(fd)
		return nil
	}
	pwFile := os.NewFile(fd, "mariadb-password-input")
	if pwFile == nil {
		_ = unix.Close(fd)
		return nil
	}
	defer pwFile.Close()
	if pwFile.SetReadDeadline(time.Now().Add(10*time.Second)) != nil {
		return nil
	}
	password, err := io.ReadAll(io.LimitReader(pwFile, maxPasswordBytes+1))
	defer clear(password)
	if err != nil || !safePassword(password) {
		return nil
	}
	return sealOptions(p, password)
}

func safePassword(raw []byte) bool {
	if len(raw) < minPasswordBytes || len(raw) > maxPasswordBytes {
		return false
	}
	for _, b := range raw {
		if !(b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '_' || b == '-') {
			return false
		}
	}
	return true
}

func sealOptions(p profile, pw []byte) *os.File {
	data := make([]byte, 0, 512)
	data = append(data, "[client]\nuser="...)
	data = append(data, p.username...)
	data = append(data, "\npassword="...)
	data = append(data, pw...)
	data = append(data, "\nhost="...)
	data = append(data, p.endpoint.Addr().String()...)
	data = append(data, "\nport="...)
	data = strconv.AppendUint(data, uint64(p.endpoint.Port()), 10)
	data = append(data, "\nprotocol=tcp\n"...)
	defer clear(data)
	fd, err := unix.MemfdCreate("opshub-mariadb-options", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil
	}
	f := os.NewFile(uintptr(fd), "sealed-mariadb-options")
	if f == nil {
		_ = unix.Close(fd)
		return nil
	}
	if f.Chmod(0600) == nil {
		if n, err := f.Write(data); err == nil && n == len(data) {
			if sealExactFile(f) {
				if off, err := f.Seek(0, io.SeekStart); err == nil && off == 0 {
					return f
				}
			}
		}
	}
	_ = f.Close()
	return nil
}

// Never emit or retain database diagnostics. Treat any diagnostic as an
// unconfirmed dump even if native exit status happens to be zero.
type denyDiagnostics struct{}

func (denyDiagnostics) Write([]byte) (int, error) { return 0, errCapture }

func validStage(fd int, size int64, links uint64, mode uint32) bool {
	var st unix.Stat_t
	return unix.Fstat(fd, &st) == nil && st.Mode == unix.S_IFREG|mode && st.Uid == uint32(os.Geteuid()) &&
		uint64(st.Nlink) == links && st.Size == size
}

func publishHeldArchive(ctx context.Context, root, proc int, f *os.File, name string, r Receipt) Receipt {
	fd := int(f.Fd())
	if ctx.Err() != nil || !validStage(fd, r.Bytes, 0, 0600) ||
		f.Chmod(0400) != nil || f.Sync() != nil || !validStage(fd, r.Bytes, 0, 0400) || ctx.Err() != nil {
		return Receipt{Status: StageRejected}
	}
	// A nonroot caller can link the exact unnamed inode via a verified
	// procfs FD directory. No source pathname, existing target replacement,
	// extra privilege or filesystem fallback. Do not unlink an uncertain name.
	err := unix.Linkat(proc, strconv.Itoa(fd), root, name, unix.AT_SYMLINK_FOLLOW)
	if errors.Is(err, unix.EEXIST) {
		return Receipt{Status: PublishCollision, Archive: name}
	}
	unknown := Receipt{Status: PublicationUnknown, Archive: name}
	if err != nil {
		return unknown
	}
	var named, held unix.Stat_t
	if unix.Fsync(root) != nil || unix.Fstatat(root, name, &named, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		unix.Fstat(fd, &held) != nil || named.Dev != held.Dev || named.Ino != held.Ino ||
		held.Mode != unix.S_IFREG|0400 || held.Uid != uint32(os.Geteuid()) || held.Nlink != 1 ||
		held.Size != r.Bytes || named.Mode != held.Mode || named.Ctim != held.Ctim || named.Size != held.Size {
		return unknown
	}
	return Receipt{Status: LocalPublished, Archive: name, Bytes: r.Bytes, SHA256: r.SHA256}
}
