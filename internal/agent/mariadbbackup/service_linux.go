package mariadbbackup

import (
	"context"
	"io"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// BackupSystemdJob has no caller-supplied paths, options, password or socket.
// A service invocation must be pre-provisioned by the local administrator.
func BackupSystemdJob(ctx context.Context) Receipt {
	if ctx.Err() != nil || os.Getenv("CREDENTIALS_DIRECTORY") != serviceCredentials || !safeServiceProcess() {
		return Receipt{Status: ServiceContextRejected}
	}
	return backupLocal(ctx, serviceProfile, serviceArchives, systemdOptions)
}

func safeServiceProcess() bool {
	if os.Geteuid() == 0 || os.Getuid() != os.Geteuid() {
		return false
	}
	nnp, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	if err != nil || nnp != 1 {
		return false
	}
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var caps [2]unix.CapUserData
	var core unix.Rlimit
	if unix.Capget(&header, &caps[0]) != nil || caps != ([2]unix.CapUserData{}) ||
		unix.Getrlimit(unix.RLIMIT_CORE, &core) != nil || core.Cur != 0 || core.Max != 0 {
		return false
	}
	// Reject piped/socket core paths: the kernel's core-size limit on its
	// own cannot be used as an assurance about external crash collectors.
	f, err := os.OpenFile("/proc/sys/kernel/core_pattern", os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	var fs unix.Statfs_t
	if unix.Fstatfs(int(f.Fd()), &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return false
	}
	pattern, err := io.ReadAll(io.LimitReader(f, 512))
	return err == nil && fileCorePattern(pattern) && unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) == nil
}

func sealedCredentialMount(fd int) (uint64, bool) {
	var fs unix.Statfs_t
	id, ok := mountID(fd)
	return id, ok && unix.Fstatfs(fd, &fs) == nil &&
		(fs.Type == unix.TMPFS_MAGIC || fs.Type == unix.RAMFS_MAGIC) && fs.Flags&unix.ST_RDONLY != 0
}

func mountID(fd int) (uint64, bool) {
	var v unix.Statx_t
	err := unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_STATX_DONT_SYNC, unix.STATX_MNT_ID, &v)
	return v.Mnt_id, err == nil && v.Mask&unix.STATX_MNT_ID != 0 && v.Mnt_id > 0
}

func credentialPermissions(fd int, st unix.Stat_t, fileType uint32, permission uint16) bool {
	mode := uint32(permission) << 6
	uid := uint32(os.Geteuid())
	if st.Mode == fileType|mode && st.Uid == uid {
		return true
	}
	if st.Mode != (fileType|mode|uint32(permission)<<3) || st.Uid != 0 {
		return false
	}
	// ACL is consulted only in the delegated root-owned form. Accept
	// the named service UID+root, never supplemental group or world read.
	var raw [4 + 5*8]byte
	n, err := unix.Fgetxattr(fd, "system.posix_acl_access", raw[:])
	return err == nil && n == len(raw) && serviceUIDACL(raw[:], uid, permission)
}

func openServiceCredential() *os.File {
	const flags = unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_DIRECTORY
	// Path is fixed, each ancestor is opened relative to the held parent,
	// and only the root-owned non-writable prefix may host the unit mount.
	parent, err := unix.Open("/", flags, 0)
	if err != nil {
		return nil
	}
	defer func() { _ = unix.Close(parent) }()
	for _, part := range []string{"run", "credentials"} {
		var st unix.Stat_t
		if unix.Fstat(parent, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 {
			return nil
		}
		next, err := unix.Openat(parent, part, flags, 0)
		if err != nil {
			return nil
		}
		_ = unix.Close(parent)
		parent = next
	}
	var prefix unix.Stat_t
	if unix.Fstat(parent, &prefix) != nil || prefix.Uid != 0 || prefix.Mode&0022 != 0 {
		return nil
	}
	baseMount, ok := mountID(parent)
	if !ok {
		return nil
	}
	dir, err := unix.Openat(parent, serviceUnit, flags, 0)
	if err != nil {
		return nil
	}
	defer unix.Close(dir)
	unitMount, ok := sealedCredentialMount(dir)
	var dirStat unix.Stat_t
	if !ok || unitMount == baseMount || unix.Fstat(dir, &dirStat) != nil ||
		!credentialPermissions(dir, dirStat, unix.S_IFDIR, 5) {
		return nil
	}
	fd, err := unix.Openat2(dir, serviceCredentialName, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC | unix.O_NOFOLLOW,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 ||
		st.Size < minPasswordBytes || st.Size > maxPasswordBytes {
		return nil
	}
	proc := openProcFD()
	if proc < 0 {
		return nil
	}
	defer unix.Close(proc)
	n, err := unix.Openat(proc, strconv.Itoa(fd), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil
	}
	f := os.NewFile(uintptr(n), "protected-job-credential")
	if f == nil {
		_ = unix.Close(n)
		return nil
	}
	m, ok := sealedCredentialMount(n)
	if !ok || m != unitMount || !stillSame(f, st) || !credentialPermissions(n, st, unix.S_IFREG, 4) {
		_ = f.Close()
		return nil
	}
	return f
}

func systemdOptions(p profile) *os.File {
	f := openServiceCredential()
	if f == nil {
		return nil
	}
	defer f.Close()
	pw, err := io.ReadAll(io.LimitReader(f, maxPasswordBytes+1))
	defer clear(pw)
	if err != nil || !safePassword(pw) {
		return nil
	}
	return sealOptions(p, pw)
}
