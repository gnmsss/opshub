package mariadbbackup

import (
	"crypto/sha256"
	"io"
	"os"
	"runtime"
	"strconv"

	"golang.org/x/sys/unix"
)

// openLocal retains the authenticated executable and archive directory file
// descriptors. A later producer must use these handles from its own admission,
// not the printed preflight result, nor any pathname reopened after this check.
type localProfile struct {
	localConfiguration
	binaryFD, rootFD *os.File
}

func (s localProfile) close() {
	_ = s.binaryFD.Close()
	_ = s.rootFD.Close()
}

func CheckLocal(name string) Status {
	p, status := openLocal(name)
	if status != Ready {
		return status
	}
	defer p.close()
	ca, _, status := admitBackupSource(p.profile)
	if ca != nil {
		_ = ca.Close()
	}
	return status
}

type localConfiguration struct {
	profile
	fingerprint [sha256.Size]byte
}

func readLocalConfiguration(name string) (localConfiguration, bool) {
	// The manual tool does not act with the Agent daemon's privilege.
	if os.Geteuid() == 0 {
		return localConfiguration{}, false
	}
	f, st := openProtected(name, false, 0)
	if f == nil {
		return localConfiguration{}, false
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxProfileBytes+1))
	spec, ok := parseProfile(raw)
	if err != nil || !ok || !stillSame(f, st) || int64(len(raw)) != st.Size {
		return localConfiguration{}, false
	}
	return localConfiguration{spec, sha256.Sum256(raw)}, true
}

func openLocal(name string) (localProfile, Status) {
	return openLocalForRoot(name, "")
}

func openLocalForRoot(name, exactRoot string) (localProfile, Status) {
	spec, ok := readLocalConfiguration(name)
	if !ok || exactRoot != "" && spec.archiveRoot != exactRoot {
		return localProfile{}, ProfileRejected
	}
	if status := qualifyBackupProfile(spec.profile, runtime.GOOS, runtime.GOARCH); status != Ready {
		return localProfile{}, status
	}

	bin := openLocalExecutable(spec.binary, spec.binaryHash)
	if bin == nil {
		return localProfile{}, BinaryUnverified
	}
	root, _ := openProtected(spec.archiveRoot, true, uint32(os.Geteuid()))
	if root == nil {
		_ = bin.Close()
		return localProfile{}, RootRejected
	}
	if unix.Faccessat2(int(root.Fd()), "", unix.W_OK|unix.X_OK, unix.AT_EMPTY_PATH|unix.AT_EACCESS) != nil {
		_ = root.Close()
		_ = bin.Close()
		return localProfile{}, RootRejected
	}
	return localProfile{spec, bin, root}, Ready
}

func openLocalExecutable(name string, hash [sha256.Size]byte) *os.File {
	bin, st := openProtected(name, false, 0)
	if bin == nil {
		return nil
	}
	// Reject elevated executable metadata explicitly, even when bytes match.
	_, capErr := unix.Fgetxattr(int(bin.Fd()), "security.capability", nil)
	if st.Mode&0111 == 0 || capErr != unix.ENODATA ||
		unix.Faccessat2(int(bin.Fd()), "", unix.X_OK, unix.AT_EMPTY_PATH|unix.AT_EACCESS) != nil ||
		!verifyBinary(bin, st.Size, hash) || !stillSame(bin, st) {
		_ = bin.Close()
		return nil
	}
	return bin
}

func stillSame(f *os.File, before unix.Stat_t) bool {
	var now unix.Stat_t
	return unix.Fstat(int(f.Fd()), &now) == nil && before.Dev == now.Dev && before.Ino == now.Ino &&
		before.Size == now.Size && before.Nlink == now.Nlink && before.Mode == now.Mode &&
		before.Uid == now.Uid && before.Mtim == now.Mtim && before.Ctim == now.Ctim
}

func localFS(fd int) bool {
	var s unix.Statfs_t
	if unix.Fstatfs(fd, &s) != nil {
		return false
	}
	switch s.Type {
	case unix.EXT4_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.TMPFS_MAGIC, unix.OVERLAYFS_SUPER_MAGIC:
		return true
	}
	return false
}

func openProtected(name string, dir bool, uid uint32) (*os.File, unix.Stat_t) {
	var st unix.Stat_t
	parts, ok := pathParts(name)
	if !ok {
		return nil, st
	}
	const common = unix.O_NOFOLLOW | unix.O_NOCTTY | unix.O_CLOEXEC | unix.O_NONBLOCK
	parent, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|common, 0)
	if err != nil {
		return nil, st
	}
	proc := openProcFD()
	if proc < 0 {
		_ = unix.Close(parent)
		return nil, st
	}
	defer unix.Close(proc)
	for i, part := range parts {
		// Every ancestor (even the operator's storage path parents) must
		// be root-owned and not writable by group/other.
		if unix.Fstat(parent, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 || !localFS(parent) {
			_ = unix.Close(parent)
			return nil, st
		}
		last := i == len(parts)-1
		flags := unix.O_RDONLY | common
		if !last || dir {
			flags |= unix.O_DIRECTORY
		}
		// Before content access reject a device or non-regular type with a
		// metadata-only handle. Compare it to the next held handle.
		want := uint32(unix.S_IFDIR)
		if last && !dir {
			want = unix.S_IFREG
		}
		candidate, err := unix.Openat(parent, part, unix.O_PATH|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		var first unix.Stat_t
		if err != nil || unix.Fstat(candidate, &first) != nil || first.Mode&unix.S_IFMT != want || !localFS(candidate) {
			if candidate >= 0 {
				_ = unix.Close(candidate)
			}
			_ = unix.Close(parent)
			return nil, st
		}
		// Do not resolve the input pathname a second time. Linux follows our
		// own proc magic link to this exact open descriptor; compare anyway.
		fd, err := unix.Openat(proc, strconv.Itoa(candidate), flags&^unix.O_NOFOLLOW, 0)
		_ = unix.Close(candidate)
		_ = unix.Close(parent)
		if err != nil {
			return nil, st
		}
		if unix.Fstat(fd, &st) != nil || st.Dev != first.Dev || st.Ino != first.Ino || st.Mode != first.Mode ||
			st.Ctim != first.Ctim || !localFS(fd) {
			_ = unix.Close(fd)
			return nil, st
		}
		if !last {
			parent = fd
			continue
		}
		valid := st.Uid == uid && st.Mode&(unix.S_ISUID|unix.S_ISGID|unix.S_ISVTX|0022) == 0
		if dir {
			valid = valid && st.Mode&0777 == 0700
		} else {
			valid = valid && st.Nlink == 1 && st.Size > 0
		}
		if !valid {
			_ = unix.Close(fd)
			return nil, st
		}
		f := os.NewFile(uintptr(fd), "mariadb-backup-owned")
		if f == nil {
			_ = unix.Close(fd)
		}
		return f, st
	}
	_ = unix.Close(parent)
	return nil, st
}
