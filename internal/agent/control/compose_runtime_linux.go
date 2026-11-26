package control

import (
	"context"
	"crypto/sha256"
	"debug/elf"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func checkComposeRuntime(ctx context.Context, socket string, digest [32]byte, daemonID string, stable bool) ComposeRuntimeStatus {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		return composeRuntimeUnsupported
	}
	f, before := openComposeRuntimeBinary(composeRuntimeBinary)
	if f == nil {
		return composeRuntimeBinaryUnverified
	}
	defer f.Close()
	if !checkedComposeBinary(ctx, f, before, digest) {
		return composeRuntimeBinaryUnverified
	}
	binaryStillHeld := func() bool {
		var after unix.Stat_t
		return ctx.Err() == nil && unix.Fstat(int(f.Fd()), &after) == nil && unchangedComposeBinary(before, after)
	}
	if stable {
		if observeStableComposeEngine(ctx, socket, daemonID, binaryStillHeld) {
			return ComposeRuntimeStablePeerObserved
		}
		return composeRuntimePeerUnverified
	}
	if !observeComposeEngine(ctx, socket, daemonID, dialRootComposeEngine) {
		return composeRuntimeEngineUnverified
	}
	if !binaryStillHeld() {
		return composeRuntimeBinaryUnverified
	}
	return ComposeRuntimeObserved
}

// Hold a no-follow metadata FD first, including for the final member.
// Never open devices, FIFOs or links for content access.
func openComposeRuntimePath(path string) (int, unix.Stat_t) {
	var st unix.Stat_t
	const pathFlags = unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return -1, st
	}
	fd, err := unix.Open("/", pathFlags|unix.O_DIRECTORY, 0)
	if err != nil {
		return -1, st
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if unix.Fstat(fd, &st) != nil || !trustedComposeMode(st, unix.S_IFDIR) || !localComposeFS(fd) {
			_ = unix.Close(fd)
			return -1, st
		}
		// Requiring the parent to be a directory also blocks a link in
		// the middle, as O_PATH|O_NOFOLLOW holds the link itself.
		child, err := unix.Openat(fd, part, pathFlags, 0)
		_ = unix.Close(fd)
		if err != nil {
			return -1, st
		}
		fd = child
	}

	if unix.Fstat(fd, &st) != nil {
		_ = unix.Close(fd)
		return -1, st
	}
	return fd, st
}

func openComposeRuntimeBinary(path string) (*os.File, unix.Stat_t) {
	fd, st := openComposeRuntimePath(path)
	if fd < 0 {
		return nil, st
	}
	defer unix.Close(fd)
	if !trustedComposeMode(st, unix.S_IFREG) || st.Nlink != 1 ||
		!localComposeFS(fd) || st.Mode&0111 == 0 || st.Size < 64 || st.Size > maxComposeBinary {
		return nil, st
	}
	proc, err := unix.Open("/proc/self/fd", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, st
	}
	defer unix.Close(proc)
	var fs unix.Statfs_t
	if unix.Fstatfs(proc, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return nil, st
	}
	binary, err := unix.Openat(proc, strconv.Itoa(fd), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, st
	}
	var opened unix.Stat_t
	_, capErr := unix.Fgetxattr(binary, "security.capability", nil)
	if unix.Fstat(binary, &opened) != nil || !unchangedComposeBinary(st, opened) || capErr != unix.ENODATA {
		_ = unix.Close(binary)
		return nil, st
	}
	return os.NewFile(uintptr(binary), "compose-runtime-binary"), st
}

const maxComposeBinary = 128 << 20

func localComposeFS(fd int) bool {
	var fs unix.Statfs_t
	if unix.Fstatfs(fd, &fs) != nil {
		return false
	}
	switch fs.Type {
	case unix.EXT4_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.OVERLAYFS_SUPER_MAGIC, unix.TMPFS_MAGIC:
		return true
	}
	return false
}

func trustedComposeMode(st unix.Stat_t, typ uint32) bool {
	return st.Uid == 0 && st.Mode&unix.S_IFMT == typ && st.Mode&(unix.S_ISUID|unix.S_ISGID|0022) == 0
}

func unchangedComposeBinary(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Uid == b.Uid && a.Mode == b.Mode &&
		a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}

func checkedComposeBinary(ctx context.Context, f *os.File, before unix.Stat_t, digest [32]byte) bool {
	h := sha256.New()
	// Check cancellation between bounded reads, including during hashing.
	n, err := io.Copy(h, io.LimitReader(composeRuntimeReader{ctx, f}, maxComposeBinary+1))
	if err != nil || n != before.Size || n > maxComposeBinary || [32]byte(h.Sum(nil)) != digest {
		return false
	}
	e, err := elf.NewFile(f)
	if err != nil {
		return false
	}
	defer e.Close()
	if e.Class != elf.ELFCLASS64 || e.Data != elf.ELFDATA2LSB || !(runtime.GOARCH == "amd64" && e.Machine == elf.EM_X86_64 || runtime.GOARCH == "arm64" && e.Machine == elf.EM_AARCH64) ||
		(e.Type != elf.ET_EXEC && e.Type != elf.ET_DYN) || e.Entry == 0 || len(e.Progs) == 0 {
		return false
	}
	loadableEntry := false
	for _, p := range e.Progs {
		if p.Type == elf.PT_INTERP || p.Type == elf.PT_DYNAMIC {
			return false
		}
		if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 && e.Entry >= p.Vaddr && e.Entry-p.Vaddr < p.Filesz && p.Off <= uint64(before.Size) && p.Filesz <= uint64(before.Size)-p.Off && p.Filesz <= p.Memsz {
			loadableEntry = true
		}
	}
	var after unix.Stat_t
	return loadableEntry && ctx.Err() == nil && unix.Fstat(int(f.Fd()), &after) == nil && unchangedComposeBinary(before, after)
}

type composeRuntimeReader struct {
	context.Context
	io.Reader
}

func (r composeRuntimeReader) Read(p []byte) (int, error) {
	if err := r.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}

func dialRootComposeEngine(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "unix" {
		return nil, errPinnedDockerSocket
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	c, ok := conn.(*net.UnixConn)
	if ok && rootComposePeer(c) {
		return c, nil
	}
	_ = conn.Close()
	return nil, errPinnedDockerSocket
}

func rootComposePeer(c *net.UnixConn) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	var cred *unix.Ucred
	var sockErr error
	err = raw.Control(func(fd uintptr) {
		cred, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	return err == nil && sockErr == nil && cred != nil && cred.Uid == 0 && cred.Pid > 0
}
