package control

import (
	"context"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// composePeerIdentity comes from the exact connected socket; neither a
// userspace PID lookup nor a shared anonymous-inode pidfd is sufficient.
type composePeerIdentity struct {
	file     *os.File
	dev, ino uint64
}

func (p composePeerIdentity) alive() bool {
	if p.file == nil {
		return false
	}
	fd := p.file.Fd()
	if fd > 1<<31-1 {
		return false
	}
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	n, err := unix.Poll(fds, 0)
	return err == nil && n == 0 && fds[0].Revents == 0
}

func composeUnixPeer(c *net.UnixConn, uid uint32) (composePeerIdentity, bool) {
	var out composePeerIdentity
	raw, err := c.SyscallConn()
	if err != nil {
		return out, false
	}
	fd := -1
	err = raw.Control(func(s uintptr) {
		cred, err := unix.GetsockoptUcred(int(s), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err != nil || cred == nil || cred.Uid != uid || cred.Pid <= 0 {
			return
		}
		peer, err := unix.GetsockoptInt(int(s), unix.SOL_SOCKET, unix.SO_PEERPIDFD)
		if err == nil {
			fd = peer
		}
	})
	if err != nil || fd < 0 {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
		return out, false
	}
	var fs unix.Statfs_t
	var st unix.Stat_t
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 ||
		unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.PID_FS_MAGIC ||
		unix.Fstat(fd, &st) != nil || st.Ino == 0 {
		_ = unix.Close(fd)
		return out, false
	}
	out = composePeerIdentity{file: os.NewFile(uintptr(fd), "compose-engine-peer"), dev: st.Dev, ino: st.Ino}
	if !out.alive() {
		_ = out.file.Close()
		return composePeerIdentity{}, false
	}
	return out, true
}

// composePeerAttempt retains one protected socket inode and one kernel peer
// identity for the whole bounded check. It is neither a listener nor a proxy.
// Failed attempts never rebaseline to a new socket or peer.
type composePeerAttempt struct {
	ctx        context.Context
	socket     string
	heldSocket *os.File
	socketID   os.FileInfo
	peer       composePeerIdentity
	dials      int
	failed     bool
}

func newComposePeerAttempt(ctx context.Context, socket string) *composePeerAttempt {
	if ctx.Err() != nil {
		return nil
	}
	// Reuse the same protected no-follow local walk as for the binary;
	// hold the socket inode with O_PATH (never open it for content).
	fd, st := openComposeRuntimePath(socket)
	if fd < 0 {
		return nil
	}
	f := os.NewFile(uintptr(fd), "compose-runtime-socket")
	if st.Uid != 0 || st.Nlink != 1 || st.Mode&unix.S_IFMT != unix.S_IFSOCK ||
		st.Mode&0002 != 0 || !localComposeFS(fd) {
		_ = f.Close()
		return nil
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil
	}
	return &composePeerAttempt{ctx: ctx, socket: socket, heldSocket: f, socketID: fi}
}

func (a *composePeerAttempt) socketStillPinned() bool {
	cur, err := pinnedSocketMetadata(a.socket)
	return err == nil && os.SameFile(a.socketID, cur) && cur.Mode() == a.socketID.Mode()
}

func (a *composePeerAttempt) open() (net.Conn, error) {
	reject := func() (net.Conn, error) {
		a.failed = true
		return nil, errPinnedDockerSocket
	}
	if a.failed || a.dials >= 2 || a.ctx.Err() != nil || !a.socketStillPinned() || (a.peer.file != nil && !a.peer.alive()) {
		return reject()
	}
	a.dials++
	// Predial synchronously before the HTTP transport gets the connection.
	var d net.Dialer
	c, err := d.DialContext(a.ctx, "unix", a.socket)
	if err != nil {
		return reject()
	}
	u, ok := c.(*net.UnixConn)
	if !ok {
		_ = c.Close()
		return reject()
	}
	p, ok := composeUnixPeer(u, 0)
	if !ok {
		_ = c.Close()
		return reject()
	}
	accept := a.ctx.Err() == nil && a.socketStillPinned() && a.peer.accepts(p)
	if !accept {
		_ = p.file.Close()
		_ = c.Close()
		return reject()
	}
	if a.peer.file == nil {
		a.peer = p
	} else {
		_ = p.file.Close()
	}
	return c, nil
}

func (p composePeerIdentity) accepts(candidate composePeerIdentity) bool {
	return candidate.alive() && (p.file == nil || (p.dev == candidate.dev && p.ino == candidate.ino && p.alive()))
}

func (a *composePeerAttempt) stillValid(reads int) bool {
	if a.failed || a.dials != reads || a.ctx.Err() != nil || !a.socketStillPinned() || !a.peer.alive() {
		a.failed = true
		return false
	}
	return true
}

func (a *composePeerAttempt) close() {
	a.failed = true
	_ = a.heldSocket.Close()
	if a.peer.file != nil {
		_ = a.peer.file.Close()
	}
}

func observeStableComposeEngine(ctx context.Context, socket, daemonID string, finish func() bool) bool {
	a := newComposePeerAttempt(ctx, socket)
	if a == nil {
		return false
	}
	defer a.close()
	return observeTwoComposeConnections(ctx, daemonID, a.open, a.stillValid) &&
		finish() && a.stillValid(2)
}
