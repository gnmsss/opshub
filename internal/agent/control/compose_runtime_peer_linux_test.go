package control

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

const composePeerNativeGate = "OPSHUB_COMPOSE_PEER_KERNEL_TEST"

func TestComposePeerKernelUsesSocketDerivedIdentity(t *testing.T) {
	if os.Getenv(composePeerNativeGate) != "1" {
		t.Skip("explicit isolated Linux AF_UNIX/pidfs test required")
	}
	d := t.TempDir()
	run := func(path string) *exec.Cmd {
		t.Helper()
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestComposePeerKernelFixtureChild$")
		cmd.Env = []string{"OPSHUB_COMPOSE_PEER_FIXTURE_SOCKET=" + path}
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err = cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = stdin.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() })
		ready := make(chan byte, 1)
		go func() { var b [1]byte; _, _ = stdout.Read(b[:]); ready <- b[0] }()
		select {
		case b := <-ready:
			if b != '+' {
				t.Fatal("synthetic Unix fixture could not create socket")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("synthetic Unix fixture startup timed out")
		}
		return cmd
	}
	read := func(path string, uid uint32) (composePeerIdentity, bool) {
		t.Helper()
		c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return composeUnixPeer(c, uid)
	}
	path := filepath.Join(d, "peer.sock")
	childA := run(path)
	ua := uint32(os.Geteuid())
	held, ok := read(path, ua)
	if !ok {
		t.Fatal("kernel AF_UNIX peer pidfs identity unavailable")
	}
	defer held.file.Close()
	same, ok := read(path, ua)
	if !ok || !held.accepts(same) {
		t.Fatal("same live socket peer did not match")
	}
	_ = same.file.Close()
	if _, ok := read(path, ua+1); ok {
		t.Fatal("wrong peer UID was admitted")
	}
	if err := childA.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = childA.Wait()
	if held.alive() {
		t.Fatal("exited peer still marked live")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	} // isolated dead test child's socket only
	_ = run(path)
	other, ok := read(path, ua)
	if !ok {
		t.Fatal("replacement fixture missing identity")
	}
	defer other.file.Close()
	if held.dev == other.dev && held.ino == other.ino || held.accepts(other) {
		t.Fatal("replacement peer accepted")
	}
}

func TestComposePeerKernelFixtureChild(t *testing.T) {
	path := os.Getenv("OPSHUB_COMPOSE_PEER_FIXTURE_SOCKET")
	if path == "" {
		t.Skip("internal inert Unix socket fixture")
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal("no isolated AF_UNIX")
	}
	defer l.Close()
	_, _ = os.Stdout.Write([]byte{'+'})
	var b [1]byte
	_, _ = os.Stdin.Read(b[:])
}
