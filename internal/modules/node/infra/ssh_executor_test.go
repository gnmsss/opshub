package infra

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"opshub/internal/modules/node/domain"
	"opshub/internal/server/sshconfig"
	"opshub/internal/server/store"
)

type staticSSHLoader struct {
	conn *store.SSHConnection
	cred []byte
}

func (l *staticSSHLoader) LoadSSHTarget(_ context.Context, _ string) (*store.SSHConnection, []byte, error) {
	return l.conn, append([]byte(nil), l.cred...), nil
}

// startTestSSHServer starts an in-process Ed25519 SSH server on 127.0.0.1:0
// supporting exec requests and interactive PTY shell echo for testing.
func startTestSSHServer(t *testing.T, expectedUser, expectedPass string) (addr string, hostPubAuthorized string, cleanup func()) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	hostPin := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))

	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == expectedUser && string(pass) == expectedPass {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("invalid credentials")
		},
	}
	srvCfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	go func() {
		for {
			raw, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go handleTestSSHConn(raw, srvCfg)
		}
	}()

	return ln.Addr().String(), hostPin, func() { _ = ln.Close() }
}

func handleTestSSHConn(raw net.Conn, cfg *ssh.ServerConfig) {
	defer raw.Close()
	_, chans, reqs, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for chReq := range chans {
		if chReq.ChannelType() != "session" {
			_ = chReq.Reject(ssh.UnknownChannelType, "unknown channel type")
			continue
		}
		ch, requests, err := chReq.Accept()
		if err != nil {
			continue
		}
		go handleTestSSHSession(ch, requests)
	}
}

func handleTestSSHSession(ch ssh.Channel, in <-chan *ssh.Request) {
	defer ch.Close()
	for req := range in {
		switch req.Type {
		case "exec":
			if len(req.Payload) < 4 {
				_ = req.Reply(false, nil)
				return
			}
			cmdLen := int(req.Payload[0])<<24 | int(req.Payload[1])<<16 | int(req.Payload[2])<<8 | int(req.Payload[3])
			if 4+cmdLen > len(req.Payload) {
				_ = req.Reply(false, nil)
				return
			}
			cmdStr := string(req.Payload[4 : 4+cmdLen])
			_ = req.Reply(true, nil)
			cmd := exec.Command("sh", "-c", cmdStr)
			cmd.Stdin = ch
			cmd.Stdout = ch
			cmd.Stderr = ch.Stderr()
			err := cmd.Run()
			code := uint32(0)
			if err != nil {
				var ee *exec.ExitError
				if errors.As(err, &ee) {
					code = uint32(ee.ExitCode())
				} else {
					code = 1
				}
			}
			statusPayload := []byte{byte(code >> 24), byte(code >> 16), byte(code >> 8), byte(code)}
			_, _ = ch.SendRequest("exit-status", false, statusPayload)
			return
		case "pty-req", "window-change":
			_ = req.Reply(true, nil)
		case "shell":
			_ = req.Reply(true, nil)
			go func() {
				defer ch.Close()
				_, _ = io.WriteString(ch, "welcome-ssh-pty\r\n")
				buf := make([]byte, 256)
				for {
					n, err := ch.Read(buf)
					if n > 0 {
						_, _ = ch.Write(buf[:n])
						if bytes.Contains(buf[:n], []byte("exit")) {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func TestSSHNodeExecutor_StrictEd25519HostKeyPinning(t *testing.T) {
	addr, pinnedKey, cleanup := startTestSSHServer(t, "opsuser", "top-secret-pw")
	defer cleanup()

	host, portStr, _ := net.SplitHostPort(addr)
	var port int
	_, _ = fmt.Sscanf(portStr, "%d", &port)

	// 1. Valid pinned Ed25519 host key succeeds!
	goodExec := NewSSHNodeExecutor(&staticSSHLoader{
		conn: &store.SSHConnection{
			ServerID:      "ssh-srv-1",
			Name:          "ssh-node-1",
			Revision:      1,
			Host:          host,
			Port:          port,
			Username:      "opsuser",
			AuthType:      "password",
			HostPublicKey: pinnedKey,
		},
		cred: []byte("top-secret-pw"),
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	res, err := goodExec.Exec(ctx, "ssh-srv-1", domain.ExecRequest{Command: "echo", Args: []string{"hello-agentless-ssh"}})
	if err != nil {
		t.Fatalf("expected pinned SSH Exec to succeed, got: %v", err)
	}
	if res.ExitCode != 0 || strings.TrimSpace(string(res.Stdout)) != "hello-agentless-ssh" {
		t.Fatalf("unexpected Exec output: exit=%d stdout=%q stderr=%q", res.ExitCode, res.Stdout, res.Stderr)
	}

	// 2. HARD QA RED LINE: Mismatched/MITM Ed25519 host key MUST be rejected with sshconfig.ErrHostKey!
	wrongPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrongSSHPub, _ := ssh.NewPublicKey(wrongPub)
	wrongPin := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(wrongSSHPub)))

	mitmExec := NewSSHNodeExecutor(&staticSSHLoader{
		conn: &store.SSHConnection{
			ServerID:      "ssh-srv-1",
			Name:          "ssh-node-1",
			Revision:      1,
			Host:          host,
			Port:          port,
			Username:      "opsuser",
			AuthType:      "password",
			HostPublicKey: wrongPin,
		},
		cred: []byte("top-secret-pw"),
	})

	_, err = mitmExec.Exec(ctx, "ssh-srv-1", domain.ExecRequest{Command: "id"})
	if !errors.Is(err, sshconfig.ErrHostKey) {
		t.Fatalf("expected sshconfig.ErrHostKey on MITM/mismatched host key, got: %v", err)
	}
}

func TestSSHNodeExecutor_FileOpsProtectedPathsAndPTY(t *testing.T) {
	addr, pinnedKey, cleanup := startTestSSHServer(t, "opsuser", "top-secret-pw")
	defer cleanup()

	host, portStr, _ := net.SplitHostPort(addr)
	var port int
	_, _ = fmt.Sscanf(portStr, "%d", &port)

	exec := NewSSHNodeExecutor(&staticSSHLoader{
		conn: &store.SSHConnection{
			ServerID:      "ssh-srv-2",
			Name:          "ssh-node-2",
			Revision:      1,
			Host:          host,
			Port:          port,
			Username:      "opsuser",
			AuthType:      "password",
			HostPublicKey: pinnedKey,
		},
		cred: []byte("top-secret-pw"),
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Protected system paths MUST be rejected.
	if _, err := exec.WriteFile(ctx, "ssh-srv-2", "/etc/shadow", []byte("bad"), 0o600, true); !errors.Is(err, ErrProtectedSSHPath) {
		t.Fatalf("expected ErrProtectedSSHPath for /etc/shadow, got %v", err)
	}

	// WriteFile -> ReadFile -> ListDir -> Remove round-trip in isolated temp dir.
	tmpDir := t.TempDir()
	targetFile := filepath.Join(tmpDir, "config.yml")
	if _, err := exec.WriteFile(ctx, "ssh-srv-2", targetFile, []byte("port: 8080\n"), 0o644, true); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	got, meta, err := exec.ReadFile(ctx, "ssh-srv-2", targetFile, 1<<20)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(got) != "port: 8080\n" || meta == nil || meta.Name != "config.yml" {
		t.Fatalf("ReadFile mismatch: data=%q meta=%+v", string(got), meta)
	}
	entries, err := exec.ListDir(ctx, "ssh-srv-2", tmpDir)
	if err != nil {
		t.Fatalf("ListDir: %v", err)
	}
	if len(entries) == 0 {
		t.Fatalf("expected ListDir entries in %s", tmpDir)
	}
	if err := exec.Remove(ctx, "ssh-srv-2", []string{targetFile}); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if _, err := os.Stat(targetFile); !os.IsNotExist(err) {
		t.Fatalf("expected %s to be deleted", targetFile)
	}

	// Interactive SSH PTY session round-trip.
	pty, err := exec.OpenPTY(ctx, "ssh-srv-2", 80, 24)
	if err != nil {
		t.Fatalf("OpenPTY: %v", err)
	}
	defer pty.Close()
	buf := make([]byte, 256)
	n, err := pty.Read(buf)
	if err != nil || !strings.Contains(string(buf[:n]), "welcome-ssh-pty") {
		t.Fatalf("expected PTY banner, got %q err=%v", string(buf[:n]), err)
	}
	if err := pty.Resize(120, 40); err != nil {
		t.Fatalf("Resize: %v", err)
	}
	if _, err := pty.Write([]byte("uptime\n")); err != nil {
		t.Fatalf("PTY write: %v", err)
	}
	n, err = pty.Read(buf)
	if err != nil || !strings.Contains(string(buf[:n]), "uptime") {
		t.Fatalf("expected PTY echo, got %q err=%v", string(buf[:n]), err)
	}
}

func TestParseLinuxSSHMetrics(t *testing.T) {
	sample := `===LOAD===
0.42 0.35 0.28 1/120 4210
===UPTIME===
86412.55 170000.10
===MEM===
MemTotal:       16384000 kB
MemFree:         2048000 kB
MemAvailable:    8192000 kB
===DF===
Filesystem     Type     1B-blocks        Used   Available Capacity Mounted on
/dev/vda1      ext4   53687091200 10737418240 42949672960      20% /
/dev/vdb1      xfs   107374182400 21474836480 85899345920      20% /data
tmpfs          tmpfs   8388608000     1048576  8387559424       1% /run
===DFI===
Filesystem     Inodes  IUsed   IFree IUse% Mounted on
/dev/vda1     3276800 123456 3153344    4% /
/dev/vdb1     6553600  50000 6503600    1% /data
tmpfs         1000000    500  999500    1% /run
`
	m, pts := ParseLinuxSSHMetrics("ssh-1", sample, time.Unix(1700000123, 0))
	if m.MemoryStatus != "valid" || m.MemTotal != 16384000*1024 || m.MemUsed != 8192000*1024 {
		t.Fatalf("unexpected memory metrics: %+v", m)
	}
	if m.DiskStatus != "valid" || m.DiskTotal != 53687091200 {
		t.Fatalf("unexpected root disk metrics: %+v", m)
	}
	if len(pts) != 2 {
		t.Fatalf("expected 2 physical partitions (/ and /data, filtering tmpfs), got %d: %+v", len(pts), pts)
	}
	if pts[1].MountPoint != "/data" || pts[1].InodesUsed != 50000 || pts[1].InodesTotal != 6553600 {
		t.Fatalf("unexpected /data point: %+v", pts[1])
	}
}
