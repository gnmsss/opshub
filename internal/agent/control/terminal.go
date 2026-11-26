package control

import (
	"errors"
	"os"
	"os/exec"
	"os/user"
	"regexp"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
)

type sizer interface {
	GetCols() uint32
	GetRows() uint32
}

// containerRef validates a container name or ID so it can't be mistaken for
// a docker CLI flag.
var containerRef = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

func winsize(s sizer) *pty.Winsize {
	cols, rows := s.GetCols(), s.GetRows()
	if cols == 0 || cols > 1000 {
		cols = 80
	}
	if rows == 0 || rows > 500 {
		rows = 24
	}
	return &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)}
}

func terminalEnv() []string {
	env := os.Environ()
	set := map[string]bool{}
	for _, kv := range env {
		for i := 0; i < len(kv); i++ {
			if kv[i] == '=' {
				set[kv[:i]] = true
				break
			}
		}
	}
	add := func(k, v string) {
		if !set[k] {
			env = append(env, k+"="+v)
		}
	}
	env = append(env, "TERM=xterm-256color", "COLORTERM=truecolor")
	add("HOME", homeDir())
	add("SHELL", loginShell())
	add("LANG", "C.UTF-8")
	add("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	if u, err := user.Current(); err == nil {
		add("USER", u.Username)
		add("LOGNAME", u.Username)
	}
	return env
}

func (s *Service) Terminal(stream agentv1.AgentControlService_TerminalServer) error {
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	start := first.GetStart()
	if start == nil {
		return status.Error(codes.InvalidArgument, "first message must be start")
	}

	shell := loginShell()
	cmd := exec.Command(shell, "-l")
	if c := start.GetContainer(); c != "" {
		if !containerRef.MatchString(c) {
			return status.Error(codes.InvalidArgument, "invalid container reference")
		}
		docker, err := exec.LookPath("docker")
		if err != nil {
			return status.Error(codes.FailedPrecondition, "docker CLI not found on this host")
		}
		shell = "docker exec " + c
		// Prefer bash inside the container, fall back to sh.
		cmd = exec.Command(docker, "exec", "-it", "-e", "TERM=xterm-256color", c,
			"sh", "-c", "if command -v bash >/dev/null 2>&1; then exec bash; else exec sh; fi")
	}
	cmd.Dir = homeDir()
	cmd.Env = terminalEnv()
	ptmx, err := pty.StartWithSize(cmd, winsize(start)) // also makes the shell a session leader
	if err != nil {
		return status.Errorf(codes.Internal, "start shell %s: %v", shell, err)
	}
	defer ptmx.Close()
	s.log.Info("terminal opened", "shell", shell, "pid", cmd.Process.Pid)

	var sendMu sync.Mutex
	send := func(r *agentv1.TerminalResponse) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		return stream.Send(r)
	}

	// PTY -> client
	outDone := make(chan struct{})
	go func() {
		defer close(outDone)
		buf := make([]byte, 32*1024)
		for {
			n, err := ptmx.Read(buf)
			if n > 0 {
				if send(&agentv1.TerminalResponse{Payload: &agentv1.TerminalResponse_Output{Output: append([]byte(nil), buf[:n]...)}}) != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	// client -> PTY
	go func() {
		for {
			msg, err := stream.Recv()
			if err != nil {
				return // stream closed; handled via stream.Context() below
			}
			switch p := msg.GetPayload().(type) {
			case *agentv1.TerminalRequest_Input:
				_, _ = ptmx.Write(p.Input)
			case *agentv1.TerminalRequest_Resize:
				_ = pty.Setsize(ptmx, winsize(p.Resize))
			}
		}
	}()

	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	select {
	case err := <-exited:
		// Let remaining output flush before reporting the exit code.
		select {
		case <-outDone:
		case <-time.After(time.Second):
		}
		code := 0
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		}
		s.log.Info("terminal exited", "pid", cmd.Process.Pid, "code", code)
		_ = send(&agentv1.TerminalResponse{Payload: &agentv1.TerminalResponse_ExitCode{ExitCode: int32(code)}})
		return nil
	case <-stream.Context().Done():
		// Client went away: hang up the whole session (shell + children).
		pgid := cmd.Process.Pid
		_ = syscall.Kill(-pgid, syscall.SIGHUP)
		select {
		case <-exited:
		case <-time.After(3 * time.Second):
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
			<-exited
		}
		s.log.Info("terminal closed by client", "pid", pgid)
		return stream.Context().Err()
	}
}
