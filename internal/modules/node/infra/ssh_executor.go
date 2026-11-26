package infra

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"opshub/internal/modules/node/domain"
	"opshub/internal/server/hub"
	"opshub/internal/server/secret"
	"opshub/internal/server/sshconfig"
	"opshub/internal/server/store"
)

const sshCredentialPurpose = "opshub.ssh-connection.v1"

// ErrProtectedSSHPath is returned when an agentless SSH file mutation targets a critical system path.
var ErrProtectedSSHPath = errors.New("node/ssh: target is a protected system path")

// SSHTargetLoader resolves the stored SSHConnection and decrypts its bound credential.
type SSHTargetLoader interface {
	LoadSSHTarget(ctx context.Context, hostID string) (*store.SSHConnection, []byte, error)
}

// StoreSSHLoader loads encrypted SSH connections from *store.Store and decrypts them with *secret.Box.
type StoreSSHLoader struct {
	Store *store.Store
	Box   *secret.Box
}

// LoadSSHTarget returns the stored SSH connection and freshly decrypted credential bytes.
// Callers MUST clear the returned credential slice as soon as ssh.ClientConfig is constructed.
func (l *StoreSSHLoader) LoadSSHTarget(ctx context.Context, hostID string) (*store.SSHConnection, []byte, error) {
	if l == nil || l.Store == nil || l.Box == nil {
		return nil, nil, errors.New("node/ssh: store or secret box unavailable")
	}
	conn, err := l.Store.GetSSHConnection(ctx, hostID)
	if err != nil {
		return nil, nil, err
	}
	plain, err := l.Box.DecryptBound(secret.Binding{
		Purpose:  sshCredentialPurpose,
		ServerID: conn.ServerID,
		Revision: conn.Revision,
	}, conn.EncryptedCredential)
	if err != nil {
		return nil, nil, fmt.Errorf("node/ssh: decrypt credential: %w", err)
	}
	return conn, plain, nil
}

// SSHNodeExecutor implements domain.NodeExecutor over real golang.org/x/crypto/ssh
// using strict Ed25519 Host Key Pinning (never InsecureIgnoreHostKey).
type SSHNodeExecutor struct {
	loader      SSHTargetLoader
	dialTimeout time.Duration

	metricsMu   sync.RWMutex
	lastMetrics map[string]*hub.Metrics
}

// NewSSHNodeExecutor constructs an Agentless SSH NodeExecutor backed by loader.
func NewSSHNodeExecutor(loader SSHTargetLoader) *SSHNodeExecutor {
	return &SSHNodeExecutor{
		loader:      loader,
		dialTimeout: 10 * time.Second,
		lastMetrics: make(map[string]*hub.Metrics),
	}
}

// NewStoreSSHNodeExecutor builds an SSHNodeExecutor backed by *store.Store and *secret.Box.
func NewStoreSSHNodeExecutor(st *store.Store, box *secret.Box) *SSHNodeExecutor {
	return NewSSHNodeExecutor(&StoreSSHLoader{Store: st, Box: box})
}

// BuildPinnedSSHClientConfig constructs an *ssh.ClientConfig enforcing strict
// Ed25519 Host Key Pinning via sshconfig.ClientConfig (never InsecureIgnoreHostKey).
func BuildPinnedSSHClientConfig(conn *store.SSHConnection, plaintextCredential string) (*ssh.ClientConfig, error) {
	if conn == nil {
		return nil, sshconfig.ErrInvalid
	}
	v, err := sshconfig.Validate(conn.Host, conn.Port, conn.Username, conn.AuthType, conn.HostPublicKey, plaintextCredential)
	if err != nil {
		return nil, err
	}
	return sshconfig.ClientConfig(v, plaintextCredential)
}

// DialSSH opens a pinned Ed25519 SSH connection to hostID.
func (e *SSHNodeExecutor) DialSSH(ctx context.Context, hostID string) (*ssh.Client, error) {
	if e == nil || e.loader == nil {
		return nil, errors.New("node/ssh: ssh executor not configured")
	}
	if !domain.ValidServerID(hostID) {
		return nil, domain.ErrInvalidInput
	}
	conn, plain, err := e.loader.LoadSSHTarget(ctx, hostID)
	if err != nil {
		return nil, err
	}
	defer clear(plain)

	cfg, err := BuildPinnedSSHClientConfig(conn, string(plain))
	if err != nil {
		return nil, err
	}
	timeout := e.dialTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	cfg.Timeout = timeout

	addr := net.JoinHostPort(conn.Host, strconv.Itoa(conn.Port))
	dialer := &net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("node/ssh: dial %s: %w", addr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	} else {
		_ = rawConn.SetDeadline(time.Now().Add(timeout))
	}
	c, chans, reqs, err := ssh.NewClientConn(rawConn, addr, cfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	_ = rawConn.SetDeadline(time.Time{})
	return ssh.NewClient(c, chans, reqs), nil
}

// LastStatus returns the cached hub.Status from the most recent SSH metrics poll.
func (e *SSHNodeExecutor) LastStatus(hostID string) hub.Status {
	if e == nil {
		return hub.Status{}
	}
	e.metricsMu.RLock()
	m := e.lastMetrics[hostID]
	e.metricsMu.RUnlock()
	if m == nil {
		return hub.Status{}
	}
	return hub.Status{
		Online:  true,
		Metrics: m,
	}
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func buildSSHCommand(req domain.ExecRequest) (string, error) {
	argv := make([]string, 0, 1+len(req.Args))
	if req.Command != "" {
		argv = append(argv, req.Command)
	}
	argv = append(argv, req.Args...)
	if len(argv) == 0 {
		return "", domain.ErrInvalidInput
	}
	var b strings.Builder
	if wd := strings.TrimSpace(req.WorkDir); wd != "" {
		fmt.Fprintf(&b, "cd %s && ", shellQuote(wd))
	}
	if len(req.Env) > 0 {
		for k, v := range req.Env {
			if k == "" || strings.ContainsAny(k, " \t\r\n=;'\"") {
				continue
			}
			fmt.Fprintf(&b, "%s=%s ", k, shellQuote(v))
		}
	}
	for i, a := range argv {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(shellQuote(a))
	}
	return b.String(), nil
}

// Exec runs a bounded command on the remote SSH host and returns stdout, stderr, and exit code.
func (e *SSHNodeExecutor) Exec(ctx context.Context, hostID string, req domain.ExecRequest) (*domain.ExecResult, error) {
	return e.ExecWithStdin(ctx, hostID, req, nil)
}

// ExecWithStdin runs a command on the remote SSH host supplying stdin bytes.
func (e *SSHNodeExecutor) ExecWithStdin(ctx context.Context, hostID string, req domain.ExecRequest, stdin []byte) (*domain.ExecResult, error) {
	cmdStr, err := buildSSHCommand(req)
	if err != nil {
		return nil, err
	}
	client, err := e.DialSSH(ctx, hostID)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	defer sess.Close()

	var stdout, stderr bytes.Buffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr
	if len(stdin) > 0 {
		sess.Stdin = bytes.NewReader(stdin)
	}

	done := make(chan error, 1)
	go func() {
		done <- sess.Run(cmdStr)
	}()

	var runErr error
	select {
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		_ = sess.Close()
		return nil, ctx.Err()
	case runErr = <-done:
	}

	res := &domain.ExecResult{
		Stdout: stdout.Bytes(),
		Stderr: stderr.Bytes(),
	}
	if runErr != nil {
		var exitErr *ssh.ExitError
		if errors.As(runErr, &exitErr) {
			res.ExitCode = int32(exitErr.ExitStatus())
			return res, nil
		}
		return nil, runErr
	}
	return res, nil
}

var sshProtectedExact = map[string]bool{
	"/": true, "/bin": true, "/boot": true, "/dev": true, "/etc": true, "/home": true,
	"/lib": true, "/lib64": true, "/opt": true, "/proc": true, "/root": true, "/run": true,
	"/sbin": true, "/srv": true, "/sys": true, "/tmp": true, "/usr": true, "/var": true,
	"/etc/shadow": true, "/etc/gshadow": true, "/etc/passwd": true, "/etc/group": true,
	"/etc/sudoers": true, "/etc/ssh/sshd_config": true, "/etc/hosts": true, "/etc/fstab": true,
}

var sshProtectedSubtrees = []string{
	"/etc/sudoers.d", "/etc/ssh/sshd_config.d", "/etc/opshub",
	"/boot", "/proc", "/sys", "/dev", "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/lib", "/lib64",
}

// CheckProtectedPath enforces server-side critical path protection consistently
// for both Agentless SSH and cross-host file distribution.
func CheckProtectedPath(raw string) error {
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.ContainsRune(raw, 0) {
		return domain.ErrInvalidInput
	}
	clean := path.Clean(raw)
	if sshProtectedExact[clean] {
		return fmt.Errorf("%w: %s", ErrProtectedSSHPath, clean)
	}
	for _, tree := range sshProtectedSubtrees {
		if clean == tree || strings.HasPrefix(clean, tree+"/") {
			return fmt.Errorf("%w: %s", ErrProtectedSSHPath, clean)
		}
	}
	return nil
}

func validateAbsPath(raw string) (string, error) {
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.ContainsRune(raw, 0) {
		return "", domain.ErrInvalidInput
	}
	return path.Clean(raw), nil
}

func (e *SSHNodeExecutor) ReadFile(ctx context.Context, hostID, filePath string, maxSize int64) ([]byte, *domain.FileMeta, error) {
	clean, err := validateAbsPath(filePath)
	if err != nil {
		return nil, nil, err
	}
	if maxSize <= 0 {
		maxSize = 16 << 20
	}
	script := fmt.Sprintf(`set -e
p=%s
if [ ! -e "$p" ]; then echo "NOT_FOUND" >&2; exit 44; fi
if [ -d "$p" ]; then echo "IS_DIR" >&2; exit 45; fi
sz=$(wc -c < "$p" | tr -d ' ')
if [ "$sz" -gt %d ]; then echo "TOO_LARGE" >&2; exit 46; fi
base64 < "$p" | tr -d '\r\n'`, shellQuote(clean), maxSize)
	res, err := e.Exec(ctx, hostID, domain.ExecRequest{Command: "sh", Args: []string{"-c", script}})
	if err != nil {
		return nil, nil, err
	}
	switch res.ExitCode {
	case 0:
	case 44:
		return nil, nil, domain.ErrNotFound
	default:
		return nil, nil, fmt.Errorf("node/ssh read %s failed (exit %d): %s", clean, res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}
	data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(res.Stdout)))
	if err != nil {
		return nil, nil, fmt.Errorf("node/ssh decode file %s: %w", clean, err)
	}
	meta := &domain.FileMeta{
		Name: path.Base(clean),
		Path: clean,
		Size: int64(len(data)),
		Mode: 0o644,
	}
	return data, meta, nil
}

func (e *SSHNodeExecutor) WriteFile(ctx context.Context, hostID, filePath string, data []byte, mode uint32, overwrite bool) (*domain.FileMeta, error) {
	if err := CheckProtectedPath(filePath); err != nil {
		return nil, err
	}
	clean := path.Clean(filePath)
	if mode == 0 {
		mode = 0o644
	}
	overwriteFlag := "0"
	if overwrite {
		overwriteFlag = "1"
	}
	script := fmt.Sprintf(`set -e
p=%s
ow=%s
if [ -e "$p" ] && [ "$ow" != "1" ]; then echo "ALREADY_EXISTS" >&2; exit 47; fi
dir=$(dirname "$p")
mkdir -p "$dir"
tmp="${p}.opshub.tmp.$$"
trap 'rm -f "$tmp"' EXIT
cat > "$tmp"
chmod %04o "$tmp"
mv -f "$tmp" "$p"
trap - EXIT`, shellQuote(clean), overwriteFlag, mode&0o7777)

	res, err := e.ExecWithStdin(ctx, hostID, domain.ExecRequest{Command: "sh", Args: []string{"-c", script}}, data)
	if err != nil {
		return nil, err
	}
	if res.ExitCode == 47 {
		return nil, domain.ErrConflict
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("node/ssh write %s failed (exit %d): %s", clean, res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}
	return &domain.FileMeta{
		Name:    path.Base(clean),
		Path:    clean,
		Size:    int64(len(data)),
		Mode:    mode & 0o7777,
		ModTime: time.Now().Unix(),
	}, nil
}

func (e *SSHNodeExecutor) ListDir(ctx context.Context, hostID, dirPath string) ([]domain.FileMeta, error) {
	if strings.TrimSpace(dirPath) == "" {
		dirPath = "/"
	}
	clean, err := validateAbsPath(dirPath)
	if err != nil {
		return nil, err
	}
	// Portable directory listing using POSIX ls -la --full-time / stat where available.
	script := fmt.Sprintf(`set -e
p=%s
if [ ! -d "$p" ]; then echo "NOT_FOUND" >&2; exit 44; fi
if stat -c '%%n' / >/dev/null 2>&1; then
  for f in "$p"/* "$p"/.[!.]* "$p"/..?*; do
    [ -e "$f" ] || [ -L "$f" ] || continue
    stat -c '%%F|%%a|%%s|%%Y|%%U|%%G|%%n' "$f" 2>/dev/null || true
  done
else
  ls -la "$p"
fi`, shellQuote(clean))
	res, err := e.Exec(ctx, hostID, domain.ExecRequest{Command: "sh", Args: []string{"-c", script}})
	if err != nil {
		return nil, err
	}
	if res.ExitCode == 44 {
		return nil, domain.ErrNotFound
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("node/ssh list %s failed: %s", clean, strings.TrimSpace(string(res.Stderr)))
	}
	return parseSSHDirListing(clean, string(res.Stdout)), nil
}

func parseSSHDirListing(baseDir, output string) []domain.FileMeta {
	out := make([]domain.FileMeta, 0)
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "total ") {
			continue
		}
		if parts := strings.SplitN(line, "|", 7); len(parts) == 7 {
			ftype, modeStr, sizeStr, mtimeStr, owner, group, full := parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], parts[6]
			size, _ := strconv.ParseInt(sizeStr, 10, 64)
			mtime, _ := strconv.ParseInt(mtimeStr, 10, 64)
			modeVal, _ := strconv.ParseUint(modeStr, 8, 32)
			isDir := strings.Contains(strings.ToLower(ftype), "directory")
			isLink := strings.Contains(strings.ToLower(ftype), "symbolic link")
			out = append(out, domain.FileMeta{
				Name:       path.Base(full),
				Path:       full,
				Size:       size,
				Mode:       uint32(modeVal),
				ModeString: modeStr,
				ModTime:    mtime,
				IsDir:      isDir,
				IsSymlink:  isLink,
				Owner:      owner,
				Group:      group,
			})
			continue
		}
		// Fallback ls -la line parser
		fields := strings.Fields(line)
		if len(fields) >= 9 {
			name := strings.Join(fields[8:], " ")
			if name == "." || name == ".." {
				continue
			}
			size, _ := strconv.ParseInt(fields[4], 10, 64)
			out = append(out, domain.FileMeta{
				Name:       name,
				Path:       path.Join(baseDir, name),
				Size:       size,
				ModeString: fields[0],
				IsDir:      strings.HasPrefix(fields[0], "d"),
				IsSymlink:  strings.HasPrefix(fields[0], "l"),
				Owner:      fields[2],
				Group:      fields[3],
			})
		}
	}
	return out
}

func (e *SSHNodeExecutor) MakeDir(ctx context.Context, hostID, dirPath string) error {
	if err := CheckProtectedPath(dirPath); err != nil {
		return err
	}
	res, err := e.Exec(ctx, hostID, domain.ExecRequest{Command: "mkdir", Args: []string{"-p", path.Clean(dirPath)}})
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("node/ssh mkdir failed: %s", strings.TrimSpace(string(res.Stderr)))
	}
	return nil
}

func (e *SSHNodeExecutor) Rename(ctx context.Context, hostID, from, to string) error {
	if err := CheckProtectedPath(from); err != nil {
		return err
	}
	if err := CheckProtectedPath(to); err != nil {
		return err
	}
	res, err := e.Exec(ctx, hostID, domain.ExecRequest{Command: "mv", Args: []string{"-n", path.Clean(from), path.Clean(to)}})
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("node/ssh rename failed: %s", strings.TrimSpace(string(res.Stderr)))
	}
	return nil
}

func (e *SSHNodeExecutor) Remove(ctx context.Context, hostID string, paths []string) error {
	if len(paths) == 0 {
		return domain.ErrInvalidInput
	}
	cleanPaths := make([]string, 0, len(paths))
	for _, p := range paths {
		if err := CheckProtectedPath(p); err != nil {
			return err
		}
		cleanPaths = append(cleanPaths, path.Clean(p))
	}
	args := append([]string{"-rf", "--"}, cleanPaths...)
	res, err := e.Exec(ctx, hostID, domain.ExecRequest{Command: "rm", Args: args})
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("node/ssh remove failed: %s", strings.TrimSpace(string(res.Stderr)))
	}
	return nil
}

func (e *SSHNodeExecutor) Chmod(ctx context.Context, hostID, filePath string, mode uint32) error {
	if err := CheckProtectedPath(filePath); err != nil {
		return err
	}
	res, err := e.Exec(ctx, hostID, domain.ExecRequest{
		Command: "chmod",
		Args:    []string{fmt.Sprintf("%04o", mode&0o7777), path.Clean(filePath)},
	})
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("node/ssh chmod failed: %s", strings.TrimSpace(string(res.Stderr)))
	}
	return nil
}

// CollectMetrics polls lightweight Linux sysinfo metrics over SSH in a single round-trip.
func (e *SSHNodeExecutor) CollectMetrics(ctx context.Context, hostID string) (*hub.Metrics, []store.DiskMetricPoint, error) {
	probeScript := `echo "===LOAD==="; cat /proc/loadavg 2>/dev/null || true
echo "===UPTIME==="; cat /proc/uptime 2>/dev/null || true
echo "===MEM==="; cat /proc/meminfo 2>/dev/null || true
echo "===DF==="; df -B1 -P -T 2>/dev/null || df -k -P 2>/dev/null || true
echo "===DFI==="; df -i -P 2>/dev/null || true`
	res, err := e.Exec(ctx, hostID, domain.ExecRequest{Command: "sh", Args: []string{"-c", probeScript}})
	if err != nil {
		return nil, nil, err
	}
	m, disks := ParseLinuxSSHMetrics(hostID, string(res.Stdout), time.Now().UTC())
	e.metricsMu.Lock()
	e.lastMetrics[hostID] = m
	e.metricsMu.Unlock()
	return m, disks, nil
}

// ParseLinuxSSHMetrics parses the combined Linux /proc + df output into hub.Metrics and DiskMetricPoints.
func ParseLinuxSSHMetrics(serverID, raw string, now time.Time) (*hub.Metrics, []store.DiskMetricPoint) {
	sections := map[string][]string{}
	cur := ""
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "===") && strings.HasSuffix(trimmed, "===") {
			cur = strings.Trim(trimmed, "=")
			continue
		}
		if cur != "" && trimmed != "" {
			sections[cur] = append(sections[cur], trimmed)
		}
	}

	m := &hub.Metrics{
		CPUStatus:     "unavailable",
		MemoryStatus:  "unavailable",
		DiskStatus:    "unavailable",
		NetworkStatus: "unavailable",
		At:            now.UnixMilli(),
	}

	// Loadavg
	if lines := sections["LOAD"]; len(lines) > 0 {
		f := strings.Fields(lines[0])
		if len(f) >= 3 {
			m.Load1, _ = strconv.ParseFloat(f[0], 64)
			m.Load5, _ = strconv.ParseFloat(f[1], 64)
			m.Load15, _ = strconv.ParseFloat(f[2], 64)
		}
	}
	// Uptime
	if lines := sections["UPTIME"]; len(lines) > 0 {
		f := strings.Fields(lines[0])
		if len(f) >= 1 {
			if upF, err := strconv.ParseFloat(f[0], 64); err == nil && upF >= 0 {
				m.Uptime = uint64(upF)
			}
		}
	}
	// Memory (/proc/meminfo in kB)
	var memTotalKB, memAvailKB, memFreeKB uint64
	for _, line := range sections["MEM"] {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		val, _ := strconv.ParseUint(f[1], 10, 64)
		switch f[0] {
		case "MemTotal:":
			memTotalKB = val
		case "MemAvailable:":
			memAvailKB = val
		case "MemFree:":
			memFreeKB = val
		}
	}
	if memTotalKB > 0 {
		avail := memAvailKB
		if avail == 0 {
			avail = memFreeKB
		}
		if avail > memTotalKB {
			avail = memTotalKB
		}
		m.MemTotal = memTotalKB * 1024
		m.MemUsed = (memTotalKB - avail) * 1024
		m.MemoryStatus = "valid"
	}

	// Inodes map from df -i -P
	inodesByMount := map[string][2]uint64{}
	for i, line := range sections["DFI"] {
		if i == 0 && strings.HasPrefix(line, "Filesystem") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 6 {
			continue
		}
		tot, _ := strconv.ParseUint(f[1], 10, 64)
		used, _ := strconv.ParseUint(f[2], 10, 64)
		mp := f[5]
		inodesByMount[mp] = [2]uint64{tot, used}
	}

	// Disks from df -B1 -P -T
	tsMin := now.Unix() / 60 * 60
	points := make([]store.DiskMetricPoint, 0)
	for i, line := range sections["DF"] {
		if i == 0 && strings.HasPrefix(line, "Filesystem") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 7 {
			continue
		}
		dev, fsType := f[0], f[1]
		tot, err1 := strconv.ParseUint(f[2], 10, 64)
		used, err2 := strconv.ParseUint(f[3], 10, 64)
		mp := f[6]
		if err1 != nil || err2 != nil || tot == 0 {
			continue
		}
		lowerFS := strings.ToLower(fsType)
		if lowerFS == "tmpfs" || lowerFS == "devtmpfs" || lowerFS == "overlay" || lowerFS == "squashfs" {
			continue
		}
		ino := inodesByMount[mp]
		dm := hub.DiskMount{
			MountPoint:  mp,
			Device:      dev,
			FSType:      fsType,
			TotalBytes:  tot,
			UsedBytes:   used,
			InodesTotal: ino[0],
			InodesUsed:  ino[1],
		}
		m.DiskMounts = append(m.DiskMounts, dm)
		if mp == "/" {
			m.DiskTotal = tot
			m.DiskUsed = used
			m.DiskStatus = "valid"
		}
		points = append(points, store.DiskMetricPoint{
			OrgID:       "default",
			ServerID:    serverID,
			TS:          tsMin,
			MountPoint:  mp,
			Device:      dev,
			FSType:      fsType,
			TotalBytes:  int64(tot),
			UsedBytes:   int64(used),
			InodesTotal: int64(ino[0]),
			InodesUsed:  int64(ino[1]),
		})
	}
	return m, points
}

// SSHPTYSession represents an active interactive SSH PTY shell session.
type SSHPTYSession struct {
	client *ssh.Client
	sess   *ssh.Session
	stdin  io.WriteCloser
	stdout io.Reader
	once   sync.Once
}

// OpenPTY dials hostID with strict Ed25519 host key pinning and starts an interactive PTY shell.
func (e *SSHNodeExecutor) OpenPTY(ctx context.Context, hostID string, cols, rows int) (*SSHPTYSession, error) {
	if cols <= 0 {
		cols = 80
	}
	if rows <= 0 {
		rows = 24
	}
	client, err := e.DialSSH(ctx, hostID)
	if err != nil {
		return nil, err
	}
	sess, err := client.NewSession()
	if err != nil {
		_ = client.Close()
		return nil, err
	}
	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := sess.RequestPty("xterm-256color", rows, cols, modes); err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, fmt.Errorf("node/ssh request pty: %w", err)
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, err
	}
	pr, pw := io.Pipe()
	sess.Stdout = pw
	sess.Stderr = pw
	if err := sess.Shell(); err != nil {
		_ = pw.Close()
		_ = sess.Close()
		_ = client.Close()
		return nil, fmt.Errorf("node/ssh start shell: %w", err)
	}
	ps := &SSHPTYSession{
		client: client,
		sess:   sess,
		stdin:  stdin,
		stdout: pr,
	}
	go func() {
		<-ctx.Done()
		_ = ps.Close()
	}()
	go func() {
		_ = sess.Wait()
		_ = pw.Close()
	}()
	return ps, nil
}

func (p *SSHPTYSession) Read(b []byte) (int, error) {
	return p.stdout.Read(b)
}

func (p *SSHPTYSession) Write(b []byte) (int, error) {
	return p.stdin.Write(b)
}

func (p *SSHPTYSession) Resize(cols, rows int) error {
	if cols <= 0 || rows <= 0 {
		return nil
	}
	return p.sess.WindowChange(rows, cols)
}

func (p *SSHPTYSession) Close() error {
	var err error
	p.once.Do(func() {
		if p.stdin != nil {
			_ = p.stdin.Close()
		}
		if p.sess != nil {
			_ = p.sess.Close()
		}
		if p.client != nil {
			err = p.client.Close()
		}
	})
	return err
}
