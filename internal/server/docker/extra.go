package docker

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/common/dockerpolicy"
)

// ---- stats ----

type Stats struct {
	CPUPercent float64 `json:"cpu_percent"`
	MemUsage   uint64  `json:"mem_usage"`
	MemLimit   uint64  `json:"mem_limit"`
	NetRx      uint64  `json:"net_rx"`
	NetTx      uint64  `json:"net_tx"`
}

func (c Client) stats(ctx context.Context, id string) (*Stats, error) {
	var raw struct {
		CPUStats struct {
			CPUUsage       struct{ TotalUsage uint64 } `json:"cpu_usage"`
			SystemCPUUsage uint64                      `json:"system_cpu_usage"`
			OnlineCPUs     uint64                      `json:"online_cpus"`
		} `json:"cpu_stats"`
		PreCPUStats struct {
			CPUUsage       struct{ TotalUsage uint64 } `json:"cpu_usage"`
			SystemCPUUsage uint64                      `json:"system_cpu_usage"`
		} `json:"precpu_stats"`
		MemoryStats struct {
			Usage uint64            `json:"usage"`
			Limit uint64            `json:"limit"`
			Stats map[string]uint64 `json:"stats"`
		} `json:"memory_stats"`
		Networks map[string]struct {
			RxBytes uint64 `json:"rx_bytes"`
			TxBytes uint64 `json:"tx_bytes"`
		} `json:"networks"`
	}
	if err := c.Do(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/stats?stream=false", nil, &raw); err != nil {
		return nil, err
	}
	s := &Stats{MemLimit: raw.MemoryStats.Limit}
	cpuDelta := float64(raw.CPUStats.CPUUsage.TotalUsage) - float64(raw.PreCPUStats.CPUUsage.TotalUsage)
	sysDelta := float64(raw.CPUStats.SystemCPUUsage) - float64(raw.PreCPUStats.SystemCPUUsage)
	if cpuDelta > 0 && sysDelta > 0 {
		cpus := float64(raw.CPUStats.OnlineCPUs)
		if cpus == 0 {
			cpus = 1
		}
		s.CPUPercent = cpuDelta / sysDelta * cpus * 100
	}
	// Same as `docker stats`: exclude page cache (cgroup v2: inactive_file,
	// cgroup v1: total_inactive_file).
	cache := raw.MemoryStats.Stats["inactive_file"]
	if v, ok := raw.MemoryStats.Stats["total_inactive_file"]; ok {
		cache = v
	}
	if raw.MemoryStats.Usage > cache {
		s.MemUsage = raw.MemoryStats.Usage - cache
	}
	for _, n := range raw.Networks {
		s.NetRx += n.RxBytes
		s.NetTx += n.TxBytes
	}
	return s, nil
}

// Stats samples the given containers concurrently. Containers that fail
// (e.g. stopped meanwhile) are omitted.
func (c Client) Stats(ctx context.Context, ids []string) map[string]*Stats {
	out := map[string]*Stats{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for _, id := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			if s, err := c.stats(ctx, id); err == nil {
				mu.Lock()
				out[id] = s
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return out
}

// ---- logs ----

var (
	ErrLogStreamTruncated = errors.New("Docker 日志流提前结束，最后一帧不完整")
	ErrLogFrameTooLarge   = errors.New("Docker 日志帧超过 16 MiB，已停止读取")
)

// Bound one in-flight non-TTY frame before allocating or buffering its
// payload. TTY output is passed through and does not use this frame limit.
const maxDockerLogFrame = 16 << 20

// Logs streams a container's logs to write. Non-TTY containers use Docker's
// multiplexed stream format, which is decoded here.
func (c Client) Logs(ctx context.Context, id string, tail int, follow bool, write func([]byte) error) error {
	logCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var info struct{ Config struct{ Tty bool } }
	raw, err := c.Inspect(logCtx, id)
	if err != nil {
		return err
	}
	_ = json.Unmarshal(raw, &info)

	q := url.Values{"stdout": {"1"}, "stderr": {"1"}, "tail": {strconv.Itoa(tail)}}
	if follow {
		q.Set("follow", "1")
	}
	s, err := c.Open(logCtx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/logs?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	if info.Config.Tty {
		for {
			b, err := s.Next()
			if len(b) > 0 {
				if werr := write(b); werr != nil {
					return werr
				}
			}
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return mapErr(err)
			}
		}
	}
	return readDockerLogFrames(&dockerLogChunks{next: s.Next}, write)
}

// dockerLogChunks joins the existing gRPC chunks without accumulating a
// second copy. Stream.Next returns either a data chunk or a terminal error.
type dockerLogChunks struct {
	next  func() ([]byte, error)
	chunk []byte
}

func (r *dockerLogChunks) Read(p []byte) (int, error) {
	for len(r.chunk) == 0 {
		chunk, err := r.next()
		if err != nil {
			return 0, err
		}
		r.chunk = chunk
	}
	n := copy(p, r.chunk)
	r.chunk = r.chunk[n:]
	return n, nil
}

func readDockerLogFrames(r io.Reader, write func([]byte) error) error {
	// Docker frames: [stream(1) reserved(3) payload length(4, big endian)].
	var header [8]byte
	for {
		if _, err := io.ReadFull(r, header[:]); err != nil {
			switch err {
			case io.EOF: // precisely between frames
				return nil
			case io.ErrUnexpectedEOF:
				return ErrLogStreamTruncated
			default:
				return mapErr(err)
			}
		}
		n := binary.BigEndian.Uint32(header[4:])
		if n > maxDockerLogFrame {
			return ErrLogFrameTooLarge
		}
		payload := make([]byte, int(n))
		if _, err := io.ReadFull(r, payload); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return ErrLogStreamTruncated
			}
			return mapErr(err)
		}
		if err := write(payload); err != nil {
			return err
		}
	}
}

// ---- exec ----

// Run executes argv on the host, streaming combined output to out (may be
// nil). Returns an error if the command can't run or exits non-zero.
func Run(ctx context.Context, c agentv1.AgentControlServiceClient, dir string, argv []string, timeout time.Duration, out func([]byte)) error {
	return run(ctx, c, dir, argv, timeout, out, false)
}

var errComposeCommandReceipt = errors.New("Compose 命令退出回执未确认")

func run(ctx context.Context, c agentv1.AgentControlServiceClient, dir string, argv []string, timeout time.Duration, out func([]byte), requireEOF bool) error {
	if requireEOF {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
		if ctx.Err() != nil {
			return errComposeCommandReceipt
		}
	}
	s, err := c.Exec(ctx, &agentv1.ExecRequest{Argv: argv, Dir: dir, TimeoutSeconds: uint32(timeout / time.Second)})
	if err != nil {
		return err
	}
	if s == nil {
		return errComposeCommandReceipt
	}
	var tail []byte // last output, for error messages
	var receivedTerminal bool
	var code int32
	for {
		m, err := s.Recv()
		if requireEOF {
			if ctx.Err() != nil {
				return errComposeCommandReceipt
			}
			if err == io.EOF && m == nil && receivedTerminal {
				return commandExit(code, tail)
			}
			if err != nil || m == nil || receivedTerminal {
				return errComposeCommandReceipt
			}
		} else if err != nil {
			if err == io.EOF {
				return errors.New("command ended without exit status")
			}
			return err
		}
		switch p := m.GetPayload().(type) {
		case *agentv1.ExecResponse_Stdout:
			tail = keepTail(tail, p.Stdout)
			if out != nil {
				out(p.Stdout)
			}
		case *agentv1.ExecResponse_Stderr:
			tail = keepTail(tail, p.Stderr)
			if out != nil {
				out(p.Stderr)
			}
		case *agentv1.ExecResponse_ExitCode:
			if !requireEOF {
				return commandExit(p.ExitCode, tail)
			}
			receivedTerminal, code = true, p.ExitCode
		default:
			if requireEOF {
				return errComposeCommandReceipt
			}
		}
	}
}

func commandExit(code int32, tail []byte) error {
	if code == 0 {
		return nil
	}
	msg := strings.TrimSpace(string(tail))
	if i := strings.LastIndex(msg, "\n"); i >= 0 {
		msg = msg[i+1:]
	}
	return fmt.Errorf("命令退出码 %d：%s", code, msg)
}

func keepTail(tail, b []byte) []byte {
	if len(b) >= 4096 {
		return append(tail[:0], b[len(b)-4096:]...)
	}
	tail = append(tail, b...)
	if len(tail) > 4096 {
		tail = tail[len(tail)-4096:]
	}
	return tail
}

// ---- compose ----

type Project struct {
	Name        string   `json:"name"`
	WorkingDir  string   `json:"working_dir"`
	ConfigFiles []string `json:"config_files"`
}

var ErrComposeUnqualified = errors.New("Agent 已固定只读 Docker 端点，尚未验证 Compose CLI；未执行")

var ErrComposeProjectIdentity = errors.New("Compose 项目目录或配置文件标签缺失、不受支持或互相冲突；未执行")

var ErrComposeProjectNotFound = errors.New("Compose 项目不存在")

// Project identifies the observed project from all matching containers, not
// whichever container happens to be first in the Engine response.
func (c Client) Project(ctx context.Context, name string) (*Project, error) {
	cs, err := c.Containers(ctx)
	if err != nil {
		return nil, err
	}
	var project *Project
	for _, ct := range cs {
		if ct.Project != name {
			continue
		}
		rawFiles := ct.Labels[labelConfigs]
		if len(rawFiles) > 64<<10 {
			return nil, ErrComposeProjectIdentity
		}
		candidate := &Project{Name: name, WorkingDir: ct.Labels[labelWorkingDir], ConfigFiles: strings.Split(rawFiles, ",")}
		if !validDiscoveredProject(candidate) {
			return nil, ErrComposeProjectIdentity
		}
		if project != nil && (project.WorkingDir != candidate.WorkingDir || !slices.Equal(project.ConfigFiles, candidate.ConfigFiles)) {
			return nil, ErrComposeProjectIdentity
		}
		project = candidate
	}
	if project == nil {
		return nil, fmt.Errorf("%w: %s", ErrComposeProjectNotFound, name)
	}
	return project, nil
}

// Remote Agent paths use the host's POSIX syntax, not the OS path syntax of
// this controller. Do not canonicalize or trim labels into a different path.
func validDiscoveredProject(p *Project) bool {
	if p == nil || !validComposePath(p.WorkingDir) || len(p.ConfigFiles) == 0 || len(p.ConfigFiles) > 64 {
		return false
	}
	total := 0
	for _, f := range p.ConfigFiles {
		if f == "/" || strings.ContainsRune(f, ',') || !validComposePath(f) {
			return false
		}
		total += 1 + len(f)
		if total > (64<<10)+1 {
			return false
		}
	}
	return true
}

func validComposePath(p string) bool {
	return len(p) <= 4096 && path.IsAbs(p) && path.Clean(p) == p &&
		utf8.ValidString(p) && strings.IndexFunc(p, unicode.IsControl) == -1
}

// ComposeCommand returns the compose CLI to use on the host: the
// `docker compose` plugin, else standalone `docker-compose`.
func ComposeCommand(ctx context.Context, c agentv1.AgentControlServiceClient) ([]string, error) {
	if err := Run(ctx, c, "", []string{"docker", "compose", "version"}, 20*time.Second, nil); err == nil {
		return []string{"docker", "compose"}, nil
	} else if status.Code(err) == codes.FailedPrecondition && status.Convert(err).Message() == dockerpolicy.ReadPinOnly {
		return nil, ErrComposeUnqualified
	}
	if Run(ctx, c, "", []string{"docker-compose", "version"}, 20*time.Second, nil) == nil {
		return []string{"docker-compose"}, nil
	}
	return nil, errors.New("未找到 docker compose，请先安装 Docker Compose 插件")
}

// Compose runs a compose subcommand for project p.
func Compose(ctx context.Context, c agentv1.AgentControlServiceClient, p *Project, args []string, out func([]byte)) error {
	run, err := PrepareCompose(ctx, c, p)
	if err != nil {
		return err
	}
	return run(ctx, args, out)
}

// PrepareCompose resolves the already selected project's tool without changing
// it. The operation route can now persist its receipt before any mutating step.
func PrepareCompose(ctx context.Context, c agentv1.AgentControlServiceClient, p *Project) (func(context.Context, []string, func([]byte)) error, error) {
	return prepareCompose(ctx, c, p, false)
}

// PrepareGuardedCompose only settles a command when its unique terminal
// status is followed by clean transport EOF. This confirms a command exit,
// not that project containers are ready or client traffic is reaching them.
func PrepareGuardedCompose(ctx context.Context, c agentv1.AgentControlServiceClient, p *Project) (func(context.Context, []string, func([]byte)) error, error) {
	if !validDiscoveredProject(p) {
		return nil, ErrComposeProjectIdentity
	}
	return prepareCompose(ctx, c, p, true)
}

func prepareCompose(ctx context.Context, c agentv1.AgentControlServiceClient, p *Project, requireEOF bool) (func(context.Context, []string, func([]byte)) error, error) {
	cmd, err := ComposeCommand(ctx, c)
	if err != nil {
		return nil, err
	}
	base := append(cmd, "-p", p.Name)
	dir := p.WorkingDir
	if requireEOF {
		// Child cwd alone does not bind Compose's project-directory option:
		// its default can derive from the first configuration file path.
		base = append(base, "--project-directory", dir)
	}
	for _, f := range p.ConfigFiles {
		base = append(base, "-f", f)
	}
	return func(ctx context.Context, args []string, out func([]byte)) error {
		argv := append(append([]string(nil), base...), args...)
		return run(ctx, c, dir, argv, 30*time.Minute, out, requireEOF)
	}, nil
}
