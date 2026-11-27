package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	agentv1 "opshub/gen/opshub/agent/v1"
	sitedomain "opshub/internal/modules/site/domain"
	"opshub/internal/server/docker"
	"opshub/internal/server/store"
)

type NginxCandidate struct {
	Path   string `json:"path"`
	Status string `json:"status"`
}
type ExternalWebContainer struct {
	Name        string        `json:"name"`
	Image       string        `json:"image"`
	Ports       []docker.Port `json:"ports"`
	NetworkMode string        `json:"network_mode,omitempty"`
	// UsesWebPorts flags mapped 80/443 or potential host-network conflicts.
	UsesWebPorts bool `json:"uses_web_ports"`
}
type Detection struct {
	DockerStatus             string                 `json:"docker_status"`
	NativeStatus             string                 `json:"native_status"`
	ConfigStatus             string                 `json:"config_status"`
	Docker                   bool                   `json:"docker"`
	NativeNginx              bool                   `json:"native_nginx"`
	NativeVersion            string                 `json:"native_version,omitempty"`
	ConfDIncluded            bool                   `json:"conf_d_included"`
	NativeNginxBin           string                 `json:"native_nginx_bin,omitempty"`
	NativeNginxConf          string                 `json:"native_nginx_conf,omitempty"`
	NativeConfDir            string                 `json:"native_conf_dir,omitempty"`
	NativeCandidates         []NginxCandidate       `json:"native_candidates,omitempty"`
	ConfigCandidates         []NginxCandidate       `json:"config_candidates,omitempty"`
	ExternalWebContainers    []ExternalWebContainer `json:"external_web_containers"`
	ExternalContainersStatus string                 `json:"external_containers_status"`
}

var nginxBinaries = []string{"/usr/sbin/nginx", "/usr/local/sbin/nginx", "/usr/bin/nginx", "/usr/local/nginx/sbin/nginx", "/usr/local/openresty/nginx/sbin/nginx", "/www/server/nginx/sbin/nginx", "/opt/nginx/sbin/nginx"}
var versionRe = regexp.MustCompile(`(?i)(nginx|openresty|tengine)/(\d+\.\d+\.\d+(?:\.\d+)?)`)

func nginxVersion(out string) string {
	matches := versionRe.FindAllStringSubmatch(out, -1)
	// Tengine's own version is not its embedded Nginx version. Prefer an
	// explicitly reported nginx/openresty version when both are present.
	for _, m := range matches {
		if !strings.EqualFold(m[1], "tengine") {
			return m[2]
		}
	}
	if len(matches) > 0 {
		return matches[0][2]
	}
	return ""
}
func UncheckedDetection() *Detection {
	return &Detection{DockerStatus: "not_checked", NativeStatus: "not_checked", ConfigStatus: "not_checked", ExternalContainersStatus: "not_checked", ExternalWebContainers: []ExternalWebContainer{}}
}

// boundedOutput is only used for read-only probes. A failed/partial stream is
// never installation evidence, and remote output cannot grow without bound.
func boundedOutput(ctx context.Context, c agentv1.AgentControlServiceClient, argv []string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var out bytes.Buffer
	tooLarge := false
	err := docker.Run(ctx, c, "/", argv, 2*time.Second, func(b []byte) {
		if out.Len()+len(b) > 1<<20 {
			tooLarge = true
			cancel()
			return
		}
		out.Write(b)
	})
	if ctx.Err() != nil {
		return out.String(), ctx.Err()
	}
	if tooLarge {
		return "", errors.New("probe output too large")
	}
	return out.String(), err
}
func probeStatus(err error) string {
	if err == nil {
		return "verified"
	}
	switch status.Code(err) {
	case codes.NotFound:
		return "missing"
	case codes.PermissionDenied:
		return "permission_denied"
	}
	return "unknown"
}

// Detection is read-only and must finish before the API's 20-second limit.
// PATH (1s), at most two binary batches (2s), -V (1s), and five config
// reads (5s) fit within 9s of probe budgets; the hard 14s parent also bounds
// cancellation and unexpected transport delays without sharing partial results.
const detectionTimeout = 14 * time.Second
const detectionProbeTimeout = time.Second

func (m *Manager) Detect(ctx context.Context, c agentv1.AgentControlServiceClient) *Detection {
	d := UncheckedDetection()
	if ctx.Err() != nil {
		return d
	}
	ctx, cancel := context.WithTimeout(ctx, detectionTimeout)
	defer cancel()
	native := make(chan *Detection, 1)
	engine := make(chan *Detection, 1)
	go func() { native <- detectNativeNginx(ctx, c) }()
	go func() { engine <- detectDockerEnvironment(ctx, c) }()
	for native != nil || engine != nil {
		select {
		case n := <-native:
			d.NativeStatus = n.NativeStatus
			d.NativeNginx = n.NativeNginx
			d.NativeVersion = n.NativeVersion
			d.ConfigStatus = n.ConfigStatus
			d.ConfDIncluded = n.ConfDIncluded
			d.NativeNginxBin = n.NativeNginxBin
			d.NativeNginxConf = n.NativeNginxConf
			d.NativeConfDir = n.NativeConfDir
			d.NativeCandidates = n.NativeCandidates
			d.ConfigCandidates = n.ConfigCandidates
			native = nil
		case e := <-engine:
			d.Docker = e.Docker
			d.DockerStatus = e.DockerStatus
			d.ExternalContainersStatus = e.ExternalContainersStatus
			d.ExternalWebContainers = e.ExternalWebContainers
			engine = nil
		case <-ctx.Done():
			if native != nil {
				d.NativeStatus = "unknown"
				d.ConfigStatus = "unknown"
			}
			if engine != nil {
				d.DockerStatus = "unknown"
				d.ExternalContainersStatus = "unknown"
			}
			return d
		}
	}
	return d
}

func detectDockerEnvironment(ctx context.Context, c agentv1.AgentControlServiceClient) *Detection {
	d := UncheckedDetection()
	infoCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	_, err := docker.New(c).Info(infoCtx)
	d.DockerStatus = "unknown"
	if err == nil && infoCtx.Err() == nil {
		d.Docker = true
		d.DockerStatus = "verified"
	}
	cancel()
	if d.Docker && ctx.Err() == nil {
		listCtx, stop := context.WithTimeout(ctx, 2*time.Second)
		containers, err := docker.New(c).Containers(listCtx)
		d.ExternalContainersStatus = "unknown"
		if err == nil && listCtx.Err() == nil {
			d.ExternalContainersStatus = "verified"
			d.ExternalWebContainers = externalWebContainers(containers)
		}
		stop()
	}
	return d
}
func detectionOutput(ctx context.Context, c agentv1.AgentControlServiceClient, argv []string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, detectionProbeTimeout)
	defer cancel()
	return boundedOutput(ctx, c, argv)
}

type binaryProbe struct {
	bin, out string
	err      error
}

func probeNginxBinaries(ctx context.Context, c agentv1.AgentControlServiceClient, candidates []string) []binaryProbe {
	var result []binaryProbe
	seen := map[string]bool{}
	for _, bin := range candidates {
		if !seen[bin] {
			seen[bin] = true
			result = append(result, binaryProbe{bin: bin})
		}
	}
	jobs := make(chan int, len(result))
	for i := range result {
		jobs <- i
	}
	close(jobs)
	var wg sync.WaitGroup
	for range min(4, len(result)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if err := ctx.Err(); err != nil {
					result[i].err = err
					continue
				}
				result[i].out, result[i].err = detectionOutput(ctx, c, []string{result[i].bin, "-v"})
			}
		}()
	}
	wg.Wait()
	return result
}
func detectNativeNginx(ctx context.Context, c agentv1.AgentControlServiceClient) *Detection {
	d := UncheckedDetection()
	// Resolve PATH on the Agent; old Agents can still use the absolute candidates.
	lookupOutput, lookupErr := detectionOutput(ctx, c, []string{"__opshub_hostops_fileops__", "resolve_executable"})
	var found struct {
		Path string `json:"path"`
	}
	lookupOK := lookupErr == nil && len(lookupOutput) <= 8192 && json.Unmarshal([]byte(lookupOutput), &found) == nil && sitedomain.ValidNginxPath(found.Path)
	candidates := append([]string{}, nginxBinaries...)
	if lookupOK {
		candidates = append([]string{found.Path}, candidates...)
	} else {
		lookupState := probeStatus(lookupErr)
		if lookupErr == nil {
			lookupState = "unknown"
		}
		d.NativeCandidates = append(d.NativeCandidates, NginxCandidate{"PATH:nginx", lookupState})
		// Legacy Agent protocol: never claim the unknown resolved path is absolute.
		if status.Code(lookupErr) == codes.InvalidArgument || status.Code(lookupErr) == codes.Unimplemented {
			candidates = append([]string{"nginx"}, candidates...)
		}
	}
	uncertain := !lookupOK && status.Code(lookupErr) != codes.NotFound && status.Code(lookupErr) != codes.InvalidArgument && status.Code(lookupErr) != codes.Unimplemented
	var build string
	for _, probe := range probeNginxBinaries(ctx, c, candidates) {
		bin := probe.bin
		if ctx.Err() != nil {
			uncertain = true
			break
		}
		out, e := probe.out, probe.err
		state := probeStatus(e)
		if e == nil && nginxVersion(out) == "" {
			state = "unknown"
		}
		if e != nil && out != "" {
			state = "unknown"
		}
		d.NativeCandidates = append(d.NativeCandidates, NginxCandidate{bin, state})
		if state == "unknown" || state == "permission_denied" {
			uncertain = true
		}
		if state != "verified" {
			continue
		}
		d.NativeNginx = true
		d.NativeStatus = "verified"
		d.NativeVersion = nginxVersion(out)
		if bin != "nginx" {
			d.NativeNginxBin = bin
		}
		if output, err := detectionOutput(ctx, c, []string{bin, "-V"}); err == nil {
			build = output
		}
		break
	}
	if !d.NativeNginx {
		d.NativeStatus = "path_missing"
		if uncertain {
			d.NativeStatus = "unknown"
		}
	}
	if ctx.Err() != nil {
		return d
	}
	d.ConfigStatus = "file_missing"
	for _, conf := range nginxConfigCandidates(build) {
		readCtx, stop := context.WithTimeout(ctx, detectionProbeTimeout)
		data, state := readNativeConfig(readCtx, c, conf)
		stop()
		d.ConfigCandidates = append(d.ConfigCandidates, NginxCandidate{conf, state})
		if state != "verified" {
			if state != "missing" {
				d.ConfigStatus = "unknown"
			}
			continue
		}
		d.NativeNginxConf = conf
		dirs := sitedomain.NginxIncludeDirs(data, conf)
		d.ConfigStatus = "include_missing"
		if len(dirs) > 0 {
			d.ConfigStatus = "include_verified"
			d.ConfDIncluded = true
			d.NativeConfDir = dirs[0]
		}
		break
	}
	return d
}

func nginxConfigCandidates(build string) []string {
	_, conf := sitedomain.NginxBuildPaths(build)
	// An explicit compiled main config must not be silently substituted with an
	// unrelated installation's file. The binary's default -t/-s use this same file.
	// A running instance using -c to override that file is not managed (fail closed).
	if conf != "" {
		return []string{conf}
	}
	return []string{"/etc/nginx/nginx.conf", "/usr/local/nginx/conf/nginx.conf", "/usr/local/openresty/nginx/conf/nginx.conf", "/www/server/nginx/conf/nginx.conf", "/opt/nginx/conf/nginx.conf"}
}

func readNativeConfig(ctx context.Context, c agentv1.AgentControlServiceClient, p string) ([]byte, string) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	s, err := c.ReadFile(ctx, &agentv1.ReadFileRequest{Path: p, MaxSize: 16 << 20})
	if err != nil {
		return nil, probeStatus(err)
	}
	if s == nil {
		return nil, "unknown"
	}
	var b bytes.Buffer
	seen := false
	for {
		msg, e := s.Recv()
		if ctx.Err() != nil {
			return nil, "unknown"
		}
		if e == io.EOF {
			return b.Bytes(), "verified"
		}
		if e != nil {
			if seen {
				return nil, "unknown"
			}
			return nil, probeStatus(e)
		}
		if msg == nil || b.Len()+len(msg.GetData()) > 16<<20 {
			return nil, "unknown"
		}
		seen = true
		b.Write(msg.GetData())
	}
}

func externalWebContainers(containers []docker.Container) []ExternalWebContainer {
	out := []ExternalWebContainer{}
	for _, c := range containers {
		if c.State != "running" || c.Name == ContainerName {
			continue
		}
		name := strings.ToLower(c.Name + " " + c.Image)
		if !strings.Contains(name, "nginx") && !strings.Contains(name, "openresty") && !strings.Contains(name, "caddy") && !strings.Contains(name, "traefik") {
			continue
		}
		item := ExternalWebContainer{Name: c.Name, Image: c.Image, Ports: c.Ports, NetworkMode: c.NetworkMode, UsesWebPorts: c.NetworkMode == "host"}
		for _, p := range c.Ports {
			if p.PublicPort == 80 || p.PublicPort == 443 {
				item.UsesWebPorts = true
			}
		}
		out = append(out, item)
	}
	return out
}

type nativePreflightError string

func (e nativePreflightError) Error() string { return string(e) }

func nativePreflight(ctx context.Context, c agentv1.AgentControlServiceClient, e *store.WebEnv) error {
	if (e.NginxBin != "" && !sitedomain.ValidNginxPath(e.NginxBin)) || (e.NginxConfDir != "" && !sitedomain.ValidNginxPath(e.NginxConfDir)) {
		return nativePreflightError("invalid_path")
	}
	env := ResolveEnv(e)
	if out, err := boundedOutput(ctx, c, env.NginxCmd("-v")); err != nil || nginxVersion(out) == "" {
		if status.Code(err) == codes.NotFound {
			return nativePreflightError("binary_missing")
		}
		if status.Code(err) == codes.PermissionDenied {
			return nativePreflightError("binary_permission_denied")
		}
		return nativePreflightError("binary_unavailable")
	}
	confs := []string{"/etc/nginx/nginx.conf"}
	if e.NginxBin != "" || e.NginxConfDir != "" {
		out, err := boundedOutput(ctx, c, env.NginxCmd("-V"))
		if err != nil {
			return nativePreflightError("binary_unavailable")
		}
		confs = nginxConfigCandidates(out)
	}
	for _, conf := range confs {
		data, state := readNativeConfig(ctx, c, conf)
		if state == "missing" {
			continue
		}
		if state != "verified" {
			if state == "permission_denied" {
				return nativePreflightError("config_permission_denied")
			}
			return nativePreflightError("config_unreadable")
		}
		if !slices.Contains(sitedomain.NginxIncludeDirs(data, conf), env.ConfDir) {
			return nativePreflightError("include_missing")
		}
		return nil
	}
	return nativePreflightError("config_missing")
}
