package control

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	sitedomain "opshub/internal/modules/site/domain"
	"opshub/internal/modules/site/domain/nginxparser"
)

func (s *Service) DiscoverNginxSites(ctx context.Context, req *agentv1.DiscoverNginxSitesRequest) (*agentv1.DiscoverNginxSitesResponse, error) {
	return discoverNginxSites(ctx, req, probeNginxBuild)
}

func discoverNginxSites(ctx context.Context, req *agentv1.DiscoverNginxSitesRequest, buildProbe func(context.Context, string) (string, string)) (*agentv1.DiscoverNginxSitesResponse, error) {
	hintBin, hintDir := req.GetNginxBin(), req.GetNginxConfDir()
	if hintBin != "" && !sitedomain.ValidNginxPath(hintBin) || hintDir != "" && !sitedomain.ValidNginxPath(hintDir) {
		return nil, status.Error(codes.InvalidArgument, "invalid Nginx inventory hint")
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	bin, build := buildProbe(ctx, hintBin)
	roots := slices.Clone(nginxparser.ConfigRoots)
	mains := slices.Clone(nginxparser.MainConfigs)
	if hintDir != "" && !req.GetDockerManaged() && strings.Count(hintDir, "/") >= 3 {
		roots = append(roots, hintDir)
		mains = append([]string{filepath.Join(filepath.Dir(hintDir), "nginx.conf")}, mains...)
	}
	if bin != "" {
		// Vendor builds commonly keep conf/ next to sbin/. This also works
		// when running any executable is unavailable and files are readable.
		near := filepath.Join(filepath.Dir(filepath.Dir(bin)), "conf")
		if strings.Count(near, "/") >= 3 {
			roots = append(roots, near)
			mains = append([]string{filepath.Join(near, "nginx.conf")}, mains...)
		}
		if _, conf := sitedomain.NginxBuildPaths(build); conf != "" {
			mains = []string{conf}
			if dir := filepath.Dir(conf); strings.Count(dir, "/") >= 2 {
				roots = append(roots, dir)
			}
		}
	}

	var managed *agentv1.DiscoverNginxSitesResponse
	if req.GetDockerManaged() {
		managed, _ = nginxparser.InspectManaged(ctx, localNginxFS{}, hintDir)
	}
	result := &agentv1.DiscoverNginxSitesResponse{Status: "not_detected"}
	for _, main := range mains {
		if ctx.Err() != nil {
			return nginxparser.MergeInventory(&agentv1.DiscoverNginxSitesResponse{Status: "partial"}, managed), nil
		}
		view, err := nginxparser.Inspect(ctx, localNginxFS{}, main, roots)
		switch {
		case err == nil:
			return nginxparser.MergeInventory(view, managed), nil
		case errors.Is(err, fs.ErrNotExist):
			continue
		case errors.Is(err, fs.ErrPermission):
			result.Status = "permission_denied"
		default:
			if result.Status != "permission_denied" {
				result.Status = "partial"
			}
			result.Truncated = result.Truncated || errors.Is(err, nginxparser.ErrInventorySize)
		}
	}
	return nginxparser.MergeInventory(result, managed), nil
}

func probeNginxBuild(ctx context.Context, hint string) (bin, output string) {
	bin = pickNginxBinary(hint)
	if bin != "" {
		output, _ = nginxBuildInfo(ctx, bin)
	}
	return bin, output
}

func pickNginxBinary(hint string) string {
	bins := sitedomain.NativeNginxBinaries()
	if hint != "" {
		// The saved binary identifies a particular installation.
		bins = []string{hint}
	} else if p, err := resolveExecutable("nginx", "/", completeExecEnv(terminalEnv())); err == nil {
		bins = append([]string{p}, bins...)
	}
	roots := []string{"/usr/sbin", "/usr/bin", "/usr/local", "/www/server", "/opt"}
	for _, bin := range bins {
		base := filepath.Base(bin)
		if nginxparser.InsideRoot(bin, roots) &&
			(base == "nginx" || base == "nginx-debug" || base == "openresty" || base == "tengine") && trustedNginxPath(bin) {
			info, err := os.Stat(bin)
			if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
				return bin
			}
		}
	}
	return ""
}

// -V reports compiled paths without loading configuration. Every caller
// selects a trusted executable before invoking this fixed command.
func nginxBuildInfo(ctx context.Context, bin string) (string, error) {
	if !sitedomain.ValidNginxPath(bin) {
		return "", fs.ErrPermission
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-V")
	configureProcessGroup(cmd)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.WaitDelay = 250 * time.Millisecond
	stderr := nginxBuildOutput{remaining: 8 << 10, cancel: cancel}
	cmd.Stderr = &stderr
	err := cmd.Run()
	if stderr.exceeded {
		return "", nginxparser.ErrInventorySize
	}
	if err != nil {
		return "", err
	}
	return stderr.String(), nil
}

type nginxBuildOutput struct {
	strings.Builder
	remaining int
	cancel    context.CancelFunc
	exceeded  bool
}

func (w *nginxBuildOutput) Write(p []byte) (int, error) {
	if len(p) > w.remaining {
		w.exceeded = true
		w.cancel()
		return 0, nginxparser.ErrInventorySize
	}
	w.remaining -= len(p)
	return w.Builder.Write(p)
}

type localNginxFS struct{}

func (localNginxFS) Canonical(ctx context.Context, path string, canInspect func(string) bool) (string, error) {
	return nginxparser.ResolveLinks(path, canInspect, func(component string) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		info, err := os.Lstat(component)
		if err != nil || info.Mode()&fs.ModeSymlink == 0 {
			return "", err
		}
		return os.Readlink(component)
	})
}

func (localNginxFS) Names(_ context.Context, path string) ([]string, error) {
	dir, err := openNginxInventoryPath(path, true)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	names, err := dir.Readdirnames(2049)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return names, err
}

func (localNginxFS) Read(_ context.Context, path string, limit int) ([]byte, fs.FileInfo, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, nil, fs.ErrPermission
	}
	f, err := openNginxInventoryPath(path, false)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() || !os.SameFile(before, info) {
		return nil, nil, fs.ErrPermission
	}
	if limit <= 0 || info.Size() > int64(limit) {
		return nil, nil, nginxparser.ErrInventorySize
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if len(data) > limit {
		return nil, nil, nginxparser.ErrInventorySize
	}
	return data, info, err
}
