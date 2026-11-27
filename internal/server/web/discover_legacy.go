package web

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	sitedomain "opshub/internal/modules/site/domain"
	"opshub/internal/modules/site/domain/nginxparser"
)

// Legacy discovery is reachable only after an authenticated Agent returns
// Unimplemented for the typed RPC. Paths come from the saved environment
// and admitted config, never from the HTTP request.
func discoverLegacyNginx(ctx context.Context, client agentv1.AgentControlServiceClient, target discoveryTarget) *agentv1.DiscoverNginxSitesResponse {
	filesystem := &legacyNginxFS{client: client, paths: make(map[string]legacyPathInfo)}
	roots := slices.Clone(nginxparser.ConfigRoots)
	mains := slices.Clone(nginxparser.MainConfigs)
	if !target.docker && sitedomain.ValidNginxPath(target.dir) && strings.Count(target.dir, "/") >= 3 {
		roots = append(roots, target.dir)
		mains = append([]string{path.Join(path.Dir(target.dir), "nginx.conf")}, mains...)
	}
	if bin := filesystem.findBinary(ctx, target.bin); bin != "" {
		near := path.Join(path.Dir(path.Dir(bin)), "conf")
		if strings.Count(near, "/") >= 3 {
			roots = append(roots, near)
			mains = append([]string{path.Join(near, "nginx.conf")}, mains...)
		}
		// -V exits before loading configuration or opening certificate files.
		if _, version, err := legacyNginxExec(ctx, client, []string{bin, "-V"}, 0, 8<<10); err == nil {
			if _, conf := sitedomain.NginxBuildPaths(version); conf != "" {
				mains = append([]string{conf}, mains...)
				if dir := path.Dir(conf); strings.Count(dir, "/") >= 2 {
					roots = append(roots, dir)
				}
			}
		}
	}
	var managed *agentv1.DiscoverNginxSitesResponse
	if target.docker {
		managed, _ = nginxparser.InspectManaged(ctx, filesystem, target.dir)
	}

	result := &agentv1.DiscoverNginxSitesResponse{Status: "not_detected"}
	seen := make(map[string]bool)
	for _, main := range mains {
		if ctx.Err() != nil {
			result.Status = "partial"
			break
		}
		if seen[main] {
			continue
		}
		seen[main] = true
		view, err := nginxparser.Inspect(ctx, filesystem, main, roots)
		switch {
		case err == nil:
			return nginxparser.MergeInventory(view, managed)
		case errors.Is(err, fs.ErrNotExist):
		case errors.Is(err, fs.ErrPermission):
			result.Status = "permission_denied"
		default:
			if result.Status != "permission_denied" {
				result.Status = "partial"
			}
			result.Truncated = result.Truncated || errors.Is(err, nginxparser.ErrInventorySize)
		}
	}
	return nginxparser.MergeInventory(result, managed)
}

func legacyNginxExec(ctx context.Context, client agentv1.AgentControlServiceClient, argv []string, stdoutLimit, stderrLimit int) (string, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 800*time.Millisecond)
	defer cancel()
	stream, err := client.Exec(ctx, &agentv1.ExecRequest{
		Argv: argv, Dir: "/", Env: []string{"LC_ALL=C", "QUOTING_STYLE=literal"}, TimeoutSeconds: 1,
	})
	if err != nil {
		return "", "", err
	}
	var stdout, stderr strings.Builder
	for {
		msg, err := stream.Recv()
		if err != nil {
			return "", "", err
		}
		switch p := msg.GetPayload().(type) {
		case *agentv1.ExecResponse_Stdout:
			if len(p.Stdout) > stdoutLimit-stdout.Len() {
				return "", "", nginxparser.ErrInventorySize
			}
			stdout.Write(p.Stdout)
		case *agentv1.ExecResponse_Stderr:
			if len(p.Stderr) > stderrLimit-stderr.Len() {
				return "", "", nginxparser.ErrInventorySize
			}
			stderr.Write(p.Stderr)
		case *agentv1.ExecResponse_ExitCode:
			if p.ExitCode == 0 {
				return stdout.String(), stderr.String(), nil
			}
			diagnostic := stderr.String()
			if strings.Contains(diagnostic, "No such file or directory") || strings.Contains(diagnostic, "Not a directory") {
				return "", "", fs.ErrNotExist
			}
			return "", "", fs.ErrPermission
		}
	}
}

// v2.1.1 ListDir stats every entry and follows symlinks to test if they're
// directories. Names-only enumeration and targeted metadata avoid that
// behavior even when a certificate and its private key are siblings.
type legacyNginxFS struct {
	client agentv1.AgentControlServiceClient
	paths  map[string]legacyPathInfo
}

const (
	legacyTypeMask = 0o170000
	legacyRegular  = 0o100000
	legacyDir      = 0o040000
	legacySymlink  = 0o120000
)

type legacyPathInfo struct {
	mode uint64
	uid  uint64
	size int64
}

func (f *legacyNginxFS) utility(ctx context.Context, name string, limit int, args ...string) (string, error) {
	for _, bin := range []string{"/usr/bin/" + name, "/bin/" + name} {
		out, _, err := legacyNginxExec(ctx, f.client, append([]string{bin}, args...), limit, 8192)
		if status.Code(err) != codes.NotFound {
			return out, err
		}
	}
	return "", fs.ErrPermission
}

func (f *legacyNginxFS) info(ctx context.Context, filename string) (legacyPathInfo, error) {
	if !sitedomain.ValidNginxPath(filename) {
		return legacyPathInfo{}, fs.ErrPermission
	}
	if info, ok := f.paths[filename]; ok {
		return info, nil
	}
	if len(f.paths) >= 4*nginxparser.MaxFiles {
		return legacyPathInfo{}, nginxparser.ErrInventorySize
	}
	// stat intentionally does not dereference symlinks.
	out, err := f.utility(ctx, "stat", 128, "-c", "%f:%u:%s", "--", filename)
	if err != nil {
		return legacyPathInfo{}, err
	}
	fields := strings.Split(strings.TrimSpace(out), ":")
	if len(fields) != 3 {
		return legacyPathInfo{}, fs.ErrPermission
	}
	mode, modeErr := strconv.ParseUint(fields[0], 16, 32)
	uid, uidErr := strconv.ParseUint(fields[1], 10, 32)
	size, sizeErr := strconv.ParseInt(fields[2], 10, 64)
	if modeErr != nil || uidErr != nil || sizeErr != nil || size < 0 {
		return legacyPathInfo{}, fs.ErrPermission
	}
	info := legacyPathInfo{mode: mode, uid: uid, size: size}
	f.paths[filename] = info
	return info, nil
}

func (f *legacyNginxFS) Names(ctx context.Context, directory string) ([]string, error) {
	info, err := f.info(ctx, directory)
	if err != nil {
		return nil, err
	}
	if info.mode&legacyTypeMask != legacyDir {
		return nil, fs.ErrPermission
	}
	out, err := f.utility(ctx, "ls", 1<<20, "-1AU", "--color=never", "--", directory)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, name := range strings.Split(out, "\n") {
		if name != "" && name != "." && name != ".." && path.Base(name) == name &&
			sitedomain.ValidNginxPath(directory+"/"+name) {
			names = append(names, name)
		}
	}
	return names, nil
}

func (f *legacyNginxFS) Canonical(ctx context.Context, filename string, canInspect func(string) bool) (string, error) {
	return f.resolve(ctx, filename, canInspect, false)
}

func (f *legacyNginxFS) resolve(ctx context.Context, filename string, canInspect func(string) bool, executable bool) (string, error) {
	return nginxparser.ResolveLinks(filename, canInspect, func(component string) (string, error) {
		info, err := f.info(ctx, component)
		if err != nil {
			return "", err
		}
		symlink := info.mode&legacyTypeMask == legacySymlink
		if executable && (info.uid != 0 || !symlink && info.mode&0o022 != 0) {
			return "", fs.ErrPermission
		}
		if symlink {
			target, err := f.utility(ctx, "readlink", 4097, "--", component)
			if err == nil && strings.TrimSuffix(target, "\n") == "" {
				return "", fs.ErrPermission
			}
			return strings.TrimSuffix(target, "\n"), err
		}
		return "", nil
	})
}

func (f *legacyNginxFS) Read(ctx context.Context, filename string, limit int) ([]byte, fs.FileInfo, error) {
	info, err := f.info(ctx, filename)
	if err != nil {
		return nil, nil, err
	}
	if info.mode&legacyTypeMask != legacyRegular {
		return nil, nil, fs.ErrPermission
	}
	if limit <= 0 || info.size > int64(limit) {
		return nil, nil, nginxparser.ErrInventorySize
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := f.client.ReadFile(ctx, &agentv1.ReadFileRequest{Path: filename, MaxSize: int64(limit)})
	if err != nil {
		return nil, nil, legacyNginxFileError(err)
	}
	var buffer []byte
	first := true
	for {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) && !first {
			return buffer, nil, nil
		}
		if err != nil {
			return nil, nil, legacyNginxFileError(err)
		}
		if first {
			first = false
			if meta := msg.GetInfo(); meta.GetIsDir() || meta.GetIsSymlink() || !strings.HasPrefix(meta.GetModeString(), "-") {
				return nil, nil, fs.ErrPermission
			}
		}
		if len(msg.GetData()) > limit-len(buffer) {
			return nil, nil, nginxparser.ErrInventorySize
		}
		buffer = append(buffer, msg.GetData()...)
	}
}

func legacyNginxFileError(err error) error {
	switch status.Code(err) {
	case codes.NotFound:
		return fs.ErrNotExist
	case codes.PermissionDenied:
		return fs.ErrPermission
	case codes.FailedPrecondition, codes.ResourceExhausted:
		return nginxparser.ErrInventorySize
	default:
		return err
	}
}

func (f *legacyNginxFS) findBinary(ctx context.Context, hint string) string {
	candidates := sitedomain.NativeNginxBinaries()
	if hint != "" {
		candidates = []string{hint}
	}
	roots := []string{"/usr/bin", "/usr/sbin", "/usr/local", "/www/server", "/opt"}
	for _, candidate := range candidates {
		base := path.Base(candidate)
		if !nginxparser.InsideRoot(candidate, roots) || base != "nginx" && base != "nginx-debug" && base != "openresty" && base != "tengine" {
			continue
		}
		real, err := f.resolve(ctx, candidate, func(string) bool { return true }, true)
		if err != nil || !nginxparser.InsideRoot(real, roots) {
			continue
		}
		info := f.paths[real]
		if info.mode&legacyTypeMask == legacyRegular && info.mode&0o111 != 0 {
			return real
		}
	}
	return ""
}
