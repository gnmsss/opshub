package control

import (
	"context"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
)

const readChunk = 128 * 1024

// protectedPaths can never be removed, overwritten, renamed, or chmodded through the API.
var protectedPaths = map[string]bool{
	"/": true, "/bin": true, "/boot": true, "/dev": true, "/etc": true, "/home": true,
	"/lib": true, "/lib64": true, "/opt": true, "/proc": true, "/root": true, "/run": true,
	"/sbin": true, "/srv": true, "/sys": true, "/tmp": true, "/usr": true, "/var": true,
}

// criticalSystemRoots are system trees that symlinks from outside must never escape into.
var criticalSystemRoots = []string{
	"/etc", "/usr", "/boot", "/bin", "/sbin", "/lib", "/lib64", "/proc", "/sys", "/dev",
}

// protectedExactSubpaths are sensitive system files under /etc that cannot be
// directly removed, renamed, overwritten, or chmodded through the file API.
var protectedExactSubpaths = map[string]bool{
	"/etc/shadow":          true,
	"/etc/gshadow":         true,
	"/etc/passwd":          true,
	"/etc/group":           true,
	"/etc/sudoers":         true,
	"/etc/ssh/sshd_config": true,
	"/etc/hosts":           true,
	"/etc/fstab":           true,
}

// protectedSubtrees are critical system subtrees where both the root and any
// descendant path are blocked from direct file mutations. Legitimate ops paths
// such as /etc/nginx, /etc/systemd/system, /etc/php, /www, /opt/opshub,
// /var/www, and /tmp remain allowed.
var protectedSubtrees = []string{
	"/etc/sudoers.d",
	"/etc/ssh/sshd_config.d",
	"/etc/opshub",
	"/boot",
	"/proc",
	"/sys",
	"/dev",
	"/bin",
	"/sbin",
	"/usr/bin",
	"/usr/sbin",
	"/lib",
	"/lib64",
}

func matchProtectedSubpath(norm string) (string, bool) {
	if protectedExactSubpaths[norm] {
		return norm, true
	}
	for _, tree := range protectedSubtrees {
		if isWithinRoot(norm, tree) {
			return tree, true
		}
	}
	return "", false
}

func absPath(p string) (string, error) {
	if p == "" || !filepath.IsAbs(p) {
		return "", status.Errorf(codes.InvalidArgument, "path must be absolute: %q", p)
	}
	return filepath.Clean(p), nil
}

// resolveRealPath resolves symlinks in p. If p or trailing path components do
// not yet exist, it walks upward to the nearest existing ancestor, resolves
// that ancestor via filepath.EvalSymlinks, and re-joins the remaining suffix.
// Dangling symlinks are followed (up to a bounded depth) so a dangling link
// targeting a protected system path is still detected.
func resolveRealPath(p string) (string, error) {
	return resolveRealPathDepth(filepath.Clean(p), 0)
}

func resolveRealPathDepth(clean string, depth int) (string, error) {
	const maxDepth = 40
	if depth > maxDepth {
		return "", status.Errorf(codes.InvalidArgument, "too many symlinks resolving %q", clean)
	}
	if real, err := filepath.EvalSymlinks(clean); err == nil {
		return filepath.Clean(real), nil
	} else if !os.IsNotExist(err) {
		// Check if clean itself is a dangling symlink or unreadable.
		if fi, lerr := os.Lstat(clean); lerr == nil && fi.Mode()&fs.ModeSymlink != 0 {
			if target, rerr := os.Readlink(clean); rerr == nil {
				if !filepath.IsAbs(target) {
					target = filepath.Join(filepath.Dir(clean), target)
				}
				return resolveRealPathDepth(filepath.Clean(target), depth+1)
			}
		}
		return "", err
	}

	// Walk upward to the nearest existing ancestor (including dangling symlinks).
	var suffix []string
	cur := clean
	for {
		fi, lerr := os.Lstat(cur)
		if lerr == nil {
			if fi.Mode()&fs.ModeSymlink != 0 {
				target, rerr := os.Readlink(cur)
				if rerr != nil {
					return "", rerr
				}
				if !filepath.IsAbs(target) {
					target = filepath.Join(filepath.Dir(cur), target)
				}
				joined := filepath.Clean(target)
				for i := len(suffix) - 1; i >= 0; i-- {
					joined = filepath.Join(joined, suffix[i])
				}
				return resolveRealPathDepth(joined, depth+1)
			}
			resolvedBase, err := filepath.EvalSymlinks(cur)
			if err != nil {
				return "", err
			}
			out := filepath.Clean(resolvedBase)
			for i := len(suffix) - 1; i >= 0; i-- {
				out = filepath.Join(out, suffix[i])
			}
			return filepath.Clean(out), nil
		}
		if !os.IsNotExist(lerr) {
			return "", lerr
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			out := cur
			for i := len(suffix) - 1; i >= 0; i-- {
				out = filepath.Join(out, suffix[i])
			}
			return filepath.Clean(out), nil
		}
		suffix = append(suffix, filepath.Base(cur))
		cur = parent
	}
}

func normalizePlatformAlias(p string) string {
	clean := filepath.Clean(p)
	if runtime.GOOS == "darwin" {
		for _, alias := range []string{"/etc", "/tmp", "/var"} {
			priv := "/private" + alias
			if clean == priv {
				return alias
			}
			if strings.HasPrefix(clean, priv+"/") {
				return alias + strings.TrimPrefix(clean, priv)
			}
		}
	}
	return clean
}

func isWithinRoot(p, root string) bool {
	return p == root || strings.HasPrefix(p, strings.TrimSuffix(root, "/")+"/")
}

// checkProtectedPath rejects direct protected system paths, critical system
// subpaths/subtrees, symlinks resolving to any protected path, and symlink
// escapes from outside critical system trees into /, /etc, /usr, /boot, /bin,
// /sbin, /lib, /lib64, /proc, /sys, or /dev.
func checkProtectedPath(p string) error {
	clean := filepath.Clean(p)
	normClean := normalizePlatformAlias(clean)
	if protectedPaths[clean] || protectedPaths[normClean] {
		return status.Errorf(codes.PermissionDenied, "%s is a protected system path", clean)
	}
	if matched, ok := matchProtectedSubpath(normClean); ok {
		return status.Errorf(codes.PermissionDenied, "%s is within protected system path %s", clean, matched)
	}
	real, err := resolveRealPath(clean)
	if err != nil {
		// Fail closed if symlink loop or resolution error occurred on a symlink.
		if status.Code(err) != codes.OK {
			return err
		}
		return nil
	}
	normReal := normalizePlatformAlias(real)
	if protectedPaths[real] || protectedPaths[normReal] {
		return status.Errorf(codes.PermissionDenied, "%s resolves to protected system path %s", clean, normReal)
	}
	if matched, ok := matchProtectedSubpath(normReal); ok {
		return status.Errorf(codes.PermissionDenied, "%s resolves to protected system path %s", clean, matched)
	}
	// Check canonical targets of protected paths (e.g. /bin -> /usr/bin on usrmerge Linux).
	for pp := range protectedPaths {
		if cp, cerr := filepath.EvalSymlinks(pp); cerr == nil && filepath.Clean(cp) == real {
			return status.Errorf(codes.PermissionDenied, "%s resolves to protected system path %s", clean, pp)
		}
	}
	if normReal != normClean {
		for _, root := range criticalSystemRoots {
			if isWithinRoot(normReal, root) && !isWithinRoot(normClean, root) {
				return status.Errorf(codes.PermissionDenied, "%s escapes via symlink into protected system path %s", clean, root)
			}
		}
	}
	return nil
}

var (
	nameCacheMu sync.Mutex
	userNames   = map[uint32]string{}
	groupNames  = map[uint32]string{}
)

func lookupNames(uid, gid uint32) (string, string) {
	nameCacheMu.Lock()
	defer nameCacheMu.Unlock()
	u, ok := userNames[uid]
	if !ok {
		u = strconv.Itoa(int(uid))
		if usr, err := user.LookupId(u); err == nil {
			u = usr.Username
		}
		userNames[uid] = u
	}
	g, ok := groupNames[gid]
	if !ok {
		g = strconv.Itoa(int(gid))
		if grp, err := user.LookupGroupId(g); err == nil {
			g = grp.Name
		}
		groupNames[gid] = g
	}
	return u, g
}

// fileInfo builds a FileInfo from an Lstat result. Symlinks pointing to
// directories are reported with is_dir=true so the UI can navigate into them.
func fileInfo(p string, fi fs.FileInfo) *agentv1.FileInfo {
	info := &agentv1.FileInfo{
		Name:       fi.Name(),
		Path:       p,
		Size:       fi.Size(),
		ModeString: fi.Mode().String(),
		ModTime:    fi.ModTime().Unix(),
		IsDir:      fi.IsDir(),
		IsSymlink:  fi.Mode()&fs.ModeSymlink != 0,
	}
	info.Mode = uint32(fi.Mode().Perm())
	if fi.Mode()&fs.ModeSetuid != 0 {
		info.Mode |= 0o4000
	}
	if fi.Mode()&fs.ModeSetgid != 0 {
		info.Mode |= 0o2000
	}
	if fi.Mode()&fs.ModeSticky != 0 {
		info.Mode |= 0o1000
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		info.Owner, info.Group = lookupNames(st.Uid, st.Gid)
	}
	if info.IsSymlink {
		info.LinkTarget, _ = os.Readlink(p)
		if target, err := os.Stat(p); err == nil && target.IsDir() {
			info.IsDir = true
		}
	}
	return info
}

func (s *Service) ListDir(_ context.Context, req *agentv1.ListDirRequest) (*agentv1.ListDirResponse, error) {
	p := req.GetPath()
	if p == "" {
		p = homeDir()
	}
	p, err := absPath(p)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(p)
	if err != nil {
		return nil, toStatus(err)
	}
	out := make([]*agentv1.FileInfo, 0, len(entries))
	for _, e := range entries {
		full := filepath.Join(p, e.Name())
		fi, err := os.Lstat(full)
		if err != nil {
			continue // vanished between ReadDir and Lstat
		}
		out = append(out, fileInfo(full, fi))
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return out[i].Name < out[j].Name
	})
	return &agentv1.ListDirResponse{Path: p, Entries: out}, nil
}

func (s *Service) ReadFile(req *agentv1.ReadFileRequest, stream agentv1.AgentControlService_ReadFileServer) error {
	p, err := absPath(req.GetPath())
	if err != nil {
		return err
	}
	f, err := os.Open(p)
	if err != nil {
		return toStatus(err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return toStatus(err)
	}
	if fi.IsDir() {
		return status.Error(codes.FailedPrecondition, "is a directory")
	}
	if !fi.Mode().IsRegular() {
		return status.Error(codes.FailedPrecondition, "not a regular file")
	}
	if max := req.GetMaxSize(); max > 0 && fi.Size() > max {
		return status.Errorf(codes.FailedPrecondition, "file too large (%d bytes, limit %d)", fi.Size(), max)
	}
	lfi, err := os.Lstat(p)
	if err != nil {
		lfi = fi
	}
	resp := &agentv1.ReadFileResponse{Info: fileInfo(p, lfi)}
	buf := make([]byte, readChunk)
	for {
		n, err := f.Read(buf)
		if n > 0 {
			resp.Data = buf[:n]
			if err := stream.Send(resp); err != nil {
				return err
			}
			resp = &agentv1.ReadFileResponse{}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return toStatus(err)
		}
	}
	if resp.Info != nil { // empty file: still send info
		return stream.Send(resp)
	}
	return nil
}

func (s *Service) WriteFile(stream agentv1.AgentControlService_WriteFileServer) error {
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	h := first.GetHeader()
	if h == nil {
		return status.Error(codes.InvalidArgument, "first message must be header")
	}
	p, err := absPath(h.GetPath())
	if err != nil {
		return err
	}
	if err := checkProtectedPath(p); err != nil {
		return err
	}
	mode := fs.FileMode(h.GetMode()) & fs.ModePerm
	if mode == 0 {
		mode = 0o644
	}
	var uid, gid = -1, -1
	if existing, err := os.Stat(p); err == nil {
		if existing.IsDir() {
			return status.Error(codes.FailedPrecondition, "target is a directory")
		}
		if !h.GetOverwrite() {
			return status.Errorf(codes.AlreadyExists, "%s already exists", p)
		}
		mode = existing.Mode().Perm()
		if st, ok := existing.Sys().(*syscall.Stat_t); ok {
			uid, gid = int(st.Uid), int(st.Gid)
		}
	}

	// Write to a temp file in the same directory, then rename: readers never
	// see a half-written file, and a failed upload leaves the original intact.
	tmp, err := os.CreateTemp(filepath.Dir(p), ".opshub-upload-*")
	if err != nil {
		return toStatus(err)
	}
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	for {
		msg, err := stream.Recv()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if _, err := tmp.Write(msg.GetData()); err != nil {
			return toStatus(err)
		}
	}
	if err := tmp.Chmod(mode); err != nil {
		return toStatus(err)
	}
	if uid >= 0 {
		_ = tmp.Chown(uid, gid) // preserve ownership when overwriting (best effort)
	}
	if err := tmp.Close(); err != nil {
		return toStatus(err)
	}
	if h.GetOverwrite() {
		if err := os.Rename(tmp.Name(), p); err != nil {
			return toStatus(err)
		}
	} else {
		// The no-overwrite contract must hold at publication, not just
		// when checking the path before receiving the upload.
		if err := os.Link(tmp.Name(), p); err != nil {
			return toStatus(err)
		}
		if err := os.Remove(tmp.Name()); err != nil {
			return toStatus(err)
		}
	}
	ok = true
	fi, err := os.Lstat(p)
	if err != nil {
		return toStatus(err)
	}
	return stream.SendAndClose(&agentv1.WriteFileResponse{Info: fileInfo(p, fi)})
}

func (s *Service) MakeDir(_ context.Context, req *agentv1.MakeDirRequest) (*agentv1.MakeDirResponse, error) {
	p, err := absPath(req.GetPath())
	if err != nil {
		return nil, err
	}
	if err := checkProtectedPath(p); err != nil {
		return nil, err
	}
	if err := os.Mkdir(p, 0o755); err != nil {
		return nil, toStatus(err)
	}
	return &agentv1.MakeDirResponse{}, nil
}

func (s *Service) Rename(_ context.Context, req *agentv1.RenameRequest) (*agentv1.RenameResponse, error) {
	from, err := absPath(req.GetFrom())
	if err != nil {
		return nil, err
	}
	to, err := absPath(req.GetTo())
	if err != nil {
		return nil, err
	}
	if err := checkProtectedPath(from); err != nil {
		return nil, err
	}
	if err := checkProtectedPath(to); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(to); err == nil {
		return nil, status.Errorf(codes.AlreadyExists, "%s already exists", to)
	}
	if err := os.Rename(from, to); err != nil {
		return nil, toStatus(err)
	}
	return &agentv1.RenameResponse{}, nil
}

func (s *Service) Remove(_ context.Context, req *agentv1.RemoveRequest) (*agentv1.RemoveResponse, error) {
	paths := make([]string, 0, len(req.GetPaths()))
	for _, raw := range req.GetPaths() {
		p, err := absPath(raw)
		if err != nil {
			return nil, err
		}
		if err := checkProtectedPath(p); err != nil {
			return nil, err
		}
		paths = append(paths, p)
	}
	for _, p := range paths {
		if err := os.RemoveAll(p); err != nil {
			return nil, toStatus(err)
		}
		s.log.Info("removed", "path", p)
	}
	return &agentv1.RemoveResponse{}, nil
}

func (s *Service) Chmod(_ context.Context, req *agentv1.ChmodRequest) (*agentv1.ChmodResponse, error) {
	p, err := absPath(req.GetPath())
	if err != nil {
		return nil, err
	}
	if err := checkProtectedPath(p); err != nil {
		return nil, err
	}
	m := req.GetMode() & 0o7777
	mode := fs.FileMode(m & 0o777)
	if m&0o4000 != 0 {
		mode |= fs.ModeSetuid
	}
	if m&0o2000 != 0 {
		mode |= fs.ModeSetgid
	}
	if m&0o1000 != 0 {
		mode |= fs.ModeSticky
	}
	if !req.GetRecursive() {
		if err := os.Chmod(p, mode); err != nil {
			return nil, toStatus(err)
		}
		return &agentv1.ChmodResponse{}, nil
	}
	err = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil // never follow symlinks
		}
		return os.Chmod(path, mode)
	})
	if err != nil {
		return nil, toStatus(err)
	}
	return &agentv1.ChmodResponse{}, nil
}
