//go:build unix

package control

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	sitedomain "opshub/internal/modules/site/domain"
)

// Callers check the resolved path against an allowed root. O_NOFOLLOW on
// every component ensures a replaced symlink cannot redirect that open.
func openNginxInventoryPath(path string, directory bool) (*os.File, error) {
	if !sitedomain.ValidNginxPath(path) {
		return nil, fs.ErrPermission
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, part := range parts {
		flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
		if i < len(parts)-1 || directory {
			flags |= unix.O_DIRECTORY
		}
		next, err := unix.Openat(fd, part, flags, 0)
		unix.Close(fd)
		if err != nil {
			return nil, err
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), path), nil
}

// The executable must come from a trusted installation. Config and
// certificate paths use the separate read-only inventory checks.
func trustedNginxPath(path string) bool {
	if !sitedomain.ValidNginxPath(path) {
		return false
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil || !sitedomain.ValidNginxPath(real) {
		return false
	}
	for _, spelling := range []string{path, real} {
		for p := spelling; p != "/"; p = filepath.Dir(p) {
			info, err := os.Stat(p)
			if err != nil || info.Mode().Perm()&0o022 != 0 {
				return false
			}
			st, ok := info.Sys().(*syscall.Stat_t)
			if !ok || st.Uid != 0 {
				return false
			}
		}
	}
	return true
}
