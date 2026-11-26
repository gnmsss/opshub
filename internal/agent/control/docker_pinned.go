package control

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const pinnedDockerSocketEnv = "OPSHUB_DOCKER_LOCAL_SOCKET"

var errPinnedDockerSocket = errors.New("pinned Docker socket unavailable or contradictory; no fallback")

func isComposeCLI(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	switch filepath.Base(argv[0]) {
	case "docker-compose":
		return true
	case "docker":
		return len(argv) >= 2 && argv[1] == "compose"
	}
	return false
}

// Keep the opt-in explicit even for an empty (invalid) configured value.
func dockerPinnedEndpoint(configured string, lookup func(string) (string, bool)) (string, error) {
	if !filepath.IsAbs(configured) || filepath.Clean(configured) != configured || configured == "/" ||
		strings.ContainsAny(configured, "\\:\x00\r\n") || len(configured) > 100 {
		return "", errPinnedDockerSocket
	}
	if host, exists := lookup("DOCKER_HOST"); exists && host != "" && host != "unix://"+configured {
		return "", errPinnedDockerSocket
	}
	for _, k := range []string{"DOCKER_CONTEXT", "DOCKER_TLS", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH", "DOCKER_CONFIG"} {
		if val, exists := lookup(k); exists && val != "" {
			return "", errPinnedDockerSocket
		}
	}
	return configured, nil
}

func pinnedSocketMetadata(sock string) (os.FileInfo, error) {
	for dir := filepath.Dir(sock); ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
			return nil, errPinnedDockerSocket
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return nil, errPinnedDockerSocket
		}
		if dir == "/" {
			break
		}
	}
	info, err := os.Lstat(sock)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm()&0002 != 0 {
		return nil, errPinnedDockerSocket
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 {
		return nil, errPinnedDockerSocket
	}
	return info, nil
}

// Compare identities just before and after dial. Neither this check
// nor a pathname-based dial is a kernel-atomic binding to a daemon.
func pinnedDockerHTTPClient(sock string, stat func(string) (os.FileInfo, error), dial func(context.Context, string, string) (net.Conn, error)) (*http.Client, error) {
	expected, err := stat(sock)
	if err != nil {
		return nil, errPinnedDockerSocket
	}
	return &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DisableKeepAlives: true, DisableCompression: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			current, err := stat(sock)
			if err != nil || !os.SameFile(expected, current) {
				return nil, errPinnedDockerSocket
			}
			conn, err := dial(ctx, "unix", sock)
			if err != nil {
				return nil, err
			}
			if conn == nil {
				return nil, errPinnedDockerSocket
			}
			after, err := stat(sock)
			if err != nil || !os.SameFile(expected, after) {
				_ = conn.Close()
				return nil, errPinnedDockerSocket
			}
			return conn, nil
		}},
	}, nil
}
