package control

import (
	"errors"
	"io/fs"
	"os/exec"
	"path/filepath"
	"strings"
)

const standardPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// completeExecEnv keeps the last supplied value of each variable and preserves
// user PATH precedence. It never changes the Agent's process environment.
func completeExecEnv(env []string) []string {
	values := make(map[string]string)
	var keys []string
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if _, exists := values[k]; !exists {
			keys = append(keys, k)
		}
		values[k] = v
	}
	p, exists := values["PATH"]
	if !exists {
		keys = append(keys, "PATH")
	}
	seen := map[string]bool{}
	for _, dir := range filepath.SplitList(p) {
		seen[dir] = true
	}
	for _, dir := range strings.Split(standardPath, ":") {
		if !seen[dir] {
			if p != "" {
				p += string(filepath.ListSeparator)
			}
			p += dir
			seen[dir] = true
		}
	}
	values["PATH"] = p
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+values[k])
	}
	return out
}

// resolveExecutable resolves against the child's prepared PATH, not os.Getenv.
// Preserve a denied candidate when no executable matches instead of collapsing
// EACCES into ErrNotFound as the Unix bare-name LookPath implementation does.
func resolveExecutable(name, dir string, env []string) (string, error) {
	if strings.ContainsAny(name, `/\`) {
		if !filepath.IsAbs(name) && dir != "" {
			var err error
			name, err = filepath.Abs(filepath.Join(dir, name))
			if err != nil {
				return "", err
			}
		}
		return exec.LookPath(name)
	}
	var pathValue string
	for _, kv := range env {
		if strings.HasPrefix(kv, "PATH=") {
			pathValue = strings.TrimPrefix(kv, "PATH=")
		}
	}
	var denied error
	for _, dir := range filepath.SplitList(pathValue) {
		candidate := filepath.Join(dir, name)
		// A bare relative candidate must not recursively consult process PATH.
		if !strings.ContainsRune(candidate, filepath.Separator) {
			candidate = "." + string(filepath.Separator) + candidate
		}
		p, err := exec.LookPath(candidate)
		if err == nil {
			if !filepath.IsAbs(p) {
				return "", &exec.Error{Name: name, Err: exec.ErrDot}
			}
			return p, nil
		}
		if errors.Is(err, fs.ErrPermission) {
			denied = err
		}
	}
	if denied != nil {
		return "", denied
	}
	return "", &exec.Error{Name: name, Err: exec.ErrNotFound}
}
