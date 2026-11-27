package nginxparser

import (
	"io/fs"
	"path/filepath"
	"strings"

	sitedomain "opshub/internal/modules/site/domain"
)

// ResolveLinks checks each path component before asking the filesystem about
// it. A link from a permitted config or certificate cannot trigger a lookup of
// a path already identified as sensitive. inspect returns a target only for a
// symlink and never follows it itself.
func ResolveLinks(filename string, canInspect func(string) bool, inspect func(string) (string, error)) (string, error) {
	seen := make(map[string]bool)
	for len(seen) <= MaxDepth {
		if !sitedomain.ValidNginxPath(filename) || seen[filename] || !canInspect(filename) {
			return "", fs.ErrPermission
		}
		seen[filename] = true
		parts := strings.Split(strings.TrimPrefix(filename, "/"), "/")
		current := ""
		for i, part := range parts {
			current += "/" + part
			if !canInspect(current) {
				return "", fs.ErrPermission
			}
			target, err := inspect(current)
			if err != nil {
				return "", err
			}
			if target != "" {
				if !filepath.IsAbs(target) {
					target = filepath.Join(filepath.Dir(current), target)
				}
				filename = filepath.Join(append([]string{target}, parts[i+1:]...)...)
				break
			}
			if i == len(parts)-1 {
				return filename, nil
			}
		}
	}
	return "", ErrInventorySize
}
