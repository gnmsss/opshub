package nginxparser

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	agentv1 "opshub/gen/opshub/agent/v1"
	sitedomain "opshub/internal/modules/site/domain"
)

const (
	MaxConfigBytes = 4 << 20
	MaxConfigFile  = 1 << 20
	MaxFiles       = 256
	MaxDepth       = 8
	maxNodes       = 14000
)

var ErrInventorySize = errors.New("Nginx inventory limit exceeded")

var ConfigRoots = []string{"/etc/nginx", "/usr/local/nginx/conf", "/usr/local/openresty/nginx/conf", "/www/server/nginx/conf", "/opt/nginx/conf"}

var moduleConfigRoots = []string{"/usr/share/nginx/modules-available", "/usr/share/nginx/modules"}

var MainConfigs = []string{
	"/etc/nginx/nginx.conf", "/usr/local/nginx/conf/nginx.conf",
	"/usr/local/openresty/nginx/conf/nginx.conf", "/www/server/nginx/conf/nginx.conf",
	"/opt/nginx/conf/nginx.conf",
}

type InventoryFS interface {
	Canonical(context.Context, string, func(string) bool) (string, error)
	Read(context.Context, string, int) ([]byte, fs.FileInfo, error)
	Names(context.Context, string) ([]string, error)
}

func Inspect(ctx context.Context, filesystem InventoryFS, main string, roots []string) (*agentv1.DiscoverNginxSitesResponse, error) {
	g := configGraph{
		ctx: ctx, fs: filesystem, base: filepath.Dir(main), main: main, roots: roots,
		files: map[string]*File{}, identities: map[string]fs.FileInfo{}, active: map[string]bool{}, sensitive: map[string]bool{},
		certs: map[string]*agentv1.NginxInventoryCertificate{},
	}
	nodes, err := g.load(main, 0)
	if err != nil {
		return nil, err
	}
	entries, capped := Project(nodes, g.certificate)
	view := &agentv1.DiscoverNginxSitesResponse{Status: "ready", DiscoveryMode: "static_fallback"}
	// Leave headroom for the transport and keep cached payloads bounded.
	budget := 1 << 20
	for _, entry := range entries {
		budget -= proto.Size(entry) + 8
		if budget < 0 {
			capped = true
			break
		}
		view.Entries = append(view.Entries, entry)
	}
	view.Truncated = g.truncated || capped
	if g.partial || view.Truncated || ctx.Err() != nil {
		view.Status = "partial"
	}
	if g.partial || ctx.Err() != nil {
		view.Warnings = append(view.Warnings, "部分配置文件无法完成扫描。")
	}
	if view.Truncated {
		view.Warnings = append(view.Warnings, "发现结果达到大小限制。")
	}
	return view, nil
}

type configGraph struct {
	ctx          context.Context
	fs           InventoryFS
	base, main   string
	roots        []string
	files        map[string]*File
	identities   map[string]fs.FileInfo
	active       map[string]bool
	sensitive    map[string]bool
	certs        map[string]*agentv1.NginxInventoryCertificate
	bytes, nodes int
	partial      bool
	truncated    bool
}

func InsideRoot(path string, roots []string) bool {
	return slices.ContainsFunc(roots, func(root string) bool {
		return root != "/" && (path == root || strings.HasPrefix(path, root+"/"))
	})
}

func ConfigName(path string) bool {
	if !sitedomain.ValidNginxPath(path) || privateKeyName(path) {
		return false
	}
	low := strings.ToLower(path)
	for _, suffix := range []string{".key", ".pem", ".crt", ".cer", ".der", ".p12", ".pfx", ".htpasswd", ".so"} {
		if strings.HasSuffix(low, suffix) {
			return false
		}
	}
	for _, part := range strings.Split(low, "/") {
		switch part {
		case ".ssh", "keys", "secrets", "passwd", "shadow", "htpasswd":
			return false
		}
	}
	return true
}

func (g *configGraph) absolute(path string) string {
	if !filepath.IsAbs(path) {
		path = g.base + "/" + path
	}
	return path
}

func (g *configGraph) within(path string) bool {
	return path == g.main || InsideRoot(path, g.roots) ||
		strings.HasSuffix(path, ".conf") &&
			(strings.HasPrefix(path, "/etc/letsencrypt/") || InsideRoot(path, moduleConfigRoots))
}

func (g *configGraph) canInspectPath(path string) bool {
	return !g.sensitive[path] && !privateCertificateDir(path)
}

func (g *configGraph) load(path string, depth int) ([]*Node, error) {
	if depth > MaxDepth {
		return nil, ErrInventorySize
	}
	if err := g.ctx.Err(); err != nil {
		return nil, err
	}
	if !g.within(path) || !ConfigName(path) || g.sensitive[path] {
		return nil, fs.ErrPermission
	}
	file := g.files[path]
	if file == nil {
		if len(g.files) >= MaxFiles {
			return nil, ErrInventorySize
		}
		real, err := g.fs.Canonical(g.ctx, path, g.canInspectPath)
		if err != nil {
			return nil, err
		}
		if !g.within(real) || !ConfigName(real) || g.sensitive[real] {
			return nil, fs.ErrPermission
		}
		raw, identity, err := g.fs.Read(g.ctx, real, min(MaxConfigFile, MaxConfigBytes-g.bytes))
		if err != nil {
			return nil, err
		}
		g.bytes += len(raw)
		file, err = Parse(path, real, string(raw))
		if err != nil {
			return nil, err
		}
		g.markSensitive(file.Nodes)
		g.files[path] = file
		g.identities[file.Canonical] = identity
	}
	for active := range g.active {
		l, r := g.identities[active], g.identities[file.Canonical]
		if active == file.Canonical || l != nil && r != nil && os.SameFile(l, r) {
			return nil, fs.ErrPermission
		}
	}
	g.active[file.Canonical] = true
	defer delete(g.active, file.Canonical)
	return g.expand(file.Nodes, depth), nil
}

func (g *configGraph) markSensitive(nodes []*Node) {
	for _, n := range nodes {
		switch n.Name {
		case "ssl_certificate_key", "ssl_password_file", "auth_basic_user_file", "proxy_ssl_certificate_key", "proxy_ssl_password_file",
			"grpc_ssl_certificate_key", "uwsgi_ssl_certificate_key", "ssl_session_ticket_key", "auth_jwt_key_file":
			if len(n.Args) != 0 {
				// Sensitive directives provide a lexical deny list. Resolving
				// them on disk would inspect the private files themselves.
				g.sensitive[filepath.Clean(g.absolute(n.Args[0]))] = true
			}
		}
		g.markSensitive(n.Children)
	}
}

func (g *configGraph) expand(nodes []*Node, depth int) []*Node {
	var out []*Node
	for _, node := range nodes {
		if g.ctx.Err() != nil || g.nodes >= maxNodes {
			g.partial = true
			g.truncated = g.truncated || g.nodes >= maxNodes
			break
		}
		g.nodes++
		if node.Name != "include" || len(node.Args) != 1 || node.Block {
			copy := *node
			copy.Children = g.expand(node.Children, depth)
			out = append(out, &copy)
			continue
		}
		paths, err := g.includePaths(g.absolute(node.Args[0]))
		if err != nil {
			g.partial = true
			g.truncated = g.truncated || errors.Is(err, ErrInventorySize)
			continue
		}
		for _, path := range paths {
			children, err := g.load(path, depth+1)
			if err != nil {
				g.partial = true
				g.truncated = g.truncated || errors.Is(err, ErrInventorySize)
				continue
			}
			out = append(out, children...)
		}
	}
	return out
}

func (g *configGraph) includePaths(pattern string) ([]string, error) {
	if strings.Contains(pattern, "..") {
		return nil, fs.ErrPermission
	}
	pattern = filepath.Clean(pattern)
	if !g.within(pattern) {
		return nil, fs.ErrPermission
	}
	first := strings.IndexAny(pattern, "*?[")
	if first < 0 {
		return []string{pattern}, nil
	}
	// Walk only the wildcard portion. Every opened directory must remain
	// under an admitted root, including after resolving links.
	slash := strings.LastIndex(pattern[:first], "/")
	if slash <= 0 {
		return nil, fs.ErrPermission
	}
	paths := []string{pattern[:slash]}
	for _, part := range strings.Split(pattern[slash+1:], "/") {
		var next []string
		for _, parent := range paths {
			if g.ctx.Err() != nil {
				return nil, g.ctx.Err()
			}
			if g.sensitive[parent] {
				return nil, fs.ErrPermission
			}
			real, err := g.fs.Canonical(g.ctx, parent, g.canInspectPath)
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					continue
				}
				return nil, err
			}
			if !sitedomain.ValidNginxPath(real) || g.sensitive[real] ||
				!g.within(real) && !slices.Contains(moduleConfigRoots, real) {
				return nil, fs.ErrPermission
			}
			names, err := g.fs.Names(g.ctx, real)
			if err != nil {
				return nil, err
			}
			if len(names) > 2048 {
				return nil, ErrInventorySize
			}
			for _, name := range names {
				match, err := filepath.Match(part, name)
				if err != nil {
					return nil, err
				}
				if match && (!strings.HasPrefix(name, ".") || strings.HasPrefix(part, ".")) {
					next = append(next, filepath.Join(parent, name))
					if len(next) > MaxFiles {
						return nil, ErrInventorySize
					}
				}
			}
		}
		slices.Sort(next)
		paths = next
	}
	return paths, nil
}

func (g *configGraph) certificate(raw string) *agentv1.NginxInventoryCertificate {
	if cached := g.certs[raw]; cached != nil {
		return cached
	}
	path := filepath.Clean(g.absolute(raw))
	if strings.Contains(raw, "..") || !sitedomain.ValidNginxPath(path) ||
		g.sensitive[path] || privateKeyName(path) || privateCertificateDir(path) {
		return &agentv1.NginxInventoryCertificate{Path: Hidden, Status: "unknown"}
	}
	unknown := &agentv1.NginxInventoryCertificate{Path: path, Status: "unknown"}
	if g.ctx.Err() != nil || len(g.certs) >= 64 {
		return unknown
	}
	g.certs[raw] = unknown
	roots := append(slices.Clone(g.roots), "/etc/letsencrypt", "/etc/pki/tls/certs", "/etc/ssl",
		"/var/lib/acme", "/etc/acme.sh", "/root/.acme.sh")
	if !publicCertificatePath(path, roots) {
		return unknown
	}
	real, err := g.fs.Canonical(g.ctx, path, g.canInspectPath)
	if err != nil || !publicCertificatePath(real, roots) || g.sensitive[real] {
		return unknown
	}
	buf, _, err := g.fs.Read(g.ctx, real, CertificateLimit)
	if err != nil {
		return unknown
	}
	out := PublicCertificate(path, buf)
	g.certs[raw] = out
	return out
}

func publicCertificatePath(path string, roots []string) bool {
	if !sitedomain.ValidNginxPath(path) || !InsideRoot(path, roots) ||
		privateCertificateDir(path) || privateKeyName(path) {
		return false
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".pem", ".crt", ".cer":
		return true
	}
	return false
}

func privateCertificateDir(path string) bool {
	return path == "/etc/ssl/private" || strings.HasPrefix(path, "/etc/ssl/private/")
}

func privateKeyName(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	return strings.Contains(base, "privkey") || strings.Contains(base, "private") ||
		strings.HasSuffix(base, ".key") || strings.Contains(base, "-key.") || strings.Contains(base, "_key.")
}

// InspectManaged reads the host bind mount used by the managed container.
// Running config validation inside the live container would give it access
// to the live certificate keys and writable log volumes.
func InspectManaged(ctx context.Context, filesystem InventoryFS, dir string) (*agentv1.DiscoverNginxSitesResponse, error) {
	if !ConfigName(dir) || strings.Count(dir, "/") < 3 {
		return nil, fs.ErrPermission
	}
	if _, err := filesystem.Names(ctx, dir); err != nil {
		return nil, err
	}
	main := filepath.Join(dir, "opshub-inventory-main.conf")
	mounted := managedInventoryFS{InventoryFS: filesystem, main: main, dir: dir}
	return Inspect(ctx, mounted, main, []string{dir, filepath.Dir(dir)})
}

type managedInventoryFS struct {
	InventoryFS
	main, dir string
}

func (m managedInventoryFS) Canonical(ctx context.Context, path string, canInspect func(string) bool) (string, error) {
	if path == m.main {
		return path, nil
	}
	return m.InventoryFS.Canonical(ctx, path, canInspect)
}

func (m managedInventoryFS) Read(ctx context.Context, path string, limit int) ([]byte, fs.FileInfo, error) {
	if path == m.main {
		return []byte("http { include " + m.dir + "/*.conf; }"), nil, nil
	}
	return m.InventoryFS.Read(ctx, path, limit)
}

func MergeInventory(native, managed *agentv1.DiscoverNginxSitesResponse) *agentv1.DiscoverNginxSitesResponse {
	if managed == nil {
		return native
	}
	if native == nil || native.GetStatus() == "not_detected" {
		return managed
	}
	seen := make(map[string]bool, len(native.Entries))
	for _, entry := range native.Entries {
		seen[entry.Id] = true
	}
	for _, entry := range managed.Entries {
		if !seen[entry.Id] {
			native.Entries = append(native.Entries, entry)
		}
	}
	native.Truncated = native.Truncated || managed.Truncated
	if native.Status != "ready" || managed.Status != "ready" {
		native.Status = "partial"
	}
	native.DiscoveryMode = "static_fallback"
	native.Warnings = appendUnique(native.Warnings, managed.Warnings...)
	return native
}
