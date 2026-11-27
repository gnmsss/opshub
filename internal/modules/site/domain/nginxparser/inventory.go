package nginxparser

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	agentv1 "opshub/gen/opshub/agent/v1"
)

const Hidden = "[已隐藏]"

type ReadCertificate func(path string) *agentv1.NginxInventoryCertificate

func source(n *Node) *agentv1.NginxInventorySource {
	return &agentv1.NginxInventorySource{
		Path: label(n.File.Path), CanonicalPath: label(n.File.Canonical), Line: int32(n.Line), EndLine: int32(n.EndLine),
		ManagedHeader: HasHeader(n.File.Text, ManagedSiteHeader),
	}
}

func arg(n *Node, index int) string {
	if index >= len(n.Args) {
		return ""
	}
	return n.Args[index]
}

func appendUnique(list []string, values ...string) []string {
	for _, value := range values {
		if value != "" && !slices.Contains(list, value) {
			list = append(list, value)
		}
	}
	return list
}

func label(raw string) string {
	if !utf8.ValidString(raw) || len(raw) > 1024 || strings.ContainsFunc(raw, func(c rune) bool { return c < 32 || c == 127 }) {
		return Hidden
	}
	low := strings.ToLower(raw)
	if strings.Contains(low, "-----begin") || strings.HasPrefix(low, "bearer ") || strings.HasPrefix(low, "basic ") {
		return Hidden
	}
	return raw
}

func target(raw string) string {
	if strings.Contains(raw, "://") {
		// Preserve the Nginx unix-socket syntax, which is not a standard URL.
		if !strings.HasPrefix(raw, "http://unix:") && !strings.HasPrefix(raw, "https://unix:") {
			u, err := url.Parse(raw)
			if err != nil || u.User != nil {
				return Hidden
			}
		}
	}
	if strings.Contains(raw, "@") {
		return Hidden
	}
	raw, _, _ = strings.Cut(raw, "?")
	raw, _, _ = strings.Cut(raw, "#")
	return label(raw)
}

type nginxScope struct {
	upstreams map[string][]string
	sni       map[string]*Node
	http2     bool
	preread   bool
	http3     bool
	certPaths []string
}

func scope(nodes []*Node) nginxScope {
	s := nginxScope{upstreams: map[string][]string{}, sni: map[string]*Node{}}
	for _, n := range nodes {
		switch n.Name {
		case "upstream":
			for _, member := range n.Children {
				if member.Name == "server" {
					s.upstreams[arg(n, 0)] = appendUnique(s.upstreams[arg(n, 0)], target(arg(member, 0)))
				}
			}
		case "map":
			if arg(n, 0) == "$ssl_preread_server_name" && strings.HasPrefix(arg(n, 1), "$") && n.Block {
				s.sni[arg(n, 1)] = n
			}
		case "http2":
			s.http2 = arg(n, 0) == "on"
		case "http3":
			s.http3 = arg(n, 0) == "on"
		case "ssl_preread":
			s.preread = arg(n, 0) == "on"
		case "ssl_certificate":
			s.certPaths = appendUnique(s.certPaths, arg(n, 0))
		}
	}
	return s
}

// Project builds the HTTP and stream inventories after includes have been
// expanded. The only outbound text is an allowlisted projection of the AST.
func Project(nodes []*Node, cert ReadCertificate) ([]*agentv1.NginxInventoryEntry, bool) {
	var entries []*agentv1.NginxInventoryEntry
	var capped bool
outer:
	for _, top := range nodes {
		if !top.Block || top.Name != "http" && top.Name != "stream" {
			continue
		}
		s := scope(top.Children)
		for _, n := range top.Children {
			if n.Name == "server" && n.Block {
				if len(entries) == 512 {
					capped = true
					break outer
				}
				entries = append(entries, projectServer(n, top.Name, s, cert))
			}
		}
	}
	entries = combineHTTP(entries)
	for _, entry := range entries {
		h := sha256.New()
		fmt.Fprint(h, entry.Protocol, "\n")
		for _, src := range entry.Sources {
			fmt.Fprint(h, src.Path, ":", src.Line, "\n")
		}
		entry.Id = hex.EncodeToString(h.Sum(nil)[:16])
	}
	return entries, capped
}

func projectServer(n *Node, protocol string, s nginxScope, cert ReadCertificate) *agentv1.NginxInventoryEntry {
	entry := &agentv1.NginxInventoryEntry{Protocol: protocol, Sources: []*agentv1.NginxInventorySource{source(n)}}
	http2, http3, preread := s.http2, s.http3, s.preread
	var paths []string
	for _, d := range n.Children {
		switch d.Name {
		case "server_name":
			for _, name := range d.Args {
				if view := label(name); view != Hidden {
					entry.Names = appendUnique(entry.Names, view)
				}
			}
		case "http2":
			http2 = arg(d, 0) == "on"
		case "http3":
			http3 = arg(d, 0) == "on"
		case "ssl_preread":
			preread = arg(d, 0) == "on"
		case "ssl_certificate":
			paths = appendUnique(paths, arg(d, 0))
		}
	}
	for _, d := range n.Children {
		if d.Name == "listen" && arg(d, 0) != "" {
			l := listener(d.Args, http2, http3)
			entry.Listeners = append(entry.Listeners, l)
			entry.TlsPassthrough = entry.TlsPassthrough || protocol == "stream" && preread && !l.Ssl && l.Transport == "tcp"
		}
	}
	if len(entry.Listeners) == 0 && protocol == "http" {
		entry.Listeners = []*agentv1.NginxInventoryListener{{Address: "*", Port: 80, Transport: "tcp", Http2: http2, Http3: http3}}
	}
	if len(paths) == 0 && slices.ContainsFunc(entry.Listeners, func(l *agentv1.NginxInventoryListener) bool { return l.Ssl }) {
		paths = s.certPaths
	}
	for _, p := range paths {
		if label(p) == Hidden {
			entry.Certificates = append(entry.Certificates, &agentv1.NginxInventoryCertificate{Path: Hidden, Status: "unknown"})
		} else {
			entry.Certificates = append(entry.Certificates, cert(p))
		}
	}
	if protocol == "http" {
		httpRoutes(n.Children, "/", s, entry)
		if len(entry.Kinds) == 0 {
			entry.Kinds = []string{"http"}
		}
	} else {
		entry.Kinds = []string{"stream"}
		for _, d := range n.Children {
			if d.Name == "proxy_pass" {
				streamRoutes(d, s, entry)
			}
		}
		if entry.TlsPassthrough {
			entry.Kinds = append(entry.Kinds, "sni")
		}
	}
	var preview strings.Builder
	previewNode(&preview, n, 0)
	if protocol == "stream" {
		shown := map[*Node]bool{}
		for _, d := range n.Children {
			if m := s.sni[arg(d, 0)]; d.Name == "proxy_pass" && m != nil && !shown[m] {
				shown[m] = true
				fmt.Fprintf(&preview, "\n# SNI map %s:%d\n", label(m.File.Path), m.Line)
				previewSNIMap(&preview, m)
			}
		}
	}
	entry.Preview = boundedPreview(preview.String())
	return entry
}

func listener(args []string, http2, http3 bool) *agentv1.NginxInventoryListener {
	l := &agentv1.NginxInventoryListener{Address: label(args[0]), Transport: "tcp"}
	quic := slices.Contains(args[1:], "quic")
	if quic || slices.Contains(args[1:], "udp") {
		l.Transport = "udp"
	}
	l.Ssl = quic || slices.Contains(args[1:], "ssl")
	l.Http3 = http3 || quic || slices.Contains(args[1:], "http3")
	l.Http2 = http2 || slices.Contains(args[1:], "http2")
	l.ProxyProtocol = slices.Contains(args[1:], "proxy_protocol")
	l.DefaultServer = slices.Contains(args[1:], "default_server") || slices.Contains(args[1:], "default")
	port := args[0]
	if !strings.HasPrefix(args[0], "unix:") {
		if host, p, err := net.SplitHostPort(args[0]); err == nil {
			l.Address, port = label(host), p
		}
		if value, err := strconv.ParseUint(port, 10, 16); err == nil {
			l.Port = uint32(value)
			if port == args[0] {
				l.Address = "*"
			}
		}
	}
	return l
}

func addRoute(entry *agentv1.NginxInventoryEntry, n *Node, location, kind, raw string, s nginxScope, sni string) {
	value := raw
	if kind != "redirect" && kind != "return" {
		value = target(raw)
	}
	r := &agentv1.NginxInventoryRoute{
		Location: location, Kind: kind, Target: value, Source: source(n), Sni: sni,
	}
	name := raw
	if _, after, ok := strings.Cut(raw, "://"); ok {
		name, _, _ = strings.Cut(after, "/")
	}
	r.UpstreamMembers = s.upstreams[name]
	entry.Routes = append(entry.Routes, r)
	entry.Kinds = appendUnique(entry.Kinds, kind)
}

func httpRoutes(nodes []*Node, location string, s nginxScope, entry *agentv1.NginxInventoryEntry) {
	for _, d := range nodes {
		switch d.Name {
		case "location":
			p := label(strings.Join(d.Args, " "))
			if strings.Contains(p, "/.well-known/acme-challenge") {
				entry.Kinds = appendUnique(entry.Kinds, "acme_challenge")
				before := len(entry.Routes)
				httpRoutes(d.Children, p, s, entry)
				if len(entry.Routes) == before {
					addRoute(entry, d, p, "acme_challenge", "", s, "")
				}
			} else {
				before := len(entry.Routes)
				httpRoutes(d.Children, p, s, entry)
				if len(entry.Routes) == before {
					addRoute(entry, d, p, "location", "", s, "")
				}
			}
		case "proxy_pass":
			addRoute(entry, d, location, "proxy", arg(d, 0), s, "")
		case "grpc_pass", "fastcgi_pass", "uwsgi_pass":
			addRoute(entry, d, location, strings.TrimSuffix(d.Name, "_pass"), arg(d, 0), s, "")
		case "root", "alias":
			kind := "static"
			if strings.Contains(location, "/.well-known/acme-challenge") {
				kind = "acme_challenge"
			}
			addRoute(entry, d, location, kind, arg(d, 0), s, "")
		case "return":
			kind := "return"
			code, _ := strconv.Atoi(arg(d, 0))
			if code >= 300 && code <= 399 || code == 0 && strings.Contains(arg(d, 0), "://") {
				kind = "redirect"
			}
			addRoute(entry, d, location, kind, returnValue(d), s, "")
		case "rewrite":
			addRoute(entry, d, location, "rewrite", arg(d, 1), s, "")
		case "if", "limit_except":
			httpRoutes(d.Children, location, s, entry)
		}
	}
}

func streamRoutes(n *Node, s nginxScope, entry *agentv1.NginxInventoryEntry) {
	raw := arg(n, 0)
	key := "$" + strings.TrimSuffix(strings.TrimPrefix(raw, "$"+"{"), "}")
	m := s.sni[raw]
	if m == nil && strings.HasPrefix(raw, "$"+"{") {
		m = s.sni[key]
	}
	if m == nil {
		addRoute(entry, n, "", "stream", raw, s, "")
		return
	}
	start := len(entry.Routes)
	for _, mapping := range m.Children {
		if len(mapping.Args) != 1 || mapping.Block || mapping.Name == "include" {
			continue
		}
		name := label(mapping.Name)
		if name != Hidden && name != "default" {
			entry.Names = appendUnique(entry.Names, name)
		}
		addRoute(entry, mapping, "", "stream", mapping.Args[0], s, name)
	}
	if len(entry.Routes) == start {
		addRoute(entry, n, "", "stream", raw, s, "")
	}
}

func returnValue(n *Node) string {
	first := arg(n, 0)
	code, err := strconv.Atoi(first)
	if err != nil {
		if strings.Contains(first, "://") {
			return target(first)
		}
		return Hidden
	}
	if code >= 300 && code <= 399 && arg(n, 1) != "" {
		return first + " " + target(arg(n, 1))
	}
	return first
}

func previewArgs(n *Node) string {
	switch n.Name {
	case "server":
		if n.Block {
			return ""
		}
	case "server_name", "listen", "location", "http2", "http3", "ssl_preread", "root", "alias",
		"proxy_pass", "grpc_pass", "fastcgi_pass", "uwsgi_pass", "include":
		args := make([]string, 0, len(n.Args))
		for _, v := range n.Args {
			if n.Name == "location" && strings.HasPrefix(v, "@") {
				args = append(args, label(v))
			} else {
				args = append(args, target(v))
			}
		}
		return strings.Join(args, " ")
	case "return":
		return returnValue(n)
	case "rewrite":
		return label(arg(n, 0)) + " " + target(arg(n, 1)) + " " + label(arg(n, 2))
	}
	if len(n.Args) > 0 {
		return Hidden
	}
	return ""
}

const PreviewLimit = 64 << 10

const previewTruncation = "\n# 预览已截断\n"

func boundedPreview(body string) string {
	if len(body) <= PreviewLimit {
		return body
	}
	cut := strings.LastIndexByte(body[:PreviewLimit-len(previewTruncation)], '\n')
	if cut < 0 {
		return previewTruncation
	}
	return body[:cut] + previewTruncation
}

func previewNode(out *strings.Builder, n *Node, depth int) {
	if out.Len() >= PreviewLimit-1400 {
		return
	}
	pad := strings.Repeat("  ", depth)
	var name string
	switch n.Name {
	case "server", "server_name", "listen", "location", "http2", "http3", "ssl_preread", "root", "alias",
		"proxy_pass", "grpc_pass", "fastcgi_pass", "uwsgi_pass", "ssl_certificate", "include", "return", "rewrite", "if", "limit_except",
		"proxy_set_header", "auth_basic_user_file", "ssl_certificate_key", "ssl_password_file":
		name = n.Name
	default:
		fmt.Fprintf(out, "%s# 指令已隐藏（L%d）\n", pad, n.Line)
		return
	}
	args := previewArgs(n)
	if args != "" {
		name += " " + args
	}
	if len(name) > 1200 {
		name = Hidden
	}
	if !n.Block {
		fmt.Fprintf(out, "%s%s;  # L%d\n", pad, name, n.Line)
		return
	}
	fmt.Fprintf(out, "%s%s {  # L%d\n", pad, name, n.Line)
	for _, d := range n.Children {
		if out.Len() >= PreviewLimit-1400 {
			out.WriteString("  # 预览已截断\n")
			break
		}
		previewNode(out, d, depth+1)
	}
	fmt.Fprintf(out, "%s}\n", pad)
}

func previewSNIMap(out *strings.Builder, n *Node) {
	if out.Len() >= PreviewLimit-1400 {
		return
	}
	fmt.Fprintf(out, "map $ssl_preread_server_name %s {  # L%d\n", label(arg(n, 1)), n.Line)
	for _, mapping := range n.Children {
		if out.Len() >= PreviewLimit-2300 {
			out.WriteString("  # 预览已截断\n")
			break
		}
		if len(mapping.Args) == 1 && !mapping.Block && mapping.Name != "include" {
			fmt.Fprintf(out, "  %s %s;  # L%d\n", label(mapping.Name), target(arg(mapping, 0)), mapping.Line)
		}
	}
	out.WriteString("}\n")
}

func groupNames(entry *agentv1.NginxInventoryEntry) []string {
	var names []string
	for _, n := range entry.Names {
		if n != "_" && n != "$hostname" && !strings.HasPrefix(n, "~") {
			names = appendUnique(names, strings.ToLower(strings.TrimSuffix(n, ".")))
		}
	}
	slices.Sort(names)
	return names
}

func httpsBusiness(entry *agentv1.NginxInventoryEntry) bool {
	return slices.ContainsFunc(entry.Listeners, func(l *agentv1.NginxInventoryListener) bool {
		return l.Ssl && (l.Port == 443 || l.Port == 10443)
	})
}

func httpCompanion(entry *agentv1.NginxInventoryEntry) bool {
	if len(entry.Listeners) == 0 || slices.ContainsFunc(entry.Listeners, func(l *agentv1.NginxInventoryListener) bool {
		return l.Port != 80 || l.Ssl
	}) {
		return false
	}
	return httpsRedirect(entry) || len(entry.Routes) > 0 && !slices.ContainsFunc(entry.Routes,
		func(r *agentv1.NginxInventoryRoute) bool { return r.Kind != "acme_challenge" })
}

func httpsRedirect(entry *agentv1.NginxInventoryEntry) bool {
	return slices.ContainsFunc(entry.Routes, func(r *agentv1.NginxInventoryRoute) bool {
		return r.Kind == "redirect" && (strings.HasPrefix(r.Target, "https://") || strings.Contains(r.Target, " https://")) ||
			r.Kind == "rewrite" && strings.HasPrefix(r.Target, "https://")
	})
}

func combineHTTP(entries []*agentv1.NginxInventoryEntry) []*agentv1.NginxInventoryEntry {
	type match struct{ file, domains string }
	business := make(map[match]*agentv1.NginxInventoryEntry)
	key := func(entry *agentv1.NginxInventoryEntry) match {
		return match{entry.Sources[0].Path, strings.Join(groupNames(entry), "\x00")}
	}
	for _, entry := range entries {
		if entry.Protocol == "http" && httpsBusiness(entry) {
			k := key(entry)
			if k.domains != "" && business[k] == nil {
				business[k] = entry
			}
		}
	}
	out := entries[:0]
	for _, entry := range entries {
		if entry.Protocol == "http" && httpCompanion(entry) {
			if dst := business[key(entry)]; dst != nil {
				dst.HttpRedirectToHttps = dst.HttpRedirectToHttps || httpsRedirect(entry)
				mergeHTTP(dst, entry)
				continue
			}
		}
		out = append(out, entry)
	}
	return out
}

func mergeHTTP(dst, src *agentv1.NginxInventoryEntry) {
	dst.Names = appendUnique(dst.Names, src.Names...)
	dst.Kinds = appendUnique(dst.Kinds, src.Kinds...)
	dst.Sources = append(dst.Sources, src.Sources...)
	dst.Routes = append(dst.Routes, src.Routes...)
	for _, l := range src.Listeners {
		if !slices.ContainsFunc(dst.Listeners, func(old *agentv1.NginxInventoryListener) bool { return proto.Equal(old, l) }) {
			dst.Listeners = append(dst.Listeners, l)
		}
	}
	for _, cert := range src.Certificates {
		if !slices.ContainsFunc(dst.Certificates, func(old *agentv1.NginxInventoryCertificate) bool { return proto.Equal(old, cert) }) {
			dst.Certificates = append(dst.Certificates, cert)
		}
	}
	if len(dst.Preview)+len(src.Preview)+len(src.Sources[0].Path)+64 < PreviewLimit {
		dst.Preview += fmt.Sprintf("\n# %s:%d\n%s", src.Sources[0].Path, src.Sources[0].Line, src.Preview)
	} else if !strings.HasSuffix(dst.Preview, "# 预览已截断\n") {
		dst.Preview = boundedPreview(dst.Preview + previewTruncation)
	}
}
