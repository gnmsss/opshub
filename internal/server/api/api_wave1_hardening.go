package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"opshub/internal/platform/httpkit"
	"opshub/internal/server/store"
	"opshub/internal/server/web"
)

// defaultMaxUploadBytes caps file upload streams at 512 MiB unless overridden.
const defaultMaxUploadBytes int64 = 512 << 20

func (a *API) maxUploadBytes() int64 {
	if a != nil && a.cfg.MaxUploadBytes > 0 {
		return a.cfg.MaxUploadBytes
	}
	return defaultMaxUploadBytes
}

// ParseTrustedProxies parses a comma-separated list of CIDR prefixes or single
// IP addresses into canonical netip.Prefix entries. An empty string returns nil
// (trust RemoteAddr only).
func ParseTrustedProxies(raw string) ([]netip.Prefix, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	parts := strings.Split(trimmed, ",")
	out := make([]netip.Prefix, 0, len(parts))
	for _, part := range parts {
		token := strings.TrimSpace(part)
		if token == "" {
			return nil, fmt.Errorf("invalid trusted proxy entry: empty value in %q", raw)
		}
		if strings.Contains(token, "/") {
			p, err := netip.ParsePrefix(token)
			if err != nil {
				return nil, fmt.Errorf("invalid trusted proxy CIDR %q: %w", token, err)
			}
			addr := p.Addr().Unmap()
			bits := p.Bits()
			if p.Addr().Is4In6() && bits >= 96 {
				bits -= 96
			}
			out = append(out, netip.PrefixFrom(addr, bits).Masked())
			continue
		}
		addr, err := netip.ParseAddr(token)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted proxy IP %q: %w", token, err)
		}
		addr = addr.Unmap()
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return out, nil
}

func isTrustedProxyAddr(addr netip.Addr, trusted []netip.Prefix) bool {
	addr = addr.Unmap()
	for _, p := range trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ClientIP determines the client IP address for rate limiting and logging.
// When trustedProxies is empty or r.RemoteAddr is not inside trustedProxies,
// X-Forwarded-For is ignored and r.RemoteAddr is returned directly.
// When r.RemoteAddr is inside trustedProxies, X-Forwarded-For is walked
// right-to-left and the first untrusted IP is returned.
func ClientIP(r *http.Request, trustedProxies []netip.Prefix) string {
	remoteHost, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remoteHost = strings.TrimSpace(r.RemoteAddr)
	}
	remoteAddr, parseErr := netip.ParseAddr(remoteHost)
	if parseErr != nil {
		return remoteHost
	}
	remoteAddr = remoteAddr.Unmap()
	if len(trustedProxies) == 0 || !isTrustedProxyAddr(remoteAddr, trustedProxies) {
		return remoteAddr.String()
	}

	xffValues := r.Header.Values("X-Forwarded-For")
	if len(xffValues) == 0 {
		return remoteAddr.String()
	}
	var hops []string
	for _, hdr := range xffValues {
		for _, part := range strings.Split(hdr, ",") {
			if tok := strings.TrimSpace(part); tok != "" {
				hops = append(hops, tok)
			}
		}
	}
	if len(hops) == 0 {
		return remoteAddr.String()
	}

	var leftmostTrusted netip.Addr
	for i := len(hops) - 1; i >= 0; i-- {
		hopAddr, err := netip.ParseAddr(hops[i])
		if err != nil {
			// Malformed XFF token: fail safe to last trusted boundary or RemoteAddr.
			if leftmostTrusted.IsValid() {
				return leftmostTrusted.String()
			}
			return remoteAddr.String()
		}
		hopAddr = hopAddr.Unmap()
		if !isTrustedProxyAddr(hopAddr, trustedProxies) {
			return hopAddr.String()
		}
		leftmostTrusted = hopAddr
	}
	if leftmostTrusted.IsValid() {
		return leftmostTrusted.String()
	}
	return remoteAddr.String()
}

func (a *API) requestClientIP(r *http.Request) string {
	if a == nil {
		return ClientIP(r, nil)
	}
	return ClientIP(r, a.cfg.TrustedProxies)
}

// writeWebErr translates website and Nginx errors into unified OpsHub 1.0
// error envelopes (422 VALIDATION_ERROR for Extra/nginx -t failures and 409
// CONFLICT for site_domains collisions).
func writeWebErr(w http.ResponseWriter, r *http.Request, err error) {
	var ve *web.ValidationError
	var ne *web.NginxError
	switch {
	case errors.As(err, &ve):
		httpkit.WriteError(w, r, httpkit.ValidationError(ve.Message, ve.Details))
	case errors.As(err, &ne):
		details := map[string]any{
			"line":          ne.Line,
			"output":        ne.Output,
			"disk_restored": ne.DiskRestored,
		}
		httpkit.WriteError(w, r, httpkit.ValidationError(ne.Error(), details))
	case errors.Is(err, store.ErrSiteDomainConflict):
		httpkit.WriteError(w, r, httpkit.Conflict(err.Error(), nil))
	case errors.Is(err, web.ErrNoEnv):
		httpkit.WriteError(w, r, httpkit.Conflict(err.Error(), nil))
	default:
		agentErr(w, err)
	}
}

// siteLiveConfig handles GET /api/sites/{sid}/config/live by reading the real
// active Nginx config file from the target host via the Agent.
func (a *API) siteLiveConfig(w http.ResponseWriter, r *http.Request) {
	s, ok := a.siteParam(w, r)
	if !ok {
		return
	}
	liveConf, confPath, exists, err := a.web.LiveConfig(r.Context(), s)
	if err != nil {
		writeWebErr(w, r, err)
		return
	}
	rendered, _ := a.web.Config(r.Context(), s)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"site_id":         s.ID,
		"path":            confPath,
		"exists":          exists,
		"config":          liveConf,
		"live_config":     liveConf,
		"rendered_config": rendered,
	})
}

func wantsUnmaskedDockerSecrets(r *http.Request) bool {
	v := strings.TrimSpace(strings.ToLower(r.URL.Query().Get("include_secrets")))
	return v == "1" || v == "true"
}

// authorizeDockerInspectSecrets enforces explicit authorization (including
// RBAC docker:write) and durable audit logging before allowing unmasked
// container environment variables.
func (a *API) authorizeDockerInspectSecrets(w http.ResponseWriter, r *http.Request) (bool, func(status int)) {
	user := userFrom(r.Context())
	if !a.cfg.AllowDockerInspectSecrets || user == nil {
		httpkit.WriteError(w, r, httpkit.Forbidden("查看容器敏感环境变量需要显式授权"))
		return false, nil
	}
	if !a.authorizeRequest(w, r, "docker", "write") {
		return false, nil
	}
	target := auditTarget(r)
	if a.audit == nil {
		httpkit.WriteError(w, r, httpkit.Forbidden("操作审计不可用，禁止读取明文容器环境变量"))
		return false, nil
	}
	auditID, err := a.audit.StartAuditEntry(r.Context(), user, "GET /api/servers/{id}/docker/containers/{cid}?include_secrets=1", target)
	if err != nil {
		a.auditHealth.failed(true)
		if a.log != nil {
			a.log.Error("start audit entry for docker inspect secrets", "error", err)
		}
		writeErr(w, http.StatusServiceUnavailable, "操作审计暂不可用，未执行此请求")
		return false, nil
	}
	return true, func(status int) {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
		defer cancel()
		outcome := "response_recorded"
		if status == 0 {
			status = http.StatusOK
		}
		if err := a.audit.CompleteAuditEntry(ctx, auditID, status, outcome); err != nil {
			a.auditHealth.failed(false)
			if a.log != nil {
				a.log.Error("finish audit entry for docker inspect secrets", "entry_id", auditID, "error", err)
			}
		}
	}
}
