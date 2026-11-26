package infra

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

var (
	dnsCGNATPrefix     = netip.MustParsePrefix("100.64.0.0/10")
	dnsIPv4ZeroPrefix  = netip.MustParsePrefix("0.0.0.0/8")
	dnsIPv4BenchPrefix = netip.MustParsePrefix("198.18.0.0/15")
	dnsIPv4ResPrefix   = netip.MustParsePrefix("240.0.0.0/4")
	dnsIPv4BcastPrefix = netip.MustParsePrefix("255.255.255.255/32")
)

// DNSProviderOption configures DNS-01 provider construction.
type DNSProviderOption func(*dnsProviderConfig)

type dnsProviderConfig struct {
	client              *http.Client
	endpoint            string
	allowCustomEndpoint bool
}

// WithHTTPClient overrides the HTTP client used by a DNS provider.
// If nil, NewHardenedDNSHTTPClient() is used.
func WithHTTPClient(client *http.Client) DNSProviderOption {
	return func(c *dnsProviderConfig) {
		if client != nil {
			c.client = client
		}
	}
}

// WithTestEndpoint overrides the provider API base URL for local unit tests only.
// Production callers MUST NOT pass user-controlled endpoints.
func WithTestEndpoint(endpoint string) DNSProviderOption {
	return func(c *dnsProviderConfig) {
		trimmed := strings.TrimRight(strings.TrimSpace(endpoint), "/")
		if trimmed != "" {
			c.endpoint = trimmed
			c.allowCustomEndpoint = true
		}
	}
}

// ValidateDNSPublicIP rejects loopback, private (RFC1918/ULA), link-local/IMDS,
// CGNAT, unspecified, multicast, and reserved IP ranges.
func ValidateDNSPublicIP(ip net.IP) error {
	if ip == nil {
		return errors.New("dns provider SSRF blocked: empty IP address")
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return errors.New("dns provider SSRF blocked: invalid IP address")
	}
	addr = addr.Unmap()
	if !addr.IsValid() ||
		!addr.IsGlobalUnicast() ||
		addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		dnsCGNATPrefix.Contains(addr) ||
		dnsIPv4ZeroPrefix.Contains(addr) ||
		dnsIPv4BenchPrefix.Contains(addr) ||
		dnsIPv4ResPrefix.Contains(addr) ||
		dnsIPv4BcastPrefix.Contains(addr) {
		return fmt.Errorf("dns provider SSRF blocked: destination IP %s is in a non-public or reserved network", addr.String())
	}
	return nil
}

type httpsOnlyRoundTripper struct {
	base http.RoundTripper
}

func (rt httpsOnlyRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || !strings.EqualFold(req.URL.Scheme, "https") {
		scheme := ""
		if req != nil && req.URL != nil {
			scheme = req.URL.Scheme
		}
		return nil, fmt.Errorf("dns provider SSRF blocked: disallowed URL scheme %q (https required)", scheme)
	}
	return rt.base.RoundTrip(req)
}

// NewHardenedDNSHTTPClient returns an SSRF-hardened HTTP client for outbound DNS-01 API calls:
// HTTPS-only, proxy disabled, redirects forbidden, and every resolved IP validated as public before dialing.
func NewHardenedDNSHTTPClient() *http.Client {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return NewHardenedDNSHTTPClientWithDialer(
		net.DefaultResolver.LookupIPAddr,
		dialer.DialContext,
	)
}

// NewHardenedDNSHTTPClientWithDialer builds the hardened DNS HTTP client with injectable
// resolver and dialer hooks for unit testing.
func NewHardenedDNSHTTPClientWithDialer(
	lookup func(ctx context.Context, host string) ([]net.IPAddr, error),
	dial func(ctx context.Context, network, addr string) (net.Conn, error),
) *http.Client {
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}
	if dial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		dial = d.DialContext
	}
	transport := &http.Transport{
		Proxy: nil, // never honor HTTP_PROXY/HTTPS_PROXY for DNS-01 provider calls
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := lookup(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("dns provider: no IP addresses resolved for %s", host)
			}
			for _, ipAddr := range ips {
				if err := ValidateDNSPublicIP(ipAddr.IP); err != nil {
					return nil, fmt.Errorf("%w (%s)", err, host)
				}
			}
			var lastErr error
			for _, ipAddr := range ips {
				conn, derr := dial(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
				if derr == nil {
					return conn, nil
				}
				lastErr = derr
			}
			if lastErr == nil {
				lastErr = errors.New("dns provider: dial failed")
			}
			return nil, lastErr
		},
	}
	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: httpsOnlyRoundTripper{base: transport},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("dns provider SSRF blocked: HTTP redirects are disallowed")
		},
	}
}

func resolveDNSEndpointAndClient(defaultEndpoint, officialHost string, opts ...DNSProviderOption) (string, *http.Client, error) {
	cfg := dnsProviderConfig{
		endpoint: strings.TrimRight(defaultEndpoint, "/"),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if !cfg.allowCustomEndpoint {
		u, err := url.Parse(cfg.endpoint)
		if err != nil || !strings.EqualFold(u.Scheme, "https") || !strings.EqualFold(u.Hostname(), officialHost) {
			return "", nil, fmt.Errorf("dns provider: endpoint must use official HTTPS host %s", officialHost)
		}
	}
	if cfg.client == nil {
		cfg.client = NewHardenedDNSHTTPClient()
	}
	return cfg.endpoint, cfg.client, nil
}
