package sysinfo

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"opshub/internal/platform/clientip"
)

const (
	metadataBudget = 800 * time.Millisecond
	metadataLimit  = 128
	aliyunIMDS     = "http://100.100.100.200"
	sharedIMDS     = "http://169.254.169.254"
	tencentIMDS    = "http://169.254.0.23"

	tokenPath  = "/latest/api/token"
	publicIPv4 = "/latest/meta-data/public-ipv4"
)

type metadataAddress struct {
	ip, source string
	none       bool
}

type metadataProbe struct {
	client   *http.Client
	provider string // Local DMI hint for protocols that overlap by address and path.
}

func newMetadataClient() *http.Client {
	return &http.Client{
		Timeout: metadataBudget,
		Transport: &http.Transport{
			Proxy:                  nil,
			DialContext:            dialMetadata,
			DisableKeepAlives:      true,
			DisableCompression:     true,
			MaxResponseHeaderBytes: 8 << 10,
			ResponseHeaderTimeout:  metadataBudget,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func dialMetadata(ctx context.Context, network, addr string) (net.Conn, error) {
	switch addr {
	case "100.100.100.200:80", "169.254.169.254:80", "169.254.0.23:80":
		return (&net.Dialer{Timeout: metadataBudget}).DialContext(ctx, network, addr)
	default:
		return nil, errors.New("IMDS dial outside the fixed endpoints")
	}
}

func cloudProviderHint() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	var dmi strings.Builder
	for _, name := range []string{"sys_vendor", "product_name", "board_vendor", "product_version"} {
		b, err := os.ReadFile("/sys/class/dmi/id/" + name)
		if err == nil {
			dmi.WriteString(strings.ToLower(string(b)))
			dmi.WriteByte(' ')
		}
	}
	id := dmi.String()
	switch {
	case strings.Contains(id, "alibaba") || strings.Contains(id, "aliyun"):
		return "imds_aliyun"
	case strings.Contains(id, "huawei"):
		return "imds_huawei"
	case strings.Contains(id, "amazon ec2"):
		return "imds_aws"
	case strings.Contains(id, "openstack"):
		return "imds_huawei"
	case strings.Contains(id, "tencent"):
		return "imds_tencent"
	case strings.Contains(id, "google"):
		return "imds_gcp"
	case strings.Contains(id, "microsoft corporation") && strings.Contains(id, "virtual machine"):
		return "imds_azure"
	}
	return ""
}

func (p metadataProbe) observe(ctx context.Context) metadataAddress {
	ctx, cancel := context.WithTimeout(ctx, metadataBudget)
	defer cancel()

	type adapter struct {
		source string
		run    func(context.Context) metadataAddress
	}
	adapters := []adapter{
		{"imds_aliyun", p.aliyun},
		{"imds_tencent", p.tencent},
		{"imds_gcp", p.gcp},
		{"imds_azure", p.azure},
	}
	// AWS and Huawei can expose the same address and public-ipv4 path. A
	// positive Huawei hint is required before making its tokenless request.
	if p.provider == "imds_huawei" {
		adapters = append(adapters, adapter{"imds_huawei", p.huawei})
	} else {
		adapters = append(adapters, adapter{"imds_aws", p.aws})
	}

	type reading struct {
		index int
		addr  metadataAddress
	}
	ready := make(chan reading, len(adapters))
	readings := make([]metadataAddress, len(adapters))
	for i, a := range adapters {
		go func() { ready <- reading{i, a.run(ctx)} }()
	}
	for range adapters {
		select {
		case r := <-ready:
			readings[r.index] = r.addr
			if p.provider == adapters[r.index].source && (r.addr.ip != "" || r.addr.none) {
				return r.addr
			}
		case <-ctx.Done():
			// Keep completed probes even if the shared deadline won the select.
			for {
				select {
				case r := <-ready:
					readings[r.index] = r.addr
				default:
					return chooseMetadata(readings)
				}
			}
		}
	}
	return chooseMetadata(readings)
}

func chooseMetadata(values []metadataAddress) metadataAddress {
	none := false
	for _, v := range values {
		if v.ip != "" {
			return v
		}
		none = none || v.none
	}
	return metadataAddress{none: none}
}

// Only adapter constants may be passed as URLs. Neither the response body
// nor transport errors (which could include sensitive headers) are logged.
func (p metadataProbe) request(ctx context.Context, method, url, host string, headers map[string]string) (string, int, http.Header) {
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return "", 0, nil
	}
	if host != "" {
		req.Host = host
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return "", 0, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return "", 0, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, metadataLimit+1))
	if err != nil || len(body) > metadataLimit {
		return "", 0, nil
	}
	return strings.TrimSpace(string(body)), resp.StatusCode, resp.Header
}

func ipv4Metadata(body, source string, code int, confirmed bool) metadataAddress {
	if code == http.StatusOK {
		if ip, ok := clientip.PublicHostIP(body); ok && ip.Is4() {
			return metadataAddress{ip: ip.String(), source: source}
		}
	}
	return metadataAddress{none: confirmed && (code == http.StatusNotFound || code == http.StatusOK && body == "")}
}

func tokenHeader(token, name string) (map[string]string, error) {
	if token == "" || strings.ContainsFunc(token, func(r rune) bool { return r < 33 || r > 126 }) {
		return nil, errors.New("invalid metadata token")
	}
	return map[string]string{name: token}, nil
}

func (p metadataProbe) aliyun(ctx context.Context) metadataAddress {
	const source = "imds_aliyun"
	token, code, _ := p.request(ctx, http.MethodPut, aliyunIMDS+tokenPath, "",
		map[string]string{"X-aliyun-ecs-metadata-token-ttl-seconds": "60"})
	var headers map[string]string
	confirmed := p.provider == source
	switch code {
	case http.StatusOK:
		var err error
		headers, err = tokenHeader(token, "X-aliyun-ecs-metadata-token")
		if err != nil {
			return metadataAddress{}
		}
		confirmed = true
	case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented:
		// The fixed Alibaba endpoint explicitly reports no token API.
	default:
		return metadataAddress{}
	}
	eip, eipStatus, _ := p.request(ctx, http.MethodGet, aliyunIMDS+"/latest/meta-data/eipv4", "", headers)
	first := ipv4Metadata(eip, source, eipStatus, confirmed)
	if first.ip != "" {
		return first
	}
	plain, plainStatus, _ := p.request(ctx, http.MethodGet, aliyunIMDS+publicIPv4, "", headers)
	second := ipv4Metadata(plain, source, plainStatus, confirmed)
	return metadataAddress{ip: second.ip, source: source, none: first.none && second.none}
}

func (p metadataProbe) aws(ctx context.Context) metadataAddress {
	token, code, _ := p.request(ctx, http.MethodPut, sharedIMDS+tokenPath, "",
		map[string]string{"X-aws-ec2-metadata-token-ttl-seconds": "60"})
	if code != http.StatusOK {
		return metadataAddress{}
	}
	headers, err := tokenHeader(token, "X-aws-ec2-metadata-token")
	if err != nil {
		return metadataAddress{}
	}
	body, code, _ := p.request(ctx, http.MethodGet, sharedIMDS+publicIPv4, "", headers)
	return ipv4Metadata(body, "imds_aws", code, true)
}

func (p metadataProbe) tencent(ctx context.Context) metadataAddress {
	body, code, _ := p.request(ctx, http.MethodGet, tencentIMDS+publicIPv4, "metadata.tencentyun.com", nil)
	return ipv4Metadata(body, "imds_tencent", code, code == http.StatusOK || p.provider == "imds_tencent")
}

func (p metadataProbe) huawei(ctx context.Context) metadataAddress {
	eip, code, _ := p.request(ctx, http.MethodGet, sharedIMDS+"/latest/meta-data/eipv4", "", nil)
	first := ipv4Metadata(eip, "imds_huawei", code, true)
	if first.ip != "" {
		return first
	}
	body, code, _ := p.request(ctx, http.MethodGet, sharedIMDS+publicIPv4, "", nil)
	second := ipv4Metadata(body, "imds_huawei", code, true)
	second.none = second.none && first.none
	return second
}

func (p metadataProbe) gcp(ctx context.Context) metadataAddress {
	const path = "/computeMetadata/v1/instance/network-interfaces/0/access-configs/0/external-ip"
	body, code, headers := p.request(ctx, http.MethodGet, sharedIMDS+path, "metadata.google.internal",
		map[string]string{"Metadata-Flavor": "Google"})
	if headers.Get("Metadata-Flavor") != "Google" {
		return metadataAddress{}
	}
	return ipv4Metadata(body, "imds_gcp", code, true)
}

func (p metadataProbe) azure(ctx context.Context) metadataAddress {
	const path = "/metadata/instance/network/interface/0/ipv4/ipAddress/0/publicIpAddress?api-version=2021-02-01&format=text"
	body, code, _ := p.request(ctx, http.MethodGet, sharedIMDS+path, "", map[string]string{"Metadata": "true"})
	return ipv4Metadata(body, "imds_azure", code, code == http.StatusOK || p.provider == "imds_azure")
}
