package sysinfo

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type imdsRoundTripper func(*http.Request) (*http.Response, error)

func (f imdsRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func imdsResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}
}

func TestAliyunEIPTokenFallbackAndClear(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		tokenStatus            int
		eipStatus, plainStatus int
		eip, plain, want       string
		none                   bool
		wantGETs               int
	}{
		{"eip first", 200, 200, 404, "93.184.216.34", "", "93.184.216.34", false, 1},
		{"public-ipv4 fallback", 200, 404, 200, "", "8.8.8.8", "8.8.8.8", false, 2},
		{"v1 fallback", 405, 200, 404, "93.184.216.34", "", "93.184.216.34", false, 1},
		{"no public binding", 200, 404, 404, "", "", "", true, 2},
		{"do not downgrade denied", 403, 200, 404, "93.184.216.34", "", "", false, 0},
		{"reject CGNAT", 200, 200, 404, "100.100.100.200", "", "", false, 2},
		{"reject oversized response", 200, 200, 404, strings.Repeat("a", metadataLimit+1), "", "", false, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gets := 0
			p := metadataProbe{provider: "imds_aliyun", client: &http.Client{Transport: imdsRoundTripper(func(r *http.Request) (*http.Response, error) {
				if r.URL.Host != "100.100.100.200" {
					t.Fatalf("unexpected host %s", r.URL.Host)
				}
				switch r.URL.Path {
				case tokenPath:
					if r.Method != http.MethodPut || r.Header.Get("X-aliyun-ecs-metadata-token-ttl-seconds") != "60" {
						t.Fatal("token method or TTL")
					}
					return imdsResponse(tc.tokenStatus, "mock-token"), nil
				case "/latest/meta-data/eipv4", publicIPv4:
					gets++
					if r.Method != http.MethodGet || (r.Header.Get("X-aliyun-ecs-metadata-token") == "mock-token") != (tc.tokenStatus == 200) {
						t.Fatal("unexpected token on GET")
					}
					if r.URL.Path == publicIPv4 {
						return imdsResponse(tc.plainStatus, tc.plain), nil
					}
					return imdsResponse(tc.eipStatus, tc.eip), nil
				default:
					t.Fatalf("unexpected metadata path %s", r.URL.Path)
					return nil, nil
				}
			})}}
			got := p.aliyun(t.Context())
			if got.ip != tc.want || got.none != tc.none || gets != tc.wantGETs || got.ip != "" && got.source != "imds_aliyun" {
				t.Fatalf("address %#v, GETs %d", got, gets)
			}
		})
	}
}

func TestMetadataCloudProfiles(t *testing.T) {
	for _, provider := range []string{"imds_aws", "imds_tencent", "imds_huawei", "imds_gcp", "imds_azure"} {
		t.Run(provider, func(t *testing.T) {
			var awsToken, awsGets atomic.Int32
			p := metadataProbe{provider: provider, client: &http.Client{Transport: imdsRoundTripper(func(r *http.Request) (*http.Response, error) {
				res := imdsResponse(200, "8.8.4.4")
				switch {
				case provider == "imds_aws" && r.URL.Host == "169.254.169.254" && r.URL.Path == tokenPath && r.Method == http.MethodPut:
					if r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds") != "60" {
						t.Error("AWS token TTL missing")
					}
					awsToken.Add(1)
					return imdsResponse(200, "aws-token"), nil
				case provider == "imds_aws" && r.URL.Host == "169.254.169.254" && r.URL.Path == publicIPv4 && r.Header.Get("X-aws-ec2-metadata-token") == "aws-token":
					awsGets.Add(1)
					return res, nil
				case provider == "imds_tencent" && r.URL.Host == "169.254.0.23" && r.Host == "metadata.tencentyun.com" && r.URL.Path == publicIPv4:
					return res, nil
				case provider == "imds_huawei" && r.URL.Host == "169.254.169.254" && r.URL.Path == publicIPv4 && r.Header.Get("X-aws-ec2-metadata-token") == "":
					return res, nil
				case provider == "imds_gcp" && r.Host == "metadata.google.internal" && r.Header.Get("Metadata-Flavor") == "Google" &&
					r.URL.Path == "/computeMetadata/v1/instance/network-interfaces/0/access-configs/0/external-ip":
					res.Header.Set("Metadata-Flavor", "Google")
					return res, nil
				case provider == "imds_azure" && r.Header.Get("Metadata") == "true" && r.URL.Query().Get("api-version") == "2021-02-01" &&
					r.URL.Path == "/metadata/instance/network/interface/0/ipv4/ipAddress/0/publicIpAddress":
					return res, nil
				}
				return imdsResponse(403, ""), nil
			})}}
			got := p.observe(t.Context())
			if got.ip != "8.8.4.4" || got.source != provider || got.none {
				t.Fatalf("cloud observation %#v", got)
			}
			if provider == "imds_aws" && (awsToken.Load() != 1 || awsGets.Load() != 1) {
				t.Fatal("missing AWS token or authenticated GET")
			}
		})
	}
	p := metadataProbe{client: &http.Client{Transport: imdsRoundTripper(func(*http.Request) (*http.Response, error) {
		return imdsResponse(200, "8.8.4.4"), nil
	})}}
	if got := p.gcp(t.Context()); got.ip != "" {
		t.Fatal("accepted a GCP response without the required header")
	}
}

func TestMetadataTransportBypassesProxyAndRedirect(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer origin.Close()
	t.Setenv("HTTP_PROXY", target.URL)
	t.Setenv("ALL_PROXY", target.URL)
	p := metadataProbe{client: newMetadataClient()}
	transport := p.client.Transport.(*http.Transport)
	if transport.Proxy != nil {
		t.Fatal("metadata inherited environment proxy behavior")
	}
	if _, code, _ := p.request(t.Context(), http.MethodGet, origin.URL, "", nil); code != 0 {
		t.Fatal("the production dialer admitted an unlisted address")
	}
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "169.254.169.254:80" {
			t.Errorf("unexpected address %q", addr)
		}
		return (&net.Dialer{}).DialContext(ctx, network, strings.TrimPrefix(origin.URL, "http://"))
	}
	if _, code, _ := p.request(t.Context(), http.MethodGet, sharedIMDS, "", nil); code != 0 || hits.Load() != 0 {
		t.Fatalf("redirect followed or accepted: status=%d hits=%d", code, hits.Load())
	}
}

func TestAddressObservationRuntimeChangesAndBackoff(t *testing.T) {
	stamp := time.Unix(100, 0)
	remote := metadataAddress{ip: "93.184.216.34", source: "imds_aliyun"}
	local := AddressObservation{IPAddrs: []string{"172.24.46.14"}, LANIP: "172.24.46.14"}
	var calls int
	s := PublicIPResolver{
		local:    func() AddressObservation { return local },
		metadata: func(_ context.Context) metadataAddress { calls++; return remote },
		now:      func() time.Time { return stamp },
	}
	first := s.refresh(t.Context())
	if first.Public != remote.ip || first.Source != "imds" || first.LANIP != "172.24.46.14" {
		t.Fatal(first)
	}
	stamp = stamp.Add(9 * time.Minute)
	remote.ip = "8.8.4.4"
	if s.refresh(t.Context()) != nil || calls != 1 {
		t.Fatal("positive cache missed or published an unchanged observation")
	}
	stamp = stamp.Add(time.Minute)
	if next := s.refresh(t.Context()); next == nil || next.Public != remote.ip {
		t.Fatal(next)
	}
	stamp = stamp.Add(10 * time.Minute)
	remote = metadataAddress{none: true}
	if next := s.refresh(t.Context()); next == nil || next.Public != "" || next.LANIP != local.LANIP {
		t.Fatal("unbinding did not clear the public address", next)
	}
	remote = metadataAddress{}
	for _, interval := range []time.Duration{5 * time.Minute, 30 * time.Minute, 6 * time.Hour, 6 * time.Hour} {
		stamp = s.retryAt
		callCount := calls
		_ = s.refresh(t.Context())
		if calls != callCount+1 || s.retryAt.Sub(stamp) != interval {
			t.Fatal("unexpected negative cache deadline", s.retryAt.Sub(stamp))
		}
	}
	local.Public, local.Source = "1.1.1.1", "nic"
	callCount := calls
	if next := s.refresh(t.Context()); next == nil || next.Source != "nic" || calls != callCount {
		t.Fatal("the direct NIC did not take priority over IMDS", next)
	}
}
