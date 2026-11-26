package infra

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"opshub/internal/modules/site/domain"
)

const (
	defaultCloudflareEndpoint = "https://api.cloudflare.com/client/v4"
	officialCloudflareHost    = "api.cloudflare.com"
)

// CloudflareDNSProvider implements domain.DNSProvider using Cloudflare API v4 Bearer tokens.
type CloudflareDNSProvider struct {
	apiToken string
	endpoint string
	client   *http.Client
}

// NewCloudflareDNSProvider constructs a Cloudflare DNS-01 provider locked to the official API endpoint.
func NewCloudflareDNSProvider(apiToken string, opts ...DNSProviderOption) (*CloudflareDNSProvider, error) {
	if strings.TrimSpace(apiToken) == "" {
		return nil, errors.New("cloudflare: api_token is required")
	}
	endpoint, client, err := resolveDNSEndpointAndClient(defaultCloudflareEndpoint, officialCloudflareHost, opts...)
	if err != nil {
		return nil, err
	}
	return &CloudflareDNSProvider{
		apiToken: strings.TrimSpace(apiToken),
		endpoint: endpoint,
		client:   client,
	}, nil
}

func (p *CloudflareDNSProvider) Name() string { return string(domain.DNSProviderCloudflare) }

func (p *CloudflareDNSProvider) doJSON(ctx context.Context, method, reqPath string, payload any, out any) error {
	var body io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.endpoint+reqPath, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+p.apiToken)
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("cloudflare %s %s: %w", method, reqPath, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	var env struct {
		Success bool            `json:"success"`
		Result  json.RawMessage `json:"result"`
		Errors  []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("cloudflare %s %s (HTTP %d): decode failed: %w", method, reqPath, resp.StatusCode, err)
	}
	if resp.StatusCode >= 400 || !env.Success {
		if len(env.Errors) > 0 {
			return fmt.Errorf("cloudflare %s %s failed (%d): %s", method, reqPath, env.Errors[0].Code, env.Errors[0].Message)
		}
		return fmt.Errorf("cloudflare %s %s failed: HTTP %d", method, reqPath, resp.StatusCode)
	}
	if out != nil && len(env.Result) > 0 {
		if err := json.Unmarshal(env.Result, out); err != nil {
			return fmt.Errorf("cloudflare %s %s decode result: %w", method, reqPath, err)
		}
	}
	return nil
}

func (p *CloudflareDNSProvider) findZoneID(ctx context.Context, targetDomain string) (string, error) {
	candidates := domain.CandidateZones(targetDomain)
	if len(candidates) == 0 {
		return "", fmt.Errorf("cloudflare: invalid domain %q", targetDomain)
	}
	var zones []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	for _, z := range candidates {
		zones = nil
		q := "/zones?name=" + url.QueryEscape(z)
		if err := p.doJSON(ctx, http.MethodGet, q, nil, &zones); err != nil {
			return "", err
		}
		for _, item := range zones {
			if strings.EqualFold(item.Name, z) && item.ID != "" {
				return item.ID, nil
			}
		}
	}
	return "", fmt.Errorf("cloudflare: zone not found for %s", targetDomain)
}

func (p *CloudflareDNSProvider) Present(ctx context.Context, targetDomain, value string) error {
	zoneID, err := p.findZoneID(ctx, targetDomain)
	if err != nil {
		return err
	}
	fqdn := domain.ACMEChallengeFQDN(targetDomain)
	return p.doJSON(ctx, http.MethodPost, "/zones/"+url.PathEscape(zoneID)+"/dns_records", map[string]any{
		"type":    "TXT",
		"name":    fqdn,
		"content": value,
		"ttl":     120,
	}, nil)
}

func (p *CloudflareDNSProvider) CleanUp(ctx context.Context, targetDomain, value string) error {
	zoneID, err := p.findZoneID(ctx, targetDomain)
	if err != nil {
		return err
	}
	fqdn := domain.ACMEChallengeFQDN(targetDomain)
	q := fmt.Sprintf("/zones/%s/dns_records?type=TXT&name=%s&content=%s",
		url.PathEscape(zoneID), url.QueryEscape(fqdn), url.QueryEscape(value))
	var records []struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Content string `json:"content"`
	}
	if err := p.doJSON(ctx, http.MethodGet, q, nil, &records); err != nil {
		return err
	}
	for _, rec := range records {
		if rec.ID != "" && (rec.Content == value || strings.Trim(rec.Content, `"`) == value) {
			delPath := fmt.Sprintf("/zones/%s/dns_records/%s", url.PathEscape(zoneID), url.PathEscape(rec.ID))
			if err := p.doJSON(ctx, http.MethodDelete, delPath, nil, nil); err != nil {
				return err
			}
		}
	}
	return nil
}
