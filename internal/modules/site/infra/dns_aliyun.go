package infra

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"opshub/internal/modules/site/domain"
)

const (
	defaultAliyunDNSEndpoint = "https://alidns.aliyuncs.com"
	officialAliyunDNSHost    = "alidns.aliyuncs.com"
	aliyunAPIVersion         = "2015-01-09"
)

// AliyunDNSProvider implements domain.DNSProvider using Aliyun DNS API with ACS3-HMAC-SHA256 signing.
type AliyunDNSProvider struct {
	accessKeyID     string
	accessKeySecret string
	endpoint        string
	client          *http.Client
	now             func() time.Time
}

// NewAliyunDNSProvider constructs an Aliyun DNS-01 provider locked to the official API endpoint.
func NewAliyunDNSProvider(accessKeyID, accessKeySecret string, opts ...DNSProviderOption) (*AliyunDNSProvider, error) {
	if strings.TrimSpace(accessKeyID) == "" || strings.TrimSpace(accessKeySecret) == "" {
		return nil, errors.New("aliyun dns: access_key_id and access_key_secret are required")
	}
	endpoint, client, err := resolveDNSEndpointAndClient(defaultAliyunDNSEndpoint, officialAliyunDNSHost, opts...)
	if err != nil {
		return nil, err
	}
	return &AliyunDNSProvider{
		accessKeyID:     strings.TrimSpace(accessKeyID),
		accessKeySecret: strings.TrimSpace(accessKeySecret),
		endpoint:        endpoint,
		client:          client,
		now:             func() time.Time { return time.Now().UTC() },
	}, nil
}

func (p *AliyunDNSProvider) Name() string { return string(domain.DNSProviderAliyun) }

func aliyunPercentEncode(s string) string {
	esc := url.QueryEscape(s)
	esc = strings.ReplaceAll(esc, "+", "%20")
	esc = strings.ReplaceAll(esc, "*", "%2A")
	esc = strings.ReplaceAll(esc, "%7E", "~")
	return esc
}

func (p *AliyunDNSProvider) canonicalQuery(params map[string]string) string {
	if len(params) == 0 {
		return ""
	}
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, aliyunPercentEncode(k)+"="+aliyunPercentEncode(params[k]))
	}
	return strings.Join(parts, "&")
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256Hex(key, msg []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	return hex.EncodeToString(mac.Sum(nil))
}

func (p *AliyunDNSProvider) doAction(ctx context.Context, action string, params map[string]string, out any) error {
	parsedURL, err := url.Parse(p.endpoint)
	if err != nil {
		return fmt.Errorf("aliyun dns: invalid endpoint: %w", err)
	}
	canonicalURI := parsedURL.Path
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	canonQuery := p.canonicalQuery(params)
	reqURL := p.endpoint
	if parsedURL.Path == "" {
		reqURL += "/"
	}
	if canonQuery != "" {
		reqURL += "?" + canonQuery
	}

	var nonceBytes [12]byte
	_, _ = rand.Read(nonceBytes[:])
	nonce := hex.EncodeToString(nonceBytes[:])
	ts := p.now().UTC().Format("2006-01-02T15:04:05Z")
	payloadHash := sha256Hex(nil)

	headers := map[string]string{
		"host":                  parsedURL.Host,
		"x-acs-action":          action,
		"x-acs-content-sha256":  payloadHash,
		"x-acs-date":            ts,
		"x-acs-signature-nonce": nonce,
		"x-acs-version":         aliyunAPIVersion,
	}
	headerKeys := make([]string, 0, len(headers))
	for k := range headers {
		headerKeys = append(headerKeys, k)
	}
	sort.Strings(headerKeys)

	var canonHeaders strings.Builder
	for _, k := range headerKeys {
		canonHeaders.WriteString(k)
		canonHeaders.WriteByte(':')
		canonHeaders.WriteString(strings.TrimSpace(headers[k]))
		canonHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(headerKeys, ";")

	canonicalReq := strings.Join([]string{
		http.MethodPost,
		canonicalURI,
		canonQuery,
		canonHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	stringToSign := "ACS3-HMAC-SHA256\n" + sha256Hex([]byte(canonicalReq))
	signature := hmacSHA256Hex([]byte(p.accessKeySecret), []byte(stringToSign))
	authHeader := fmt.Sprintf("ACS3-HMAC-SHA256 Credential=%s,SignedHeaders=%s,Signature=%s",
		p.accessKeyID, signedHeaders, signature)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, nil)
	if err != nil {
		return err
	}
	req.Host = parsedURL.Host
	req.Header.Set("x-acs-action", action)
	req.Header.Set("x-acs-version", aliyunAPIVersion)
	req.Header.Set("x-acs-date", ts)
	req.Header.Set("x-acs-signature-nonce", nonce)
	req.Header.Set("x-acs-content-sha256", payloadHash)
	req.Header.Set("Authorization", authHeader)
	req.Header.Set("Accept", "application/json")

	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("aliyun dns %s: %w", action, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		var errBody struct {
			Code    string `json:"Code"`
			Message string `json:"Message"`
		}
		_ = json.Unmarshal(body, &errBody)
		if errBody.Code != "" {
			return fmt.Errorf("aliyun dns %s failed (%s): %s", action, errBody.Code, errBody.Message)
		}
		return fmt.Errorf("aliyun dns %s failed: HTTP %d: %s", action, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if out != nil && len(body) > 0 {
		if err := json.Unmarshal(body, out); err != nil {
			return fmt.Errorf("aliyun dns %s decode: %w", action, err)
		}
	}
	return nil
}

func (p *AliyunDNSProvider) findZone(ctx context.Context, targetDomain string) (string, error) {
	candidates := domain.CandidateZones(targetDomain)
	if len(candidates) == 0 {
		return "", fmt.Errorf("aliyun dns: invalid domain %q", targetDomain)
	}
	var resp struct {
		Domains struct {
			Domain []struct {
				DomainName string `json:"DomainName"`
			} `json:"Domain"`
		} `json:"Domains"`
	}
	for _, z := range candidates {
		resp.Domains.Domain = nil
		if err := p.doAction(ctx, "DescribeDomains", map[string]string{
			"KeyWord":  z,
			"PageSize": "100",
		}, &resp); err != nil {
			return "", err
		}
		for _, item := range resp.Domains.Domain {
			if strings.EqualFold(item.DomainName, z) {
				return strings.ToLower(item.DomainName), nil
			}
		}
	}
	return "", fmt.Errorf("aliyun dns: hosted zone not found for %s", targetDomain)
}

func (p *AliyunDNSProvider) Present(ctx context.Context, targetDomain, value string) error {
	zone, err := p.findZone(ctx, targetDomain)
	if err != nil {
		return err
	}
	fqdn := domain.ACMEChallengeFQDN(targetDomain)
	rr := domain.RelativeRecordName(fqdn, zone)
	return p.doAction(ctx, "AddDomainRecord", map[string]string{
		"DomainName": zone,
		"RR":         rr,
		"Type":       "TXT",
		"Value":      value,
		"TTL":        "600",
	}, nil)
}

func (p *AliyunDNSProvider) CleanUp(ctx context.Context, targetDomain, value string) error {
	zone, err := p.findZone(ctx, targetDomain)
	if err != nil {
		return err
	}
	fqdn := domain.ACMEChallengeFQDN(targetDomain)
	rr := domain.RelativeRecordName(fqdn, zone)
	var listResp struct {
		DomainRecords struct {
			Record []struct {
				RecordID string `json:"RecordId"`
				RR       string `json:"RR"`
				Type     string `json:"Type"`
				Value    string `json:"Value"`
			} `json:"Record"`
		} `json:"DomainRecords"`
	}
	if err := p.doAction(ctx, "DescribeDomainRecords", map[string]string{
		"DomainName": zone,
		"RRKeyWord":  rr,
		"Type":       "TXT",
		"PageSize":   "100",
	}, &listResp); err != nil {
		return err
	}
	for _, rec := range listResp.DomainRecords.Record {
		if strings.EqualFold(rec.RR, rr) && rec.Type == "TXT" && rec.Value == value {
			if err := p.doAction(ctx, "DeleteDomainRecord", map[string]string{
				"RecordId": rec.RecordID,
			}, nil); err != nil {
				return err
			}
		}
	}
	return nil
}
