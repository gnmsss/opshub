package infra

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"opshub/internal/modules/site/domain"
)

const (
	defaultDNSPodEndpoint = "https://dnspod.tencentcloudapi.com"
	officialDNSPodHost    = "dnspod.tencentcloudapi.com"
	dnspodService         = "dnspod"
	dnspodAPIVersion      = "2021-03-23"
)

// DNSPodProvider implements domain.DNSProvider using Tencent Cloud DNSPod API v3 (TC3-HMAC-SHA256).
type DNSPodProvider struct {
	secretID  string
	secretKey string
	endpoint  string
	client    *http.Client
	now       func() time.Time
}

// NewDNSPodProvider constructs a Tencent Cloud DNSPod DNS-01 provider locked to the official API endpoint.
func NewDNSPodProvider(secretID, secretKey string, opts ...DNSProviderOption) (*DNSPodProvider, error) {
	if strings.TrimSpace(secretID) == "" || strings.TrimSpace(secretKey) == "" {
		return nil, errors.New("dnspod: secret_id and secret_key are required")
	}
	endpoint, client, err := resolveDNSEndpointAndClient(defaultDNSPodEndpoint, officialDNSPodHost, opts...)
	if err != nil {
		return nil, err
	}
	return &DNSPodProvider{
		secretID:  strings.TrimSpace(secretID),
		secretKey: strings.TrimSpace(secretKey),
		endpoint:  endpoint,
		client:    client,
		now:       func() time.Time { return time.Now().UTC() },
	}, nil
}

func (p *DNSPodProvider) Name() string { return string(domain.DNSProviderDNSPod) }

func hmacSHA256Bytes(key, msg []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	return mac.Sum(nil)
}

func (p *DNSPodProvider) doAction(ctx context.Context, action string, payload any, out any) error {
	parsedURL, err := url.Parse(p.endpoint)
	if err != nil {
		return fmt.Errorf("dnspod: invalid endpoint: %w", err)
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	ts := p.now().UTC()
	tsStr := strconv.FormatInt(ts.Unix(), 10)
	date := ts.Format("2006-01-02")

	contentType := "application/json; charset=utf-8"
	host := parsedURL.Host
	canonicalHeaders := fmt.Sprintf("content-type:%s\nhost:%s\n", contentType, host)
	signedHeaders := "content-type;host"
	hashedPayload := sha256Hex(bodyBytes)

	canonicalURI := parsedURL.Path
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	canonicalReq := strings.Join([]string{
		http.MethodPost,
		canonicalURI,
		"",
		canonicalHeaders,
		signedHeaders,
		hashedPayload,
	}, "\n")

	credentialScope := fmt.Sprintf("%s/%s/tc3_request", date, dnspodService)
	stringToSign := strings.Join([]string{
		"TC3-HMAC-SHA256",
		tsStr,
		credentialScope,
		sha256Hex([]byte(canonicalReq)),
	}, "\n")

	secretDate := hmacSHA256Bytes([]byte("TC3"+p.secretKey), []byte(date))
	secretService := hmacSHA256Bytes(secretDate, []byte(dnspodService))
	secretSigning := hmacSHA256Bytes(secretService, []byte("tc3_request"))
	signature := hex.EncodeToString(hmacSHA256Bytes(secretSigning, []byte(stringToSign)))

	authHeader := fmt.Sprintf("TC3-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		p.secretID, credentialScope, signedHeaders, signature)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return err
	}
	req.Host = host
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Authorization", authHeader)
	req.Header.Set("X-TC-Action", action)
	req.Header.Set("X-TC-Version", dnspodAPIVersion)
	req.Header.Set("X-TC-Timestamp", tsStr)

	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("dnspod %s: %w", action, err)
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("dnspod %s failed: HTTP %d: %s", action, resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}

	var envelope struct {
		Response json.RawMessage `json:"Response"`
	}
	if err := json.Unmarshal(respBytes, &envelope); err != nil {
		return fmt.Errorf("dnspod %s decode envelope: %w", action, err)
	}
	var tcErr struct {
		Error *struct {
			Code    string `json:"Code"`
			Message string `json:"Message"`
		} `json:"Error"`
	}
	_ = json.Unmarshal(envelope.Response, &tcErr)
	if tcErr.Error != nil && tcErr.Error.Code != "" {
		return fmt.Errorf("dnspod %s failed (%s): %s", action, tcErr.Error.Code, tcErr.Error.Message)
	}
	if out != nil && len(envelope.Response) > 0 {
		if err := json.Unmarshal(envelope.Response, out); err != nil {
			return fmt.Errorf("dnspod %s decode response: %w", action, err)
		}
	}
	return nil
}

func (p *DNSPodProvider) findZone(ctx context.Context, targetDomain string) (string, error) {
	candidates := domain.CandidateZones(targetDomain)
	if len(candidates) == 0 {
		return "", fmt.Errorf("dnspod: invalid domain %q", targetDomain)
	}
	var resp struct {
		DomainList []struct {
			Name string `json:"Name"`
		} `json:"DomainList"`
	}
	for _, z := range candidates {
		resp.DomainList = nil
		if err := p.doAction(ctx, "DescribeDomainList", map[string]any{
			"Keyword": z,
			"Limit":   100,
		}, &resp); err != nil {
			return "", err
		}
		for _, item := range resp.DomainList {
			if strings.EqualFold(item.Name, z) {
				return strings.ToLower(item.Name), nil
			}
		}
	}
	return "", fmt.Errorf("dnspod: hosted zone not found for %s", targetDomain)
}

func (p *DNSPodProvider) Present(ctx context.Context, targetDomain, value string) error {
	zone, err := p.findZone(ctx, targetDomain)
	if err != nil {
		return err
	}
	fqdn := domain.ACMEChallengeFQDN(targetDomain)
	sub := domain.RelativeRecordName(fqdn, zone)
	return p.doAction(ctx, "CreateRecord", map[string]any{
		"Domain":     zone,
		"SubDomain":  sub,
		"RecordType": "TXT",
		"RecordLine": "默认",
		"Value":      value,
		"TTL":        600,
	}, nil)
}

func (p *DNSPodProvider) CleanUp(ctx context.Context, targetDomain, value string) error {
	zone, err := p.findZone(ctx, targetDomain)
	if err != nil {
		return err
	}
	fqdn := domain.ACMEChallengeFQDN(targetDomain)
	sub := domain.RelativeRecordName(fqdn, zone)
	var listResp struct {
		RecordList []struct {
			RecordID uint64 `json:"RecordId"`
			Name     string `json:"Name"`
			Type     string `json:"Type"`
			Value    string `json:"Value"`
		} `json:"RecordList"`
	}
	if err := p.doAction(ctx, "DescribeRecordList", map[string]any{
		"Domain":     zone,
		"Subdomain":  sub,
		"RecordType": "TXT",
		"Limit":      100,
	}, &listResp); err != nil {
		return err
	}
	for _, rec := range listResp.RecordList {
		if strings.EqualFold(rec.Name, sub) && rec.Type == "TXT" && rec.Value == value {
			if err := p.doAction(ctx, "DeleteRecord", map[string]any{
				"Domain":   zone,
				"RecordId": rec.RecordID,
			}, nil); err != nil {
				return err
			}
		}
	}
	return nil
}
