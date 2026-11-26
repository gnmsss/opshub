package site_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	siteapp "opshub/internal/modules/site/app"
	"opshub/internal/modules/site/domain"
	"opshub/internal/modules/site/infra"
	platformdb "opshub/internal/platform/db"
	platformsecret "opshub/internal/platform/secret"
	"opshub/internal/server/store"
)

func sha256HexStr(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func hmacSHA256Raw(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

func TestRewritePresetsCatalog(t *testing.T) {
	presets := domain.RewritePresets()
	wantIDs := []string{"none", "wordpress", "thinkphp", "laravel", "vue-history", "typecho", "nextjs"}
	if len(presets) != len(wantIDs) {
		t.Fatalf("expected %d presets, got %d", len(wantIDs), len(presets))
	}
	for _, id := range wantIDs {
		p, ok := domain.LookupRewritePreset(id)
		if !ok || p.ID != id {
			t.Errorf("missing preset %q", id)
		}
		if id != "none" && strings.TrimSpace(p.Snippet) == "" {
			t.Errorf("preset %q must have non-empty nginx snippet", id)
		}
	}
	if _, ok := domain.LookupRewritePreset("unknown-cms"); ok {
		t.Fatal("unknown preset should fail lookup")
	}
}

func TestAliyunDNSProviderSigningAndLifecycle(t *testing.T) {
	const (
		akID     = "LTAI5tTestKeyID"
		akSecret = "SuperSecretAliyunKey123456"
	)
	var mu sync.Mutex
	records := map[string]map[string]string{} // id -> {rr, domain, type, value}
	var actions []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		action := r.Header.Get("x-acs-action")
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "ACS3-HMAC-SHA256 Credential="+akID+",") {
			t.Errorf("unexpected Aliyun Authorization header: %q", auth)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		// Independently verify ACS3-HMAC-SHA256 signature.
		signedHdrs := strings.Split(strings.Split(strings.Split(auth, "SignedHeaders=")[1], ",")[0], ";")
		gotSig := strings.Split(auth, "Signature=")[1]
		var canonHdr strings.Builder
		for _, k := range signedHdrs {
			v := r.Header.Get(k)
			if k == "host" {
				v = r.Host
			}
			canonHdr.WriteString(k + ":" + strings.TrimSpace(v) + "\n")
		}
		payloadHash := sha256HexStr(nil)
		canonReq := strings.Join([]string{
			r.Method,
			r.URL.Path,
			r.URL.RawQuery,
			canonHdr.String(),
			strings.Join(signedHdrs, ";"),
			payloadHash,
		}, "\n")
		strToSign := "ACS3-HMAC-SHA256\n" + sha256HexStr([]byte(canonReq))
		wantSig := hex.EncodeToString(hmacSHA256Raw([]byte(akSecret), []byte(strToSign)))
		if !hmac.Equal([]byte(gotSig), []byte(wantSig)) {
			t.Errorf("Aliyun ACS3 signature mismatch: got %s want %s", gotSig, wantSig)
			http.Error(w, `{"Code":"SignatureDoesNotMatch","Message":"bad sig"}`, http.StatusForbidden)
			return
		}

		mu.Lock()
		defer mu.Unlock()
		actions = append(actions, action)
		q := r.URL.Query()
		switch action {
		case "DescribeDomains":
			kw := q.Get("KeyWord")
			out := map[string]any{"Domains": map[string]any{"Domain": []map[string]string{}}}
			if kw == "example.com" {
				out["Domains"] = map[string]any{"Domain": []map[string]string{{"DomainName": "example.com"}}}
			}
			_ = json.NewEncoder(w).Encode(out)
		case "AddDomainRecord":
			id := "rec-ali-1"
			records[id] = map[string]string{
				"RecordId": id,
				"Domain":   q.Get("DomainName"),
				"RR":       q.Get("RR"),
				"Type":     q.Get("Type"),
				"Value":    q.Get("Value"),
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"RecordId": id})
		case "DescribeDomainRecords":
			var list []map[string]string
			for _, rec := range records {
				if rec["Domain"] == q.Get("DomainName") && rec["RR"] == q.Get("RRKeyWord") {
					list = append(list, rec)
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"DomainRecords": map[string]any{"Record": list}})
		case "DeleteDomainRecord":
			delete(records, q.Get("RecordId"))
			_ = json.NewEncoder(w).Encode(map[string]string{"RecordId": q.Get("RecordId")})
		default:
			http.Error(w, "unknown action", http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	provider, err := infra.NewAliyunDNSProvider(akID, akSecret, infra.WithTestEndpoint(srv.URL), infra.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatalf("NewAliyunDNSProvider: %v", err)
	}
	ctx := context.Background()
	if err := provider.Present(ctx, "*.app.example.com", "txt-token-123"); err != nil {
		t.Fatalf("Present: %v", err)
	}
	mu.Lock()
	rec := records["rec-ali-1"]
	mu.Unlock()
	if rec["RR"] != "_acme-challenge.app" || rec["Type"] != "TXT" || rec["Value"] != "txt-token-123" {
		t.Fatalf("unexpected created Aliyun TXT record: %+v", rec)
	}

	if err := provider.CleanUp(ctx, "*.app.example.com", "txt-token-123"); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}
	mu.Lock()
	remaining := len(records)
	mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected TXT record cleaned up, remaining=%d", remaining)
	}
}

func TestDNSPodProviderTC3SigningAndLifecycle(t *testing.T) {
	const (
		secretID  = "AKIDTestTencent123"
		secretKey = "TencentSecretKey999"
	)
	var mu sync.Mutex
	records := map[uint64]map[string]any{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		action := r.Header.Get("X-TC-Action")
		tsStr := r.Header.Get("X-TC-Timestamp")
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "TC3-HMAC-SHA256 Credential="+secretID+"/") {
			t.Errorf("unexpected DNSPod Authorization: %q", auth)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		// Independently verify TC3-HMAC-SHA256 signature.
		credPart := strings.Split(strings.Split(auth, "Credential=")[1], ",")[0]
		scope := strings.TrimPrefix(credPart, secretID+"/")
		date := strings.Split(scope, "/")[0]
		gotSig := strings.Split(auth, "Signature=")[1]

		ct := r.Header.Get("Content-Type")
		canonReq := strings.Join([]string{
			r.Method,
			r.URL.Path,
			"",
			"content-type:" + ct + "\nhost:" + r.Host + "\n",
			"content-type;host",
			sha256HexStr(body),
		}, "\n")
		strToSign := strings.Join([]string{"TC3-HMAC-SHA256", tsStr, scope, sha256HexStr([]byte(canonReq))}, "\n")
		sDate := hmacSHA256Raw([]byte("TC3"+secretKey), []byte(date))
		sService := hmacSHA256Raw(sDate, []byte("dnspod"))
		sSign := hmacSHA256Raw(sService, []byte("tc3_request"))
		wantSig := hex.EncodeToString(hmacSHA256Raw(sSign, []byte(strToSign)))
		if !hmac.Equal([]byte(gotSig), []byte(wantSig)) {
			t.Errorf("TC3 signature mismatch: got %s want %s", gotSig, wantSig)
			http.Error(w, "bad sig", http.StatusForbidden)
			return
		}

		var payload map[string]any
		_ = json.Unmarshal(body, &payload)

		mu.Lock()
		defer mu.Unlock()
		switch action {
		case "DescribeDomainList":
			list := []map[string]any{}
			if payload["Keyword"] == "example.org" {
				list = append(list, map[string]any{"Name": "example.org"})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"DomainList": list}})
		case "CreateRecord":
			records[77] = map[string]any{
				"RecordId":   uint64(77),
				"Domain":     payload["Domain"],
				"Name":       payload["SubDomain"],
				"Type":       payload["RecordType"],
				"RecordLine": payload["RecordLine"],
				"Value":      payload["Value"],
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"RecordId": 77}})
		case "DescribeRecordList":
			var list []map[string]any
			for _, rec := range records {
				if rec["Domain"] == payload["Domain"] && rec["Name"] == payload["Subdomain"] {
					list = append(list, rec)
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"RecordList": list}})
		case "DeleteRecord":
			id := uint64(payload["RecordId"].(float64))
			delete(records, id)
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"RequestId": "req-1"}})
		default:
			http.Error(w, "unknown action", http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	provider, err := infra.NewDNSPodProvider(secretID, secretKey, infra.WithTestEndpoint(srv.URL), infra.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatalf("NewDNSPodProvider: %v", err)
	}
	ctx := context.Background()
	if err := provider.Present(ctx, "*.example.org", "dnspod-val-456"); err != nil {
		t.Fatalf("Present: %v", err)
	}
	mu.Lock()
	rec := records[77]
	mu.Unlock()
	if rec["Name"] != "_acme-challenge" || rec["Type"] != "TXT" || rec["Value"] != "dnspod-val-456" || rec["RecordLine"] != "默认" {
		t.Fatalf("unexpected DNSPod record: %+v", rec)
	}

	if err := provider.CleanUp(ctx, "*.example.org", "dnspod-val-456"); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}
	mu.Lock()
	remaining := len(records)
	mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected DNSPod record deleted, remaining=%d", remaining)
	}
}

func TestCloudflareDNSProviderBearerAndLifecycle(t *testing.T) {
	const token = "cf_token_super_secret_789"
	var mu sync.Mutex
	records := map[string]map[string]any{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, `{"success":false,"errors":[{"code":10000,"message":"auth error"}]}`, http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			name := r.URL.Query().Get("name")
			res := []map[string]string{}
			if name == "example.net" {
				res = append(res, map[string]string{"id": "zone-cf-1", "name": "example.net"})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": res})
		case r.Method == http.MethodPost && r.URL.Path == "/zones/zone-cf-1/dns_records":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			body["id"] = "cf-rec-1"
			records["cf-rec-1"] = body
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": body})
		case r.Method == http.MethodGet && r.URL.Path == "/zones/zone-cf-1/dns_records":
			var list []map[string]any
			for _, rec := range records {
				if rec["name"] == r.URL.Query().Get("name") {
					list = append(list, rec)
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": list})
		case r.Method == http.MethodDelete && r.URL.Path == "/zones/zone-cf-1/dns_records/cf-rec-1":
			delete(records, "cf-rec-1")
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]string{"id": "cf-rec-1"}})
		default:
			http.Error(w, `{"success":false}`, http.StatusNotFound)
		}
	}))
	defer srv.Close()

	provider, err := infra.NewCloudflareDNSProvider(token, infra.WithTestEndpoint(srv.URL), infra.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatalf("NewCloudflareDNSProvider: %v", err)
	}
	ctx := context.Background()
	if err := provider.Present(ctx, "*.api.example.net", "cf-txt-789"); err != nil {
		t.Fatalf("Present: %v", err)
	}
	mu.Lock()
	rec := records["cf-rec-1"]
	mu.Unlock()
	if rec["name"] != "_acme-challenge.api.example.net" || rec["type"] != "TXT" || rec["content"] != "cf-txt-789" {
		t.Fatalf("unexpected Cloudflare TXT record: %+v", rec)
	}

	if err := provider.CleanUp(ctx, "*.api.example.net", "cf-txt-789"); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}
	mu.Lock()
	remaining := len(records)
	mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected Cloudflare TXT deleted, remaining=%d", remaining)
	}
}

func TestDNSCredentialEncryptedStorageAndMasking(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "opshub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	box, err := platformsecret.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	repo := infra.NewRepository(platformdb.Wrap(st.DB(), platformdb.DialectSQLite), box)
	svc := siteapp.NewService(repo, repo)

	created, err := svc.CreateDNSCredential(ctx, "default", siteapp.CreateDNSCredentialInput{
		Name:     "prod-cf",
		Provider: domain.DNSProviderCloudflare,
		Credentials: domain.DNSCredentialSecret{
			APIToken: "cf_live_token_very_secret_987654321",
		},
	})
	if err != nil {
		t.Fatalf("CreateDNSCredential: %v", err)
	}
	if strings.Contains(created.CredentialHint, "very_secret") {
		t.Fatalf("hint leaked secret: %q", created.CredentialHint)
	}

	// Verify DB column is AEAD-encrypted.
	var rawEnc string
	var rev int64
	if err := st.DB().QueryRow(`SELECT credentials_enc, revision FROM dns_credentials WHERE id = ?`, created.ID).Scan(&rawEnc, &rev); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rawEnc, "enc:v2:") || strings.Contains(rawEnc, "very_secret") {
		t.Fatalf("credentials_enc not encrypted: %q", rawEnc)
	}
	if rev != 1 {
		t.Fatalf("expected revision 1, got %d", rev)
	}

	// Rotate credentials -> revision increments and provider still builds.
	rotated, err := svc.UpdateDNSCredential(ctx, "default", created.ID, siteapp.UpdateDNSCredentialInput{
		Credentials: &domain.DNSCredentialSecret{APIToken: "cf_live_token_rotated_111222333"},
	})
	if err != nil {
		t.Fatalf("UpdateDNSCredential: %v", err)
	}
	if rotated.Revision != 2 {
		t.Fatalf("expected revision 2, got %d", rotated.Revision)
	}
	provider, err := svc.BuildDNSProvider(ctx, "default", created.ID)
	if err != nil || provider.Name() != "cloudflare" {
		t.Fatalf("BuildDNSProvider failed: %v", err)
	}
}

func TestDNSProviderSSRFHardening(t *testing.T) {
	// 1. ValidateDNSPublicIP must reject loopback, RFC1918, IMDS/link-local, CGNAT, ULA, unspecified.
	blocked := []string{
		"127.0.0.1",
		"127.0.1.1",
		"::1",
		"0.0.0.0",
		"::",
		"169.254.169.254",
		"fe80::1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"100.64.0.1",
		"fc00::1",
		"fd12:3456::1",
	}
	for _, raw := range blocked {
		ip := net.ParseIP(raw)
		if err := infra.ValidateDNSPublicIP(ip); err == nil {
			t.Errorf("expected ValidateDNSPublicIP(%s) to fail", raw)
		}
	}
	allowed := []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"}
	for _, raw := range allowed {
		ip := net.ParseIP(raw)
		if err := infra.ValidateDNSPublicIP(ip); err != nil {
			t.Errorf("expected ValidateDNSPublicIP(%s) to pass, got %v", raw, err)
		}
	}

	// 2. Hardened HTTP client rejects plain HTTP requests.
	client := infra.NewHardenedDNSHTTPClient()
	if _, err := client.Get("http://api.cloudflare.com/client/v4/zones"); err == nil || !strings.Contains(err.Error(), "disallowed URL scheme") {
		t.Fatalf("expected plain HTTP to be blocked, got %v", err)
	}

	// 3. Hardened HTTP client blocks DNS resolution pointing to IMDS or loopback before dialing.
	dialCalled := false
	imdsClient := infra.NewHardenedDNSHTTPClientWithDialer(
		func(_ context.Context, _ string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}}, nil
		},
		func(_ context.Context, _, _ string) (net.Conn, error) {
			dialCalled = true
			return nil, nil
		},
	)
	if _, err := imdsClient.Get("https://api.cloudflare.com/client/v4/zones"); err == nil || !strings.Contains(err.Error(), "SSRF blocked") {
		t.Fatalf("expected IMDS IP to be SSRF-blocked, got %v", err)
	}
	if dialCalled {
		t.Fatal("dialer should never be invoked when resolved IP is non-public")
	}

	// 4. Hardened HTTP client forbids redirects.
	req, _ := http.NewRequest(http.MethodGet, "https://api.cloudflare.com/client/v4/zones", nil)
	if err := client.CheckRedirect(req, []*http.Request{req}); err == nil || !strings.Contains(err.Error(), "redirects are disallowed") {
		t.Fatalf("expected redirects to be disallowed, got %v", err)
	}
}
