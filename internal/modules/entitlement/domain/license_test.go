package domain

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func testKeypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return pub, priv
}

func TestEd25519LicenseVerifierLifecycle(t *testing.T) {
	pub, priv := testKeypair(t)
	verifier := NewEd25519LicenseVerifier(pub)

	base := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	payload := LicensePayload{
		Version:    1,
		KeyID:      "k-2026-01",
		LicensedTo: "Acme Corp",
		Edition:    EditionEE,
		MaxHosts:   Unlimited,
		MaxSeats:   Unlimited,
		Features:   []string{"rbac_advanced", "approval_gate", "sso"},
		IssuedAt:   base.Format(time.RFC3339),
		ExpiresAt:  base.Add(30 * 24 * time.Hour).Format(time.RFC3339),
		GraceDays:  IntPtr(14),
	}
	token, err := SignLicense(payload, priv)
	if err != nil {
		t.Fatalf("SignLicense: %v", err)
	}

	// Active window (and small 10m clock skew before issued_at allowed)
	skewOK, err := verifier.Verify(token, base.Add(-10*time.Minute))
	if err != nil || skewOK.Status != LicenseActive || skewOK.Payload.KeyID != "k-2026-01" {
		t.Fatalf("expected 10m skew within tolerance, got %+v err=%v", skewOK, err)
	}

	// Future issued_at beyond 15m tolerance rejected
	if _, err := verifier.Verify(token, base.Add(-20*time.Minute)); !errors.Is(err, ErrInvalidLicense) {
		t.Fatalf("expected ErrInvalidLicense for future issued_at, got %v", err)
	}

	// Active window
	active, err := verifier.Verify(token, base.Add(10*24*time.Hour))
	if err != nil {
		t.Fatalf("Verify active: %v", err)
	}
	if active.Status != LicenseActive || active.DaysRemaining != 20 || active.Payload.LicensedTo != "Acme Corp" {
		t.Fatalf("unexpected active result: %+v", active)
	}

	// Grace window (within 14 days after expiry)
	grace, err := verifier.Verify(token, base.Add(35*24*time.Hour))
	if err != nil {
		t.Fatalf("Verify grace: %v", err)
	}
	if grace.Status != LicenseGrace || grace.DaysRemaining != 0 {
		t.Fatalf("unexpected grace result: %+v", grace)
	}

	// Expired window (past 14-day grace)
	expired, err := verifier.Verify(token, base.Add(45*24*time.Hour))
	if err != nil {
		t.Fatalf("Verify expired: %v", err)
	}
	if expired.Status != LicenseExpired || expired.DaysRemaining != 0 {
		t.Fatalf("unexpected expired result: %+v", expired)
	}

	// JSON envelope format works, but trailing dirty JSON tokens are rejected
	parts := strings.Split(strings.TrimPrefix(token, licenseTokenPrefix), ".")
	envBytes, _ := json.Marshal(map[string]string{"payload": parts[0], "signature": parts[1]})
	fromJSON, err := verifier.Verify(string(envBytes), base.Add(5*24*time.Hour))
	if err != nil || fromJSON.Status != LicenseActive {
		t.Fatalf("JSON envelope verify failed: %+v err=%v", fromJSON, err)
	}
	dirtyJSON := string(envBytes) + ` {"trailing":true}`
	if _, err := verifier.Verify(dirtyJSON, base.Add(5*24*time.Hour)); !errors.Is(err, ErrInvalidLicense) {
		t.Fatalf("expected ErrInvalidLicense for trailing JSON tokens, got %v", err)
	}

	// Explicit GraceDays=0 means zero grace window (expired immediately after expires_at)
	zeroGracePayload := payload
	zeroGracePayload.GraceDays = IntPtr(0)
	zeroToken, err := SignLicense(zeroGracePayload, priv)
	if err != nil {
		t.Fatalf("SignLicense zero grace: %v", err)
	}
	zeroRes, err := verifier.Verify(zeroToken, base.Add(30*24*time.Hour+time.Second))
	if err != nil || zeroRes.Status != LicenseExpired {
		t.Fatalf("expected immediate expiration with GraceDays=0, got %+v err=%v", zeroRes, err)
	}

	// Omitted GraceDays (nil) defaults to 14 days
	nilGracePayload := payload
	nilGracePayload.GraceDays = nil
	nilToken, err := SignLicense(nilGracePayload, priv)
	if err != nil {
		t.Fatalf("SignLicense nil grace: %v", err)
	}
	nilRes, err := verifier.Verify(nilToken, base.Add(35*24*time.Hour))
	if err != nil || nilRes.Status != LicenseGrace || nilRes.Payload.GraceDays == nil || *nilRes.Payload.GraceDays != DefaultGraceDays {
		t.Fatalf("expected default 14d grace when omitted, got %+v err=%v", nilRes, err)
	}

	// Signed CE edition license must be rejected (both at sign and verify time)
	ceRaw, _ := json.Marshal(LicensePayload{
		Version:    1,
		LicensedTo: "CE Fake",
		Edition:    EditionCE,
		MaxHosts:   3,
		MaxSeats:   1,
		IssuedAt:   base.Format(time.RFC3339),
		ExpiresAt:  base.Add(30 * 24 * time.Hour).Format(time.RFC3339),
	})
	ceSig := ed25519.Sign(priv, ceRaw)
	ceToken := licenseTokenPrefix + base64.RawURLEncoding.EncodeToString(ceRaw) + "." + base64.RawURLEncoding.EncodeToString(ceSig)
	if _, err := verifier.Verify(ceToken, base.Add(time.Hour)); !errors.Is(err, ErrInvalidLicense) {
		t.Fatalf("expected ErrInvalidLicense for signed EditionCE license, got %v", err)
	}

	// Tampered payload rejected
	rawPayload, _ := base64.RawURLEncoding.DecodeString(parts[0])
	tampered := strings.Replace(string(rawPayload), "Acme Corp", "Evil Corp", 1)
	badToken := licenseTokenPrefix + base64.RawURLEncoding.EncodeToString([]byte(tampered)) + "." + parts[1]
	if _, err := verifier.Verify(badToken, base); !errors.Is(err, ErrInvalidLicense) {
		t.Fatalf("expected ErrInvalidLicense for tampered payload, got %v", err)
	}

	// Wrong public key rejected
	otherPub, _ := testKeypair(t)
	otherVerifier := NewEd25519LicenseVerifier(otherPub)
	if _, err := otherVerifier.Verify(token, base); !errors.Is(err, ErrInvalidLicense) {
		t.Fatalf("expected ErrInvalidLicense for wrong key, got %v", err)
	}
}

func TestQuotaMetricBoundarySemantics(t *testing.T) {
	m2 := NewQuotaMetric(2, 3, true)
	if !m2.CanAdd || m2.Exceeded {
		t.Fatalf("used=2/3 unexpected: %+v", m2)
	}
	m3 := NewQuotaMetric(3, 3, true)
	if m3.CanAdd || m3.Exceeded {
		t.Fatalf("used=3/3 unexpected: %+v", m3)
	}
	m4 := NewQuotaMetric(4, 3, true)
	if m4.CanAdd || !m4.Exceeded {
		t.Fatalf("used=4/3 unexpected: %+v", m4)
	}
	ee := NewQuotaMetric(500, Unlimited, false)
	if !ee.CanAdd || ee.Exceeded || ee.SoftLimited {
		t.Fatalf("ee unlimited unexpected: %+v", ee)
	}
}

func TestLicenseV2AndAll16Features(t *testing.T) {
	pub, priv := testKeypair(t)
	v := NewEd25519LicenseVerifier(pub)
	base := time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC)

	all16 := []string{
		"rbac_advanced", "org_isolation", "approval_gate", "terminal_record",
		"waf_tamper", "sso", "siem", "ha_cluster", "white_label",
		"batch_orchestration", "security_baseline", "cert_fleet_sync",
		"oncall_sla", "private_app_store", "observability_pro", "backup_dr",
	}
	tok, err := SignLicense(LicensePayload{
		Version:      2,
		LicensedTo:   "OpsHub EE v2 Corp",
		Edition:      EditionEE,
		MaxHosts:     500,
		MaxSeats:     50,
		MaxOrgs:      IntPtr(20),
		ClusterNodes: IntPtr(5),
		Features:     all16,
		IssuedAt:     base.Format(time.RFC3339),
		ExpiresAt:    base.Add(365 * 24 * time.Hour).Format(time.RFC3339),
	}, priv)
	if err != nil {
		t.Fatalf("SignLicense v2: %v", err)
	}
	res, err := v.Verify(tok, base.Add(time.Hour))
	if err != nil || res.Status != LicenseActive || res.Payload.Version != 2 {
		t.Fatalf("Verify v2: res=%+v err=%v", res, err)
	}
	if res.Payload.MaxOrgs == nil || *res.Payload.MaxOrgs != 20 || res.Payload.ClusterNodes == nil || *res.Payload.ClusterNodes != 5 {
		t.Fatalf("unexpected v2 quotas: %+v", res.Payload)
	}
	snap := FeaturesFromNames(res.Payload.Features)
	for _, f := range all16 {
		if !snap.Has(f) {
			t.Errorf("expected feature %q enabled", f)
		}
	}
}
