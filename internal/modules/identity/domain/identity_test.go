package domain

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestCEAuthorizerRBAC(t *testing.T) {
	auth := NewCEAuthorizer()
	ctx := context.Background()

	owner := Actor{UserID: 1, OrgID: "default", Role: RoleOwner}
	admin := Actor{UserID: 2, OrgID: "default", Role: RoleAdmin}
	op := Actor{UserID: 3, OrgID: "default", Role: RoleOperator}
	viewer := Actor{UserID: 4, OrgID: "default", Role: RoleViewer}
	unknown := Actor{UserID: 5, OrgID: "default", Role: "mystery"}

	if err := auth.Authorize(ctx, owner, Permission{OrgID: "default", Resource: "license", Action: "write"}); err != nil {
		t.Fatalf("owner should be allowed everything: %v", err)
	}
	if err := auth.Authorize(ctx, admin, Permission{OrgID: "default", Resource: "users", Action: "write"}); err != nil {
		t.Fatalf("admin should manage users: %v", err)
	}
	if err := auth.Authorize(ctx, admin, Permission{OrgID: "default", Resource: "license", Action: "write"}); err == nil {
		t.Fatal("admin should not write license")
	}
	if err := auth.Authorize(ctx, op, Permission{OrgID: "default", Resource: "hosts", Action: "write"}); err != nil {
		t.Fatalf("operator should manage hosts: %v", err)
	}
	if err := auth.Authorize(ctx, op, Permission{OrgID: "default", Resource: "users", Action: "write"}); err == nil {
		t.Fatal("operator must not manage users")
	}
	if err := auth.Authorize(ctx, viewer, Permission{OrgID: "default", Resource: "hosts", Action: "read"}); err != nil {
		t.Fatalf("viewer should read hosts: %v", err)
	}
	if err := auth.Authorize(ctx, viewer, Permission{OrgID: "default", Resource: "hosts", Action: "write"}); err == nil {
		t.Fatal("viewer must not write hosts")
	}
	if err := auth.Authorize(ctx, unknown, Permission{OrgID: "default", Resource: "hosts", Action: "read"}); err == nil {
		t.Fatal("unknown role must fail closed")
	}
	if err := auth.Authorize(ctx, owner, Permission{OrgID: "other-org", Resource: "hosts", Action: "read"}); err == nil {
		t.Fatal("cross-org permission must be rejected")
	}
}

func TestTOTPRFC6238SkewAndReplayProtection(t *testing.T) {
	// RFC 6238 Appendix B test secret (ASCII "12345678901234567890" -> Base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ).
	const rfcSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	code59, err := GenerateTOTPCode(rfcSecret, time.Unix(59, 0).UTC())
	if err != nil {
		t.Fatalf("GenerateTOTPCode: %v", err)
	}
	// RFC 6238 SHA-1 8-digit vector at T=59 is 94287082 -> 6-digit suffix is 287082.
	if code59 != "287082" {
		t.Fatalf("RFC 6238 vector at T=59 = %q, want 287082", code59)
	}

	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	uri := BuildOTPAuthURI("OpsHub", "alice", secret)
	if !strings.HasPrefix(uri, "otpauth://totp/OpsHub:alice?") || !strings.Contains(uri, "secret="+secret) {
		t.Fatalf("unexpected otpauth URI: %q", uri)
	}

	base := time.Unix(1700000100, 0).UTC()
	prevCode, _ := GenerateTOTPCode(secret, base.Add(-30*time.Second))
	currCode, _ := GenerateTOTPCode(secret, base)
	nextCode, _ := GenerateTOTPCode(secret, base.Add(30*time.Second))
	oldCode, _ := GenerateTOTPCode(secret, base.Add(-90*time.Second))

	// ±1 window skew accepted.
	if _, ok := VerifyTOTPCode(secret, prevCode, base, -1); !ok {
		t.Fatal("prev step code should be accepted within ±1 window")
	}
	step, ok := VerifyTOTPCode(secret, currCode, base, -1)
	if !ok {
		t.Fatal("current step code should be accepted")
	}
	// Replay of same step MUST be rejected.
	if _, ok := VerifyTOTPCode(secret, currCode, base, step); ok {
		t.Fatal("replayed TOTP code for same step must be rejected")
	}
	// Earlier step after newer step MUST also be rejected.
	if _, ok := VerifyTOTPCode(secret, prevCode, base, step); ok {
		t.Fatal("older TOTP step after newer step must be rejected")
	}
	// Next step (+1) accepted after current step.
	if nextStep, ok := VerifyTOTPCode(secret, nextCode, base, step); !ok || nextStep != step+1 {
		t.Fatalf("next step code expected accepted with step+1, got (%d, %v)", nextStep, ok)
	}
	// Out-of-window code rejected.
	if _, ok := VerifyTOTPCode(secret, oldCode, base, -1); ok {
		t.Fatal("out-of-window code must be rejected")
	}

	// Recovery codes generation and hashing.
	plain, hashes, err := GenerateRecoveryCodes(8)
	if err != nil || len(plain) != 8 || len(hashes) != 8 {
		t.Fatalf("recovery codes: err=%v len=%d/%d", err, len(plain), len(hashes))
	}
	if HashRecoveryCode(strings.ToLower(strings.ReplaceAll(plain[0], "-", " "))) != hashes[0] {
		t.Fatal("HashRecoveryCode should normalize case/hyphens/spaces")
	}
}

func TestSecurityValidationAndCIDRMatching(t *testing.T) {
	if ep, err := ValidateEntryPath("/ops-8f3k"); err != nil || ep != "/ops-8f3k" {
		t.Fatalf("valid entry path rejected: %q %v", ep, err)
	}
	if ep, err := ValidateEntryPath(""); err != nil || ep != "" {
		t.Fatalf("empty entry path should disable feature: %q %v", ep, err)
	}
	for _, bad := range []string{"/ab", "/api", "/login", "no-slash", "/bad/nested", "/bad path"} {
		if _, err := ValidateEntryPath(bad); err == nil {
			t.Fatalf("expected error for invalid entry_path %q", bad)
		}
	}

	norm, _, err := NormalizeIPAllowlist([]string{"10.0.0.5", "192.168.1.0/24", "10.0.0.5/32", "::1"})
	if err != nil {
		t.Fatalf("NormalizeIPAllowlist: %v", err)
	}
	if len(norm) != 3 {
		t.Fatalf("expected deduplicated 3 entries, got %v", norm)
	}
	if !IPAllowed("10.0.0.5", norm) || !IPAllowed("192.168.1.42", norm) || !IPAllowed("::ffff:192.168.1.99", norm) || !IPAllowed("::1", norm) {
		t.Fatal("expected allowlisted IPs to match")
	}
	if IPAllowed("203.0.113.10", norm) {
		t.Fatal("unlisted IP should be blocked")
	}
	if _, _, err := NormalizeIPAllowlist([]string{"not-a-cidr"}); err == nil {
		t.Fatal("expected error for invalid CIDR")
	}
}
