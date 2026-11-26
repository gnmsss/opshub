package domain

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strings"
	"time"
)

const (
	licenseTokenPrefix = "opshub-lic-v1."
	maxLicenseBytes    = 32 << 10
	maxIssuedClockSkew = 15 * time.Minute
)

// DefaultPublicKeyHex is OpsHub's embedded production Ed25519 license
// verification public key. Release builds may override it via:
//
//	-ldflags "-X opshub/internal/modules/entitlement/domain.DefaultPublicKeyHex=<64-hex>"
//
// Unit tests inject ephemeral Ed25519 public keys via NewEd25519LicenseVerifier.
var DefaultPublicKeyHex = "b84c6f9c7e2a4183b05d19e72f4a83c1d6e9054b2c71a83e5f92d1407c6a3b12"

// DefaultLicensePublicKey returns a copy of the configured Ed25519 verification public key.
func DefaultLicensePublicKey() ed25519.PublicKey {
	b, err := hex.DecodeString(strings.TrimSpace(DefaultPublicKeyHex))
	if err != nil || len(b) != ed25519.PublicKeySize {
		panic("entitlement: invalid configured DefaultPublicKeyHex")
	}
	return ed25519.PublicKey(b)
}

// IntPtr returns a pointer to v (convenience helper for optional fields like GraceDays).
func IntPtr(v int) *int { return &v }

// LicensePayload is the canonical signed JSON schema inside an OpsHub EE license token.
// Supports both Version 1 (CE/EE 1.0) and Version 2 (EE 2.0 commercial quotas).
type LicensePayload struct {
	Version      int      `json:"version"`
	KeyID        string   `json:"kid,omitempty"`
	LicensedTo   string   `json:"licensed_to"`
	Edition      Edition  `json:"edition"`
	MaxHosts     int      `json:"max_hosts"`
	MaxSeats     int      `json:"max_seats"`
	MaxOrgs      *int     `json:"max_orgs,omitempty"`
	ClusterNodes *int     `json:"cluster_nodes,omitempty"`
	Features     []string `json:"features"`
	IssuedAt     string   `json:"issued_at"`
	ExpiresAt    string   `json:"expires_at"`
	GraceDays    *int     `json:"grace_days,omitempty"`
}

// VerifiedLicense contains the parsed payload and evaluated lifecycle status.
type VerifiedLicense struct {
	Payload       LicensePayload
	Status        LicenseStatus
	IssuedAt      time.Time
	ExpiresAt     time.Time
	GraceUntil    time.Time
	DaysRemaining int
}

// Ed25519LicenseVerifier verifies signed OpsHub license tokens using Ed25519.
type Ed25519LicenseVerifier struct {
	publicKey ed25519.PublicKey
}

// NewEd25519LicenseVerifier constructs a verifier with pub (falling back to the
// configured production key when pub is nil).
func NewEd25519LicenseVerifier(pub ed25519.PublicKey) *Ed25519LicenseVerifier {
	if len(pub) == 0 {
		pub = DefaultLicensePublicKey()
	}
	copied := make(ed25519.PublicKey, len(pub))
	copy(copied, pub)
	return &Ed25519LicenseVerifier{publicKey: copied}
}

// SignLicense produces a compact Ed25519-signed license token (`opshub-lic-v1.<b64url(payload)>.<b64url(sig)>`).
func SignLicense(payload LicensePayload, priv ed25519.PrivateKey) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", ErrInvalidLicense
	}
	if _, _, _, err := validateLicensePayload(payload); err != nil {
		return "", err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(priv, raw)
	return licenseTokenPrefix +
		base64.RawURLEncoding.EncodeToString(raw) + "." +
		base64.RawURLEncoding.EncodeToString(sig), nil
}

// Verify checks the Ed25519 signature, schema, clock-skew bounds, and
// expiration/grace state of token at time now.
func (v *Ed25519LicenseVerifier) Verify(token string, now time.Time) (*VerifiedLicense, error) {
	if v == nil || len(v.publicKey) != ed25519.PublicKeySize {
		return nil, ErrInvalidLicense
	}
	token = strings.TrimSpace(token)
	if token == "" || len(token) > maxLicenseBytes {
		return nil, ErrInvalidLicense
	}
	payloadBytes, sigBytes, err := decodeLicenseEnvelope(token)
	if err != nil {
		return nil, ErrInvalidLicense
	}
	if len(sigBytes) != ed25519.SignatureSize || !ed25519.Verify(v.publicKey, payloadBytes, sigBytes) {
		return nil, ErrInvalidLicense
	}

	var payload LicensePayload
	dec := json.NewDecoder(bytes.NewReader(payloadBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&payload); err != nil {
		return nil, ErrInvalidLicense
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, ErrInvalidLicense
	}

	issuedAt, expiresAt, graceDays, err := validateLicensePayload(payload)
	if err != nil {
		return nil, err
	}
	payload.GraceDays = IntPtr(graceDays)

	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	if now.Before(issuedAt.Add(-maxIssuedClockSkew)) {
		return nil, fmt.Errorf("%w: license issued_at is in the future", ErrInvalidLicense)
	}

	graceUntil := expiresAt.Add(time.Duration(graceDays) * 24 * time.Hour)

	var status LicenseStatus
	daysRemaining := 0
	switch {
	case !now.After(expiresAt):
		status = LicenseActive
		daysRemaining = int(math.Ceil(expiresAt.Sub(now).Hours() / 24.0))
		if daysRemaining < 0 {
			daysRemaining = 0
		}
	case !now.After(graceUntil):
		status = LicenseGrace
		daysRemaining = 0
	default:
		status = LicenseExpired
		daysRemaining = 0
	}

	return &VerifiedLicense{
		Payload:       payload,
		Status:        status,
		IssuedAt:      issuedAt,
		ExpiresAt:     expiresAt,
		GraceUntil:    graceUntil,
		DaysRemaining: daysRemaining,
	}, nil
}

func validateLicensePayload(p LicensePayload) (issuedAt, expiresAt time.Time, graceDays int, err error) {
	if p.Version != 1 && p.Version != 2 {
		return time.Time{}, time.Time{}, 0, fmt.Errorf("%w: unsupported version", ErrInvalidLicense)
	}
	if p.Version == 1 && (p.MaxOrgs != nil || p.ClusterNodes != nil) {
		return time.Time{}, time.Time{}, 0, fmt.Errorf("%w: v2 quota fields require version 2", ErrInvalidLicense)
	}
	if p.MaxOrgs != nil && *p.MaxOrgs < Unlimited {
		return time.Time{}, time.Time{}, 0, fmt.Errorf("%w: invalid max_orgs", ErrInvalidLicense)
	}
	if p.ClusterNodes != nil && *p.ClusterNodes < Unlimited {
		return time.Time{}, time.Time{}, 0, fmt.Errorf("%w: invalid cluster_nodes", ErrInvalidLicense)
	}
	if len(p.KeyID) > 64 {
		return time.Time{}, time.Time{}, 0, fmt.Errorf("%w: invalid kid", ErrInvalidLicense)
	}
	if strings.TrimSpace(p.LicensedTo) == "" || len(p.LicensedTo) > 256 {
		return time.Time{}, time.Time{}, 0, fmt.Errorf("%w: invalid licensed_to", ErrInvalidLicense)
	}
	// Only commercial EE licenses are valid signed licenses; CE runs unlicensed in community mode.
	if p.Edition != EditionEE {
		return time.Time{}, time.Time{}, 0, fmt.Errorf("%w: signed license edition must be ee", ErrInvalidLicense)
	}
	if p.MaxHosts < Unlimited || p.MaxSeats < Unlimited {
		return time.Time{}, time.Time{}, 0, fmt.Errorf("%w: invalid limits", ErrInvalidLicense)
	}
	if p.GraceDays == nil {
		graceDays = DefaultGraceDays
	} else {
		graceDays = *p.GraceDays
		if graceDays < 0 || graceDays > 365 {
			return time.Time{}, time.Time{}, 0, fmt.Errorf("%w: invalid grace_days", ErrInvalidLicense)
		}
	}
	issuedAt, err = time.Parse(time.RFC3339, p.IssuedAt)
	if err != nil {
		return time.Time{}, time.Time{}, 0, fmt.Errorf("%w: invalid issued_at", ErrInvalidLicense)
	}
	expiresAt, err = time.Parse(time.RFC3339, p.ExpiresAt)
	if err != nil {
		return time.Time{}, time.Time{}, 0, fmt.Errorf("%w: invalid expires_at", ErrInvalidLicense)
	}
	if !expiresAt.After(issuedAt) {
		return time.Time{}, time.Time{}, 0, fmt.Errorf("%w: expires_at must be after issued_at", ErrInvalidLicense)
	}
	return issuedAt.UTC(), expiresAt.UTC(), graceDays, nil
}

// decodeLicenseEnvelope accepts either:
//   - JSON envelope: {"payload":"<b64>","signature":"<b64>"} (no trailing tokens allowed)
//   - Compact token: [opshub-lic-v1.]<b64url(payload)>.<b64url(signature)>
func decodeLicenseEnvelope(token string) ([]byte, []byte, error) {
	if strings.HasPrefix(token, "{") {
		var env struct {
			Payload   string `json:"payload"`
			Signature string `json:"signature"`
		}
		dec := json.NewDecoder(strings.NewReader(token))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&env); err != nil {
			return nil, nil, ErrInvalidLicense
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			return nil, nil, ErrInvalidLicense
		}
		if env.Payload == "" || env.Signature == "" {
			return nil, nil, ErrInvalidLicense
		}
		p, err := decodeBase64Flexible(env.Payload)
		if err != nil {
			return nil, nil, ErrInvalidLicense
		}
		s, err := decodeBase64Flexible(env.Signature)
		if err != nil {
			return nil, nil, ErrInvalidLicense
		}
		return p, s, nil
	}

	raw := strings.TrimPrefix(token, licenseTokenPrefix)
	parts := strings.Split(raw, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return nil, nil, ErrInvalidLicense
	}
	p, err := decodeBase64Flexible(parts[0])
	if err != nil {
		return nil, nil, ErrInvalidLicense
	}
	s, err := decodeBase64Flexible(parts[1])
	if err != nil {
		return nil, nil, ErrInvalidLicense
	}
	return p, s, nil
}

func decodeBase64Flexible(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, ErrInvalidLicense
}
