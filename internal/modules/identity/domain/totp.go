package domain

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"
)

const (
	TOTPPeriodSeconds = 30
	TOTPDigits        = 6
	TOTPSkewSteps     = 1
	RecoveryCodeCount = 8
)

var totpBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret generates a cryptographically random 160-bit base32 secret.
func GenerateTOTPSecret() (string, error) {
	raw := make([]byte, 20)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", err
	}
	return totpBase32.EncodeToString(raw), nil
}

// BuildOTPAuthURI constructs a standard otpauth://totp/... URI for QR enrollment.
func BuildOTPAuthURI(issuer, account, secret string) string {
	if issuer == "" {
		issuer = "OpsHub"
	}
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	params := url.Values{}
	params.Set("secret", secret)
	params.Set("issuer", issuer)
	params.Set("algorithm", "SHA1")
	params.Set("digits", fmt.Sprintf("%d", TOTPDigits))
	params.Set("period", fmt.Sprintf("%d", TOTPPeriodSeconds))
	return fmt.Sprintf("otpauth://totp/%s?%s", label, params.Encode())
}

// GenerateTOTPCode computes the 6-digit RFC 6238 TOTP code for secret at time at.
func GenerateTOTPCode(secret string, at time.Time) (string, error) {
	step := at.UTC().Unix() / TOTPPeriodSeconds
	return generateTOTPForStep(secret, step)
}

func generateTOTPForStep(secret string, step int64) (string, error) {
	norm := strings.ToUpper(strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""), "="))
	key, err := totpBase32.DecodeString(norm)
	if err != nil || len(key) == 0 {
		return "", fmt.Errorf("invalid base32 TOTP secret")
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))

	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", code%1_000_000), nil
}

// VerifyTOTPCode validates a 6-digit TOTP code within a ±1 step window (90s total),
// rejecting any time step <= lastUsedStep to prevent code replay.
func VerifyTOTPCode(secret, code string, at time.Time, lastUsedStep int64) (int64, bool) {
	clean := strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(clean) != TOTPDigits {
		return -1, false
	}
	for i := 0; i < len(clean); i++ {
		if clean[i] < '0' || clean[i] > '9' {
			return -1, false
		}
	}
	nowStep := at.UTC().Unix() / TOTPPeriodSeconds
	for delta := int64(-TOTPSkewSteps); delta <= TOTPSkewSteps; delta++ {
		step := nowStep + delta
		if step < 0 || step <= lastUsedStep {
			continue
		}
		expected, err := generateTOTPForStep(secret, step)
		if err != nil {
			return -1, false
		}
		if subtle.ConstantTimeCompare([]byte(clean), []byte(expected)) == 1 {
			return step, true
		}
	}
	return -1, false
}

const recoveryAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// GenerateRecoveryCodes generates count high-entropy one-time recovery codes
// formatted as XXXX-XXXX along with their SHA-256 hashes for database storage.
func GenerateRecoveryCodes(count int) (plain []string, hashes []string, err error) {
	if count <= 0 {
		count = RecoveryCodeCount
	}
	plain = make([]string, 0, count)
	hashes = make([]string, 0, count)
	seen := make(map[string]struct{}, count)
	var buf [8]byte
	for len(plain) < count {
		if _, err := io.ReadFull(rand.Reader, buf[:]); err != nil {
			return nil, nil, err
		}
		var chars [8]byte
		for i := range buf {
			chars[i] = recoveryAlphabet[int(buf[i])%len(recoveryAlphabet)]
		}
		code := string(chars[:4]) + "-" + string(chars[4:])
		h := HashRecoveryCode(code)
		if _, dup := seen[h]; dup {
			continue
		}
		seen[h] = struct{}{}
		plain = append(plain, code)
		hashes = append(hashes, h)
	}
	return plain, hashes, nil
}

// HashRecoveryCode normalizes a user-supplied recovery code (stripping spaces
// and hyphens, uppercasing) and returns its SHA-256 hex digest.
func HashRecoveryCode(code string) string {
	norm := strings.ToUpper(strings.TrimSpace(code))
	norm = strings.ReplaceAll(norm, "-", "")
	norm = strings.ReplaceAll(norm, " ", "")
	sum := sha256.Sum256([]byte("opshub:mfa-recovery:v1:" + norm))
	return hex.EncodeToString(sum[:])
}
