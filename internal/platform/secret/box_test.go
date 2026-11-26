package secret

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestEncryptDecryptBoundAndKeyRotation(t *testing.T) {
	k1 := bytes.Repeat([]byte{0x11}, 32)
	k2 := bytes.Repeat([]byte{0x22}, 32)

	ring, err := NewKeyRing(2, map[int][]byte{1: k1, 2: k2})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	aad, err := FormatAAD("user_mfa_secrets", "42", "secret_enc", 1)
	if err != nil {
		t.Fatalf("FormatAAD: %v", err)
	}
	if aad != "user_mfa_secrets:42:secret_enc:1" {
		t.Fatalf("aad=%q", aad)
	}

	ct1, err := ring.EncryptBound(1, aad, []byte("JBSWY3DPEHPK3PXP"))
	if err != nil {
		t.Fatalf("EncryptBound v1: %v", err)
	}
	if !strings.HasPrefix(ct1, "enc:v2:1:") {
		t.Fatalf("unexpected prefix: %q", ct1)
	}

	plain, ver, err := ring.DecryptBoundWithVersion(aad, ct1)
	if err != nil || ver != 1 || string(plain) != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("DecryptBound v1 got (%q, %d, %v)", plain, ver, err)
	}

	// Encrypt with key version 2.
	aadRev2, _ := FormatAAD("user_mfa_secrets", "42", "secret_enc", 2)
	ct2, err := ring.EncryptBound(2, aadRev2, []byte("ROTATEDSECRET"))
	if err != nil {
		t.Fatalf("EncryptBound v2: %v", err)
	}
	plain2, ver2, err := ring.DecryptBoundWithVersion(aadRev2, ct2)
	if err != nil || ver2 != 2 || string(plain2) != "ROTATEDSECRET" {
		t.Fatalf("DecryptBound v2 got (%q, %d, %v)", plain2, ver2, err)
	}

	// Wrong AAD (different revision / entity / column) MUST fail authentication.
	if _, err := ring.DecryptBound(aadRev2, ct1); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed for mismatched revision AAD, got %v", err)
	}
	otherEntityAAD, _ := FormatAAD("user_mfa_secrets", "99", "secret_enc", 1)
	if _, err := ring.DecryptBound(otherEntityAAD, ct1); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed for cross-entity AAD, got %v", err)
	}

	// Tampered key version prefix MUST fail authentication.
	tampered := strings.Replace(ct1, "enc:v2:1:", "enc:v2:2:", 1)
	if _, err := ring.DecryptBound(aad, tampered); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed for tampered key_version, got %v", err)
	}

	// Unknown key version MUST fail.
	if _, err := ring.EncryptBound(99, aad, []byte("x")); !errors.Is(err, ErrInvalidKeyVersion) {
		t.Fatalf("expected ErrInvalidKeyVersion, got %v", err)
	}
}

func TestOpenPersistsKeyFile(t *testing.T) {
	dir := t.TempDir()
	b1, err := Open(dir)
	if err != nil {
		t.Fatalf("Open 1: %v", err)
	}
	aad, _ := FormatAAD("system_settings", "default", "value", 1)
	ct, err := b1.EncryptBound(1, aad, []byte("top-secret"))
	if err != nil {
		t.Fatalf("EncryptBound: %v", err)
	}

	b2, err := Open(dir)
	if err != nil {
		t.Fatalf("Open 2: %v", err)
	}
	got, err := b2.DecryptBound(aad, ct)
	if err != nil || string(got) != "top-secret" {
		t.Fatalf("reopened box decrypt got (%q, %v)", got, err)
	}
}
