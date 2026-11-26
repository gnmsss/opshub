package secret

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRoundTripAndPersistence(t *testing.T) {
	dir := t.TempDir()
	b, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	enc := b.Encrypt("s3cr3t-密码")
	if !strings.HasPrefix(enc, "enc:v1:") || strings.Contains(enc, "s3cr3t") {
		t.Fatalf("not encrypted: %q", enc)
	}
	if enc == b.Encrypt("s3cr3t-密码") {
		t.Fatal("nonce must make each ciphertext unique")
	}
	// A new Box from the same key file decrypts it.
	b2, _ := Open(dir)
	if got, err := b2.Decrypt(enc); err != nil || got != "s3cr3t-密码" {
		t.Fatalf("decrypt: %q %v", got, err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "secret.key")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v", fi.Mode().Perm())
	}
	if b.Encrypt("") != "" {
		t.Fatal("empty stays empty")
	}
}

func TestTamperAndWrongKey(t *testing.T) {
	b, _ := Open(t.TempDir())
	enc := b.Encrypt("hello")
	tampered := enc[:len(enc)-4] + "AAAA"
	if _, err := b.Decrypt(tampered); err == nil {
		t.Fatal("tampered ciphertext must fail")
	}
	other, _ := Open(t.TempDir())
	if _, err := other.Decrypt(enc); err == nil {
		t.Fatal("wrong key must fail")
	}
	if _, err := b.Decrypt("plaintext"); err == nil {
		t.Fatal("unencrypted value must be rejected")
	}
}

func TestEnvMasterKeyAndDeriveSubkey(t *testing.T) {
	hexKey := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	t.Setenv("OPSHUB_SECRET_KEY", hexKey)

	// Two separate data directories must derive identical Boxes & subkeys when OPSHUB_SECRET_KEY is shared (HA).
	b1, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open 1: %v", err)
	}
	b2, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open 2: %v", err)
	}
	enc := b1.Encrypt("ha-shared-secret")
	got, err := b2.Decrypt(enc)
	if err != nil || got != "ha-shared-secret" {
		t.Fatalf("cross-replica decrypt: got=%q err=%v", got, err)
	}
	k1 := b1.DeriveSubkey("hostops.lockout_token")
	k2 := b2.DeriveSubkey("hostops.lockout_token")
	k3 := b1.DeriveSubkey("other.purpose")
	if len(k1) != 32 || string(k1) != string(k2) || string(k1) == string(k3) {
		t.Fatalf("unexpected derived subkeys: len=%d equal=%v diff=%v", len(k1), string(k1) == string(k2), string(k1) != string(k3))
	}
}
