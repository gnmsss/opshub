// Package secret encrypts credentials stored in the database (database
// passwords, S3 keys) with AES-256-GCM. The key lives in the data
// directory, separate from the database file, so a leaked opshub.db alone
// doesn't reveal them.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const prefix = "enc:v1:"

type Box struct {
	aead   cipher.AEAD
	rawKey []byte
}

// parseEnvKey decodes a 32-byte master key from 64-char hex or base64 (standard/raw).
func parseEnvKey(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if len(s) == 64 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	return nil, errors.New("master key must decode to 32 bytes (64 hex chars or base64)")
}

// Open loads the AES-256-GCM master key. For HA multi-replica deployments,
// OPSHUB_SECRET_KEY (or OPSHUB_MASTER_KEY) takes precedence so all replicas
// share an identical master key without sharing local disk. Otherwise it loads
// (or creates) <dataDir>/secret.key.
func Open(dataDir string) (*Box, error) {
	for _, envName := range []string{"OPSHUB_SECRET_KEY", "OPSHUB_MASTER_KEY"} {
		if v := strings.TrimSpace(os.Getenv(envName)); v != "" {
			key, err := parseEnvKey(v)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", envName, err)
			}
			return New(key)
		}
	}
	p := filepath.Join(dataDir, "secret.key")
	key, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		if err := os.WriteFile(p, key, 0o600); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("%s: expected 32 bytes", p)
	}
	return New(key)
}

func New(key []byte) (*Box, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("secret: expected 32-byte key, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	copied := append([]byte(nil), key...)
	return &Box{aead: aead, rawKey: copied}, nil
}

// DeriveSubkey derives a deterministic 32-byte purpose-scoped key from the
// shared master key (using HMAC-SHA256) so stateless HA tokens (such as
// HostOps L2 lockout confirmation tokens) verify consistently across replicas.
func (b *Box) DeriveSubkey(purpose string) []byte {
	if b == nil || len(b.rawKey) == 0 {
		return nil
	}
	mac := hmac.New(sha256.New, b.rawKey)
	mac.Write([]byte("opshub-subkey-v1:" + purpose))
	return mac.Sum(nil)
}

// AEAD exposes the underlying AES-256-GCM AEAD for wrapping with internal/platform/secret.
func (b *Box) AEAD() cipher.AEAD {
	if b == nil {
		return nil
	}
	return b.aead
}

// Encrypt returns "enc:v1:<base64(nonce|ciphertext)>"; "" stays "".
func (b *Box) Encrypt(plain string) string {
	if plain == "" {
		return ""
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	return prefix + base64.StdEncoding.EncodeToString(b.aead.Seal(nonce, nonce, []byte(plain), nil))
}

// Decrypt reverses Encrypt.
func (b *Box) Decrypt(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	if !strings.HasPrefix(s, prefix) {
		return "", errors.New("value is not encrypted")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, prefix))
	if err != nil || len(raw) < b.aead.NonceSize() {
		return "", errors.New("malformed encrypted value")
	}
	n := b.aead.NonceSize()
	plain, err := b.aead.Open(nil, raw[:n], raw[n:], nil)
	if err != nil {
		return "", errors.New("cannot decrypt (wrong secret.key?)")
	}
	return string(plain), nil
}
