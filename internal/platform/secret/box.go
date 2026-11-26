// Package secret implements OpsHub 1.0's versioned AEAD encryption envelope
// with mandatory AAD binding (table:id:column:revision) per RFC Section 2.1.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const boundEnvelopePrefix = "enc:v2:"

var (
	// ErrInvalidKeyVersion is returned when a requested key version is missing or <= 0.
	ErrInvalidKeyVersion = errors.New("secret: invalid or unknown key version")
	// ErrInvalidAAD is returned when AAD is empty or malformed.
	ErrInvalidAAD = errors.New("secret: invalid AAD")
	// ErrDecryptFailed is returned when ciphertext format or AEAD authentication fails.
	ErrDecryptFailed = errors.New("secret: decryption or authentication failed")

	aadPartRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,128}$`)
)

// FormatAAD builds a canonical AAD binding string "table:id:column:revision"
// per OpsHub 1.0 RFC Section 2.1.
func FormatAAD(table, id, column string, revision int64) (string, error) {
	if !aadPartRe.MatchString(table) || !aadPartRe.MatchString(id) || !aadPartRe.MatchString(column) || revision < 1 {
		return "", ErrInvalidAAD
	}
	return fmt.Sprintf("%s:%s:%s:%d", table, id, column, revision), nil
}

// Box provides versioned AES-256-GCM AEAD encryption with mandatory AAD binding.
type Box struct {
	currentVersion int
	keys           map[int]cipher.AEAD
}

// Open loads (or creates) <dataDir>/secret.key as key version 1, matching
// internal/server/secret's key file layout.
func Open(dataDir string) (*Box, error) {
	p := filepath.Join(dataDir, "secret.key")
	key, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		key = make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, key); err != nil {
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

// New creates a Box with a single AES-256 key at key_version = 1.
func New(key []byte) (*Box, error) {
	return NewKeyRing(1, map[int][]byte{1: key})
}

// FromAEAD wraps an existing cipher.AEAD (e.g. from internal/server/secret.Box)
// as key version 1 without duplicating key material on disk.
func FromAEAD(aead cipher.AEAD) (*Box, error) {
	if aead == nil {
		return nil, errors.New("secret: nil AEAD")
	}
	return &Box{
		currentVersion: 1,
		keys:           map[int]cipher.AEAD{1: aead},
	}, nil
}

// NewKeyRing constructs a Box with multiple versioned AES-256 keys to support
// zero-downtime key rotation.
func NewKeyRing(currentVersion int, keys map[int][]byte) (*Box, error) {
	if currentVersion < 1 {
		return nil, ErrInvalidKeyVersion
	}
	if len(keys) == 0 {
		return nil, errors.New("secret: at least one key is required")
	}
	aeads := make(map[int]cipher.AEAD, len(keys))
	for ver, raw := range keys {
		if ver < 1 {
			return nil, ErrInvalidKeyVersion
		}
		if len(raw) != 32 {
			return nil, fmt.Errorf("secret: key version %d must be 32 bytes", ver)
		}
		block, err := aes.NewCipher(raw)
		if err != nil {
			return nil, err
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		aeads[ver] = gcm
	}
	if _, ok := aeads[currentVersion]; !ok {
		return nil, ErrInvalidKeyVersion
	}
	return &Box{
		currentVersion: currentVersion,
		keys:           aeads,
	}, nil
}

// CurrentKeyVersion returns the active encryption key version.
func (b *Box) CurrentKeyVersion() int {
	if b == nil {
		return 0
	}
	return b.currentVersion
}

func canonicalAAD(keyVersion int, aad string) ([]byte, error) {
	if keyVersion < 1 {
		return nil, ErrInvalidKeyVersion
	}
	if aad == "" || strings.ContainsAny(aad, "\x00\r\n") {
		return nil, ErrInvalidAAD
	}
	return []byte(fmt.Sprintf("opshub/aead/v2\x00kv=%d\x00%s", keyVersion, aad)), nil
}

// EncryptBound encrypts plaintext with AES-256-GCM using the key for keyVersion
// and binds both keyVersion and aad ("table:id:column:revision") into the AEAD
// associated data.
func (b *Box) EncryptBound(keyVersion int, aad string, plaintext []byte) (string, error) {
	if b == nil {
		return "", ErrDecryptFailed
	}
	aead, ok := b.keys[keyVersion]
	if !ok {
		return "", ErrInvalidKeyVersion
	}
	fullAAD, err := canonicalAAD(keyVersion, aad)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, plaintext, fullAAD)
	return fmt.Sprintf("%s%d:%s", boundEnvelopePrefix, keyVersion, base64.StdEncoding.EncodeToString(sealed)), nil
}

// DecryptBound decrypts an EncryptBound ciphertext, verifying both the embedded
// key_version and the caller-supplied AAD.
func (b *Box) DecryptBound(aad, ciphertext string) ([]byte, error) {
	plain, _, err := b.DecryptBoundWithVersion(aad, ciphertext)
	return plain, err
}

// DecryptBoundWithVersion decrypts ciphertext and also returns the key_version
// encoded in the envelope.
func (b *Box) DecryptBoundWithVersion(aad, ciphertext string) ([]byte, int, error) {
	if b == nil {
		return nil, 0, ErrDecryptFailed
	}
	if !strings.HasPrefix(ciphertext, boundEnvelopePrefix) {
		return nil, 0, ErrDecryptFailed
	}
	rest := strings.TrimPrefix(ciphertext, boundEnvelopePrefix)
	verStr, b64, ok := strings.Cut(rest, ":")
	if !ok || verStr == "" || b64 == "" {
		return nil, 0, ErrDecryptFailed
	}
	keyVersion, err := strconv.Atoi(verStr)
	if err != nil || keyVersion < 1 {
		return nil, 0, ErrInvalidKeyVersion
	}
	aead, ok := b.keys[keyVersion]
	if !ok {
		return nil, 0, ErrInvalidKeyVersion
	}
	fullAAD, err := canonicalAAD(keyVersion, aad)
	if err != nil {
		return nil, 0, err
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(b64)
	if err != nil || len(raw) < aead.NonceSize()+aead.Overhead() {
		return nil, 0, ErrDecryptFailed
	}
	n := aead.NonceSize()
	plain, err := aead.Open(nil, raw[:n], raw[n:], fullAAD)
	if err != nil {
		return nil, 0, ErrDecryptFailed
	}
	return plain, keyVersion, nil
}
