package secret

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
)

const boundPrefix = "enc:bound:v1:"

var ErrBound = errors.New("bound secret unavailable or authentication failed")
var bindingPurpose = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
var bindingServer = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

type Binding struct {
	Purpose  string `json:"purpose"`
	ServerID string `json:"server_id"`
	Revision int64  `json:"revision"`
}

func bindingAAD(v Binding) ([]byte, error) {
	if !bindingPurpose.MatchString(v.Purpose) || !bindingServer.MatchString(v.ServerID) || v.Revision < 1 || v.Revision > 9007199254740991 {
		return nil, ErrBound
	}
	b, e := json.Marshal(v)
	return append([]byte("opshub/bound-secret/v1\x00"), b...), e
}
func (b *Box) EncryptBound(v Binding, plaintext []byte) (string, error) {
	aad, e := bindingAAD(v)
	if e != nil || b == nil || b.aead == nil || len(plaintext) > 16384 {
		return "", ErrBound
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, e = io.ReadFull(rand.Reader, nonce); e != nil {
		return "", ErrBound
	}
	wire := b.aead.Seal(nonce, nonce, plaintext, aad)
	return boundPrefix + base64.StdEncoding.EncodeToString(wire), nil
}
func (b *Box) DecryptBound(v Binding, ciphertext string) ([]byte, error) {
	aad, e := bindingAAD(v)
	if e != nil || b == nil || b.aead == nil || !strings.HasPrefix(ciphertext, boundPrefix) || len(ciphertext) > 22000 {
		return nil, ErrBound
	}
	raw, e := base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(ciphertext, boundPrefix))
	if e != nil || len(raw) < b.aead.NonceSize()+b.aead.Overhead() || len(raw) > 16384+b.aead.NonceSize()+b.aead.Overhead() {
		return nil, ErrBound
	}
	n := b.aead.NonceSize()
	plain, e := b.aead.Open(nil, raw[:n], raw[n:], aad)
	if e != nil {
		return nil, ErrBound
	}
	return plain, nil
}
