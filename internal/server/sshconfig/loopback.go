package sshconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	LoopbackTimeout     = 5 * time.Second
	LoopbackMaxKeyBytes = 16 << 10
)

type LoopbackStatus string

const (
	LoopbackAuthenticatedClosed     LoopbackStatus = "authenticated_then_closed"
	LoopbackInvalidInput            LoopbackStatus = "invalid_input"
	LoopbackConnectionFailed        LoopbackStatus = "connection_failed"
	LoopbackPinMismatch             LoopbackStatus = "pin_mismatch"
	LoopbackHandshakeFailed         LoopbackStatus = "handshake_failed"
	LoopbackAuthenticationFailed    LoopbackStatus = "authentication_or_protocol_failed"
	LoopbackAuthenticationNotProven LoopbackStatus = "authentication_not_proven"
	LoopbackCanceled                LoopbackStatus = "canceled"
	LoopbackDeadlineExceeded        LoopbackStatus = "deadline_exceeded"
	LoopbackClosureUnknown          LoopbackStatus = "closure_unknown"
)

type LoopbackTarget struct {
	Port                int
	User, HostKeySHA256 string
}

var (
	loopbackUserPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)
	errLoopbackPin      = errors.New("host key pin mismatch")
)

func (target LoopbackTarget) Valid() bool {
	if target.Port < 1 || target.Port > 65535 || !loopbackUserPattern.MatchString(target.User) {
		return false
	}
	_, ok := parseLoopbackPin(target.HostKeySHA256)
	return ok
}

func loopbackContextStatus(ctx context.Context) LoopbackStatus {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return LoopbackDeadlineExceeded
	}
	if ctx.Err() != nil {
		return LoopbackCanceled
	}
	if d, ok := ctx.Deadline(); ok && !time.Now().Before(d) {
		return LoopbackDeadlineExceeded
	}
	return ""
}

func loopbackErrorTimeout(e error) bool {
	var n net.Error
	return errors.As(e, &n) && n.Timeout()
}

// CheckLoopback performs a one-shot authenticated SSH close on one explicitly
// selected 127.0.0.1 port without opening any channels or sessions.
func CheckLoopback(ctx context.Context, target LoopbackTarget, key []byte) LoopbackStatus {
	if ctx == nil || !target.Valid() {
		return LoopbackInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, LoopbackTimeout)
	defer cancel()
	if s := loopbackContextStatus(ctx); s != "" {
		return s
	}
	pin, ok := parseLoopbackPin(target.HostKeySHA256)
	if !ok {
		return LoopbackInvalidInput
	}
	signer, private, ok := parseLoopbackKey(key)
	if !ok {
		return LoopbackInvalidInput
	}
	defer clear(private)
	if s := loopbackContextStatus(ctx); s != "" {
		return s
	}
	endpoint := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(target.Port)).String()
	stream, e := (&net.Dialer{}).DialContext(ctx, "tcp4", endpoint)
	if e != nil {
		if s := loopbackContextStatus(ctx); s != "" {
			return s
		}
		if loopbackErrorTimeout(e) {
			return LoopbackDeadlineExceeded
		}
		return LoopbackConnectionFailed
	}
	return verifyLoopbackConnected(ctx, stream, endpoint, target.User, pin, signer)
}

type loopbackOnceStream struct {
	net.Conn
	once sync.Once
	err  error
}

func (c *loopbackOnceStream) Close() error {
	c.once.Do(func() { c.err = c.Conn.Close() })
	return c.err
}

type loopbackProofSigner struct {
	base   ssh.AlgorithmSigner
	pinned *atomic.Bool
	signed atomic.Bool
}

func (s *loopbackProofSigner) PublicKey() ssh.PublicKey { return s.base.PublicKey() }
func (s *loopbackProofSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	return s.SignWithAlgorithm(r, data, ssh.KeyAlgoED25519)
}
func (s *loopbackProofSigner) SignWithAlgorithm(r io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	if !s.pinned.Load() || algorithm != "" && algorithm != ssh.KeyAlgoED25519 {
		return nil, errLoopbackPin
	}
	signature, e := s.base.SignWithAlgorithm(r, data, ssh.KeyAlgoED25519)
	if e == nil && signature != nil && signature.Format == ssh.KeyAlgoED25519 {
		s.signed.Store(true)
	}
	return signature, e
}

func verifyLoopbackConnected(ctx context.Context, stream net.Conn, endpoint, user string, pin [sha256.Size]byte, signer ssh.AlgorithmSigner) (status LoopbackStatus) {
	owned := &loopbackOnceStream{Conn: stream}
	defer func() {
		if owned.Close() != nil {
			status = LoopbackClosureUnknown
		} else if s := loopbackContextStatus(ctx); s != "" && status != LoopbackClosureUnknown {
			status = s
		}
	}()
	if s := loopbackContextStatus(ctx); s != "" {
		return s
	}
	deadline, has := ctx.Deadline()
	if !has || owned.SetDeadline(deadline) != nil {
		return LoopbackHandshakeFailed
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-ctx.Done():
			_ = owned.Close()
		case <-stop:
		}
	}()
	defer func() { close(stop); <-done }()
	var pinned atomic.Bool
	proof := &loopbackProofSigner{base: signer, pinned: &pinned}
	cfg := &ssh.ClientConfig{
		User:              user,
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			digest := sha256.Sum256(key.Marshal())
			if key.Type() != ssh.KeyAlgoED25519 || subtle.ConstantTimeCompare(digest[:], pin[:]) != 1 {
				return errLoopbackPin
			}
			pinned.Store(true)
			return nil
		},
		Auth: []ssh.AuthMethod{ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
			if !pinned.Load() {
				return nil, errLoopbackPin
			}
			return []ssh.Signer{proof}, nil
		})},
	}
	conn, channels, requests, e := ssh.NewClientConn(owned, endpoint, cfg)
	if e != nil || conn == nil {
		if s := loopbackContextStatus(ctx); s != "" {
			return s
		}
		if loopbackErrorTimeout(e) {
			return LoopbackDeadlineExceeded
		}
		if errors.Is(e, errLoopbackPin) {
			return LoopbackPinMismatch
		}
		if pinned.Load() {
			return LoopbackAuthenticationFailed
		}
		return LoopbackHandshakeFailed
	}
	if owned.Close() != nil {
		return LoopbackClosureUnknown
	}
	if !discardLoopbackMux(ctx, channels, requests) {
		return LoopbackClosureUnknown
	}
	if s := loopbackContextStatus(ctx); s != "" {
		return s
	}
	if !pinned.Load() || !proof.signed.Load() {
		return LoopbackAuthenticationNotProven
	}
	return LoopbackAuthenticatedClosed
}

func discardLoopbackMux(ctx context.Context, channels <-chan ssh.NewChannel, requests <-chan *ssh.Request) bool {
	for channels != nil || requests != nil {
		select {
		case _, ok := <-channels:
			if !ok {
				channels = nil
			}
		case _, ok := <-requests:
			if !ok {
				requests = nil
			}
		case <-ctx.Done():
			return false
		}
	}
	return true
}

func parseLoopbackPin(value string) ([sha256.Size]byte, bool) {
	var hash [sha256.Size]byte
	const prefix = "SHA256:"
	if len(value) != len(prefix)+43 || !strings.HasPrefix(value, prefix) {
		return hash, false
	}
	n, e := base64.RawStdEncoding.Strict().Decode(hash[:], []byte(value[len(prefix):]))
	return hash, e == nil && n == len(hash) && base64.RawStdEncoding.EncodeToString(hash[:]) == value[len(prefix):]
}

const (
	loopbackOpenSSHMagic = "openssh-key-v1\x00"
	loopbackPEMBegin     = "-----BEGIN OPENSSH PRIVATE KEY-----"
	loopbackPEMEnd       = "-----END OPENSSH PRIVATE KEY-----"
)

func parseLoopbackKey(raw []byte) (ssh.AlgorithmSigner, ed25519.PrivateKey, bool) {
	if len(raw) == 0 || len(raw) > LoopbackMaxKeyBytes {
		return nil, nil, false
	}
	raw = bytes.TrimSpace(raw)
	if (!bytes.HasPrefix(raw, []byte(loopbackPEMBegin+"\n")) && !bytes.HasPrefix(raw, []byte(loopbackPEMBegin+"\r\n"))) ||
		!bytes.HasSuffix(raw, []byte("\n"+loopbackPEMEnd)) ||
		bytes.Count(raw, []byte("-----BEGIN ")) != 1 || bytes.Count(raw, []byte("-----END ")) != 1 {
		return nil, nil, false
	}
	b, rest := pem.Decode(raw)
	if b == nil {
		return nil, nil, false
	}
	defer clear(b.Bytes)
	if b.Type != "OPENSSH PRIVATE KEY" || len(rest) != 0 || len(b.Headers) != 0 ||
		!bytes.HasPrefix(b.Bytes, []byte(loopbackOpenSSHMagic)) {
		return nil, nil, false
	}
	var outer struct {
		Cipher, KDF     string
		Options         []byte
		Count           uint32
		Public, Private []byte
	}
	var body struct {
		Public, Private []byte
		Comment         string
		Pad             []byte `ssh:"rest"`
	}
	var inner struct {
		Check1, Check2 uint32
		Type           string
		Rest           []byte `ssh:"rest"`
	}
	if ssh.Unmarshal(b.Bytes[len(loopbackOpenSSHMagic):], &outer) != nil || outer.Cipher != "none" || outer.KDF != "none" || len(outer.Options) != 0 || outer.Count != 1 ||
		ssh.Unmarshal(outer.Private, &inner) != nil || inner.Check1 != inner.Check2 || inner.Type != ssh.KeyAlgoED25519 ||
		ssh.Unmarshal(inner.Rest, &body) != nil || len(body.Public) != ed25519.PublicKeySize || len(body.Private) != ed25519.PrivateKeySize ||
		!bytes.Equal(body.Public, body.Private[ed25519.SeedSize:]) {
		return nil, nil, false
	}
	material, e := ssh.ParseRawPrivateKey(raw)
	if e != nil {
		return nil, nil, false
	}
	k, ok := material.(*ed25519.PrivateKey)
	if !ok || k == nil {
		return nil, nil, false
	}
	priv := *k
	derived := ed25519.NewKeyFromSeed(priv.Seed())
	defer clear(derived)
	if !bytes.Equal(priv, derived) {
		clear(priv)
		return nil, nil, false
	}
	base, e := ssh.NewSignerFromKey(priv)
	if e != nil {
		clear(priv)
		return nil, nil, false
	}
	signer, ok := base.(ssh.AlgorithmSigner)
	if !ok || base.PublicKey().Type() != ssh.KeyAlgoED25519 || !bytes.Equal(outer.Public, base.PublicKey().Marshal()) {
		clear(priv)
		return nil, nil, false
	}
	return signer, priv, true
}
