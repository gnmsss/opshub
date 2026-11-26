// Package sshconfig validates explicitly supplied credentials and pins. It
// never reads local keys, ssh-agent, known_hosts, or SSH configuration files.
package sshconfig

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"golang.org/x/crypto/ssh"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

var ErrInvalid = errors.New("invalid SSH configuration or credential")
var ErrHostKey = errors.New("SSH host key does not match the configured pin")
var username = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_.-]{0,63}$`)
var label = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

type Validated struct {
	Host          string `json:"host"`
	Port          int    `json:"port"`
	User          string `json:"user"`
	AuthType      string `json:"auth_type"`
	HostPublicKey string `json:"host_public_key"`
	Fingerprint   string `json:"fingerprint"`
}

func canonicalHost(host string) (string, bool) {
	if host == "" || strings.TrimSpace(host) != host || strings.ContainsAny(host, "%/:[]\\\x00\r\n\t ") { // IPv6 colons are handled separately below.
		if ip, e := netip.ParseAddr(host); e == nil && ip.Zone() == "" {
			return ip.String(), true
		}
		return "", false
	}
	if ip, e := netip.ParseAddr(host); e == nil {
		return ip.String(), true
	}
	host = strings.ToLower(host)
	if len(host) > 253 {
		return "", false
	}
	for _, p := range strings.Split(host, ".") {
		if !label.MatchString(p) {
			return "", false
		}
	}
	// Reject ambiguous dotted numeric spellings rather than treating them as DNS.
	if strings.Trim(host, "0123456789.") == "" {
		return "", false
	}
	return host, true
}
func parsePin(pin string) (ssh.PublicKey, error) {
	if len(pin) > 1024 || strings.ContainsAny(pin, "\r\n\t") {
		return nil, ErrInvalid
	}
	parts := strings.Split(pin, " ")
	if len(parts) != 2 || parts[0] != ssh.KeyAlgoED25519 || parts[1] == "" {
		return nil, ErrInvalid
	}
	k, comment, opts, rest, e := ssh.ParseAuthorizedKey([]byte(pin))
	if e != nil || comment != "" || len(opts) != 0 || len(bytes.TrimSpace(rest)) != 0 || k.Type() != ssh.KeyAlgoED25519 {
		return nil, ErrInvalid
	}
	if _, ok := k.(*ssh.Certificate); ok {
		return nil, ErrInvalid
	}
	return k, nil
}
func authMethod(kind, credential string) (ssh.AuthMethod, error) {
	if kind == "password" {
		if len(credential) < 1 || len(credential) > 1024 || !utf8.ValidString(credential) || strings.ContainsRune(credential, 0) {
			return nil, ErrInvalid
		}
		return ssh.Password(credential), nil
	}
	if kind != "private_key" || len(credential) == 0 || len(credential) > 16384 {
		return nil, ErrInvalid
	}
	raw, e := ssh.ParseRawPrivateKey([]byte(credential))
	if e != nil {
		return nil, ErrInvalid
	}
	switch raw.(type) {
	case ed25519.PrivateKey, *ed25519.PrivateKey:
	default:
		return nil, ErrInvalid
	}
	signer, e := ssh.NewSignerFromKey(raw)
	if e != nil || signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
		return nil, ErrInvalid
	}
	return ssh.PublicKeys(signer), nil
}

// ValidateTarget canonicalizes only the explicit target, login shape and
// Ed25519 pin. It neither asks for credentials nor opens any connection.
func ValidateTarget(host string, port int, user, authType, hostPublicKey string) (Validated, error) {
	hostPublicKey = strings.TrimSpace(hostPublicKey)
	h, ok := canonicalHost(host)
	if !ok || port < 1 || port > 65535 || !username.MatchString(user) || (authType != "password" && authType != "private_key") {
		return Validated{}, ErrInvalid
	}
	pin, e := parsePin(hostPublicKey)
	if e != nil {
		return Validated{}, ErrInvalid
	}
	return Validated{Host: h, Port: port, User: user, AuthType: authType, HostPublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pin))), Fingerprint: ssh.FingerprintSHA256(pin)}, nil
}

func ValidateCredential(authType, credential string) error {
	_, e := authMethod(authType, credential)
	return e
}

func Validate(host string, port int, user, authType, hostPublicKey, credential string) (Validated, error) {
	v, e := ValidateTarget(host, port, user, authType, hostPublicKey)
	if e != nil || ValidateCredential(authType, credential) != nil {
		return Validated{}, ErrInvalid
	}
	return v, nil
}
func ClientConfig(v Validated, credential string) (*ssh.ClientConfig, error) {
	checked, e := Validate(v.Host, v.Port, v.User, v.AuthType, v.HostPublicKey, credential)
	if e != nil || checked != v {
		return nil, ErrInvalid
	}
	pin, _ := parsePin(v.HostPublicKey)
	auth, e := authMethod(v.AuthType, credential)
	if e != nil {
		return nil, e
	}
	expected := append([]byte(nil), pin.Marshal()...)
	return &ssh.ClientConfig{User: v.User, Auth: []ssh.AuthMethod{auth}, Timeout: 10 * time.Second, HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
		if k == nil || k.Type() != ssh.KeyAlgoED25519 || !bytes.Equal(k.Marshal(), expected) {
			return ErrHostKey
		}
		return nil
	}}, nil
}
