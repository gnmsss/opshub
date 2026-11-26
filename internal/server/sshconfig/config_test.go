package sshconfig

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"golang.org/x/crypto/ssh"
	"strings"
	"testing"
)

func fixture(t *testing.T) (string, string) {
	t.Helper()
	_, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	signer, e := ssh.NewSignerFromKey(key)
	if e != nil {
		t.Fatal(e)
	}
	block, e := ssh.MarshalPrivateKey(key, "")
	if e != nil {
		t.Fatal(e)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), string(pem.EncodeToMemory(block))
}
func TestValidationAndExactPin(t *testing.T) {
	pin, key := fixture(t)
	other, _ := fixture(t)
	for _, kind := range []string{"password", "private_key"} {
		cred := "synthetic-password"
		if kind == "private_key" {
			cred = key
		}
		v, e := Validate("EXAMPLE.test", 22, "deploy", kind, pin, cred)
		if e != nil || v.Host != "example.test" {
			t.Fatal(v, e)
		}
		c, e := ClientConfig(v, cred)
		if e != nil {
			t.Fatal(e)
		}
		k, _ := parsePin(pin)
		bad, _ := parsePin(other)
		if c.HostKeyCallback("example.test", nil, k) != nil || c.HostKeyCallback("example.test", nil, bad) == nil {
			t.Fatal("pin mismatch")
		}
		if len(c.Auth) != 1 || len(c.HostKeyAlgorithms) != 1 || c.HostKeyAlgorithms[0] != ssh.KeyAlgoED25519 {
			t.Fatal("fallback enabled")
		}
		v.Fingerprint = "tampered"
		if _, e = ClientConfig(v, cred); e == nil {
			t.Fatal("tampered metadata")
		}
	}
}
func TestRejectUnsafeConfiguration(t *testing.T) {
	pin, key := fixture(t)
	for _, host := range []string{"https://host", "host/path", " host", "host\n", "fe80::1%en0", "[::1]", "-bad.example", "a..b", "01.2.3.4"} {
		if _, e := Validate(host, 22, "deploy", "password", pin, "pw"); e == nil {
			t.Fatal(host)
		}
	}
	for _, host := range []string{"127.0.0.1", "::1", "example.test"} {
		if _, e := Validate(host, 22, "deploy", "password", pin, "pw"); e != nil {
			t.Fatal(host, e)
		}
	}
	for _, p := range []string{pin + " comment", pin + "\n" + pin, "command=\"x\" " + pin, "@cert-authority " + pin} {
		if _, e := Validate("host", 22, "deploy", "password", p, "pw"); e == nil {
			t.Fatal("bad pin")
		}
	}
	for _, cred := range []string{"", strings.Repeat("x", 1025), "x\x00y", string([]byte{255})} {
		if _, e := Validate("host", 22, "deploy", "password", pin, cred); e == nil {
			t.Fatal("bad password")
		}
	}
	if _, e := Validate("host", 22, "-bad", "private_key", pin, key); e == nil {
		t.Fatal("bad user")
	}
	if _, e := Validate("host", 22, "deploy", "private_key", pin, "not-a-key"); e == nil {
		t.Fatal("bad key")
	}
}
