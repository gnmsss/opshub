package secret

import (
	"bytes"
	"testing"
)

func TestBoundSecretsRejectRebindingAndLegacy(t *testing.T) {
	box, e := New(bytes.Repeat([]byte{9}, 32))
	if e != nil {
		t.Fatal(e)
	}
	v := Binding{Purpose: "ssh.credential", ServerID: "server_one", Revision: 1}
	wire, e := box.EncryptBound(v, []byte("synthetic secret"))
	if e != nil {
		t.Fatal(e)
	}
	p, e := box.DecryptBound(v, wire)
	if e != nil || string(p) != "synthetic secret" {
		t.Fatal(e)
	}
	clear(p)
	for _, bad := range []Binding{{"other", v.ServerID, 1}, {v.Purpose, "server_two", 1}, {v.Purpose, v.ServerID, 2}, {v.Purpose, v.ServerID, 0}} {
		if _, e = box.DecryptBound(bad, wire); e == nil {
			t.Fatal("rebound")
		}
	}
	if _, e = box.Decrypt(wire); e == nil {
		t.Fatal("legacy accepted bound")
	}
	if _, e = box.DecryptBound(v, box.Encrypt("legacy")); e == nil {
		t.Fatal("bound accepted legacy")
	}
	newBinding := v
	newBinding.Revision++
	rewrapped, e := box.EncryptBound(newBinding, []byte("synthetic secret"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = box.DecryptBound(newBinding, rewrapped); e != nil {
		t.Fatal(e)
	}
	if _, e = box.DecryptBound(v, rewrapped); e == nil {
		t.Fatal("old revision accepted")
	}
}
