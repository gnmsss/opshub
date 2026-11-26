package mariadbbackup

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestSystemdCredentialOnlyNamedUIDACL(t *testing.T) {
	base := []byte{2, 0, 0, 0}
	for _, n := range []struct {
		tag, perm uint16
		uid       uint32
	}{{1, 4, ^uint32(0)}, {2, 4, 1000}, {4, 0, ^uint32(0)}, {16, 4, ^uint32(0)}, {32, 0, ^uint32(0)}} {
		base = binary.LittleEndian.AppendUint16(base, n.tag)
		base = binary.LittleEndian.AppendUint16(base, n.perm)
		base = binary.LittleEndian.AppendUint32(base, n.uid)
	}
	if !serviceUIDACL(base, 1000, 4) || serviceUIDACL(base, 1001, 4) || serviceUIDACL(base, 0, 4) ||
		serviceUIDACL(base, 1000, 5) || serviceUIDACL(append(bytes.Clone(base), 0), 1000, 4) {
		t.Fatal("ACL did not isolate exact service uid, data type or length")
	}
	for _, i := range []int{5, 13, 22, 29, 38} {
		bad := bytes.Clone(base)
		bad[i] ^= 1
		if serviceUIDACL(bad, 1000, 4) {
			t.Fatal("extra/read-write/changed ACL entry accepted")
		}
	}
}

func TestSystemdCredentialDumpHandlersFailClosed(t *testing.T) {
	for _, s := range []string{"|/external-handler\n", "@collector.sock\n", ""} {
		if fileCorePattern([]byte(s)) {
			t.Fatal("unqualified external dump handler accepted")
		}
	}
	if !fileCorePattern([]byte("core.%p\n")) || fileCorePattern(make([]byte, 512)) {
		t.Fatal("ordinary bounded core pattern validation")
	}
}
