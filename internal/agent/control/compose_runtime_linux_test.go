package control

import (
	"crypto/sha256"
	"encoding/binary"
	"io"
	"os"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

func TestComposeRuntimeChecksExpectedBytesAndNativeStaticELF(t *testing.T) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skip("supported runtime architectures are amd64 and arm64")
	}
	for name, pt := range map[string]uint32{"load": 1, "interp": 3, "dynamic": 2} {
		t.Run(name, func(t *testing.T) {
			// Inert minimal ELF metadata. Never mappable/run; this exercises only the file classifier.
			raw := make([]byte, 121)
			copy(raw, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
			binary.LittleEndian.PutUint16(raw[16:], 2)
			machine := uint16(62)
			if runtime.GOARCH == "arm64" {
				machine = 183
			}
			binary.LittleEndian.PutUint16(raw[18:], machine)
			binary.LittleEndian.PutUint32(raw[20:], 1)
			binary.LittleEndian.PutUint64(raw[24:], 0x400000)
			binary.LittleEndian.PutUint64(raw[32:], 64)
			binary.LittleEndian.PutUint16(raw[52:], 64)
			binary.LittleEndian.PutUint16(raw[54:], 56)
			binary.LittleEndian.PutUint16(raw[56:], 1)
			binary.LittleEndian.PutUint32(raw[64:], pt)
			binary.LittleEndian.PutUint32(raw[68:], 5)
			binary.LittleEndian.PutUint64(raw[72:], 120)
			binary.LittleEndian.PutUint64(raw[80:], 0x400000)
			binary.LittleEndian.PutUint64(raw[96:], 1)
			binary.LittleEndian.PutUint64(raw[104:], 1)
			f, err := os.CreateTemp(t.TempDir(), "header.")
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if _, err = f.Write(raw); err != nil {
				t.Fatal(err)
			}
			if _, err = f.Seek(0, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			var st unix.Stat_t
			if unix.Fstat(int(f.Fd()), &st) != nil {
				t.Fatal("fixture stat")
			}
			if got := checkedComposeBinary(t.Context(), f, st, sha256.Sum256(raw)); got != (pt == 1) {
				t.Fatal("ELF runtime type result mismatch")
			}
			if _, err = f.Seek(0, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			if checkedComposeBinary(t.Context(), f, st, sha256.Sum256([]byte("other"))) {
				t.Fatal("wrong binary digest accepted")
			}
		})
	}
}
