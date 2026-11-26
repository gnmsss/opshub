package mariadbbackup

import (
	"crypto/sha256"
	"io"
)

const maxBinaryBytes = 128 << 20

// check hashes exactly the reopened descriptor from the metadata-only
// handle, not a second operation resolving the supplied filename.
func verifyBinary(r io.Reader, size int64, expected [sha256.Size]byte) bool {
	if size < 5 || size > maxBinaryBytes {
		return false
	}
	in := &io.LimitedReader{R: r, N: size + 1}
	sum := sha256.New()
	raw := io.TeeReader(in, sum)
	var magic [4]byte
	if _, err := io.ReadFull(raw, magic[:]); err != nil || magic != [4]byte{0x7f, 'E', 'L', 'F'} {
		return false
	}
	n, err := io.Copy(io.Discard, raw)
	return err == nil && n == size-4 && in.N == 1 && [sha256.Size]byte(sum.Sum(nil)) == expected
}
