//go:build !unix

package infra

// AvailableDiskBytes returns a conservative fallback on non-Unix platforms.
func AvailableDiskBytes(_ string) (uint64, error) {
	return 10 << 30, nil
}
