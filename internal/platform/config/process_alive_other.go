//go:build !unix

package config

func isProcessAlive(pid int) bool {
	return pid > 0
}
