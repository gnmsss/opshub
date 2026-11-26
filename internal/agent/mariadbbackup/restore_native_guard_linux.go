package mariadbbackup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"runtime"
	"strings"
	"time"
)

type nativeRestoreLaunchPlan struct {
	path      string
	argv, env []string
	held      [3]*os.File
}

// Provide a launch plan, not a directly executable *exec.Cmd. The caller
// may inspect its fixed fields only during the callback; both held admission
// descriptors and sealed options are inaccessible after the owner closes them.
// The supported executable's same-session pin enforcement and option
// behavior must be qualified natively before a caller can wire this command.
func (s *restoreInput) withNativeRestoreLaunchPlan(ctx context.Context, password []byte, inspect func(nativeRestoreLaunchPlan)) bool {
	if inspect == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.policy
	if s.closed || s.attempted || p.version != 2 || s.client == nil || s.ca == nil || ctx.Err() != nil ||
		!time.Now().Before(s.pinnedUntil) || !strongRestoreSnapshotValid(s.snapshot, s.receipt.Bytes) ||
		!restoreClientQualified(p, runtime.GOOS, runtime.GOARCH) || s.receipt.Status != LocalPublished ||
		s.receipt.Version != pinnedReceiptVersion || s.receipt.Scope != p.sourceScope ||
		!safePassword(password) || p.serverHash == ([sha256.Size]byte{}) || !p.endpoint.Addr().IsLoopback() ||
		p.endpoint.Addr().String() != "127.0.0.1" || p.endpoint.Port() < 1024 || !dbName.MatchString(p.username) || !dbName.MatchString(p.database) {
		return false
	}
	opts := sealOptions(profile{endpoint: p.endpoint, username: p.username}, password)
	if opts == nil {
		return false
	}
	h := strings.ToUpper(hex.EncodeToString(p.serverHash[:]))
	pairs := make([]string, sha256.Size)
	for i := range pairs {
		pairs[i] = h[2*i : 2*i+2]
	}
	// FD 3 options, FD 4 exact admitted ELF, FD 5 admitted CA. No path,
	// credential, or external service options from the caller.
	defer opts.Close()
	args := []string{"mariadb", "--defaults-file=/proc/self/fd/3",
		"--batch", "--xml", "--unbuffered", "--binary-mode", "--sandbox", "--local-infile=0", "--skip-reconnect",
		"--ssl", "--ssl-verify-server-cert", "--ssl-ca=/proc/self/fd/5", "--ssl-fp=" + strings.Join(pairs, ":"), "--database=" + p.database}
	if ctx.Err() != nil || !time.Now().Before(s.pinnedUntil) {
		return false
	}
	inspect(nativeRestoreLaunchPlan{path: "/proc/self/fd/4", argv: args,
		env: []string{"LC_ALL=C", "HOME=/nonexistent"}, held: [3]*os.File{opts, s.client, s.ca}})
	return true
}
