package mariadbbackup

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"strconv"
	"strings"
)

const maxNativeGuardStatement = 2048

// Matches the staged fixed MariaDB 11.8.6 XML output format. The distinct
// fence statement is sent only after a complete first result; anything still
// in stdout before the fence cannot pass its independently chosen nonce.
const nativeGuardXMLHead = "<?xml version=\"1.0\"?>\n\n<resultset statement=\""
const nativeGuardXMLRow = "\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">\n  <row>\n\t<field name=\"opshub_probe\">"
const nativeGuardXMLID = "</field>\n\t<field name=\"opshub_connection\">"
const nativeGuardXMLTail = "</field>\n  </row>\n</resultset>\n"

var nativeGuardEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\"", "&quot;")

func readExactNativeGuard(r *bufio.Reader, want string) bool {
	got := make([]byte, len(want))
	_, err := io.ReadFull(r, got)
	return err == nil && bytes.Equal(got, []byte(want))
}

func readNativeGuardFrame(r *bufio.Reader, statement, nonce string) (uint64, bool) {
	if len(statement) == 0 || len(statement) > maxNativeGuardStatement || !restoreGuardNonce.MatchString(nonce) {
		return 0, false
	}
	if !readExactNativeGuard(r, nativeGuardXMLHead+nativeGuardEscaper.Replace(statement)+nativeGuardXMLRow+nonce+nativeGuardXMLID) {
		return 0, false
	}
	var digits [20]byte
	n := 0
	for {
		ch, err := r.ReadByte()
		if err != nil {
			return 0, false
		}
		if ch == '<' {
			break
		}
		if ch < '0' || ch > '9' || n == len(digits) {
			return 0, false
		}
		digits[n] = ch
		n++
	}
	id, err := strconv.ParseUint(string(digits[:n]), 10, 64)
	if err != nil || id == 0 || digits[0] == '0' || !readExactNativeGuard(r, nativeGuardXMLTail[1:]) {
		return 0, false
	}
	return id, true
}

// fixedNativeRestoreGuard is read-only. It has no archive argument and
// cannot forward body bytes. Pipe owner must close/kill/reap on context
// cancellation or qualification failure; a native adapter is not enabled.
// The connection ID is evidence of continuity, not a certificate hash,
// empty-instance exclusivity, or proof that a mutation succeeded.
func fixedNativeRestoreGuard(ctx context.Context, out io.Writer, in *bufio.Reader, db, user, nonce, fence string) bool {
	if ctx.Err() != nil || out == nil || in == nil || !dbName.MatchString(db) || !dbName.MatchString(user) ||
		!restoreGuardNonce.MatchString(nonce) || !restoreGuardNonce.MatchString(fence) || nonce == fence {
		return false
	}
	guard := nativeRestoreGuardStatement(db, user, nonce)
	write := func(q string) bool {
		if ctx.Err() != nil {
			return false
		}
		n, err := io.WriteString(out, q+";\n")
		return err == nil && n == len(q)+2
	}
	if !write(guard) {
		return false
	}
	first, ok := readNativeGuardFrame(in, guard, nonce)
	if !ok || ctx.Err() != nil {
		return false
	}
	second := "SELECT '" + fence + "' AS opshub_probe, CONNECTION_ID() AS opshub_connection"
	if !write(second) {
		return false
	}
	next, ok := readNativeGuardFrame(in, second, fence)
	return ok && first == next && ctx.Err() == nil
}

// Qualify only the two fixed reads. On failure/cancellation close both
// endpoints so a stalled process cannot stall this preflight. The returned
// reader is the same buffered stream, for a future owner; no archive
// transfer is implemented here.
func qualifyNativeRestorePipes(ctx context.Context, stdin io.WriteCloser, stdout io.ReadCloser, db, user, nonce, fence string) (*bufio.Reader, bool) {
	if stdin == nil || stdout == nil {
		return nil, false
	}
	closeBoth := func() { _ = stdin.Close(); _ = stdout.Close() }
	stop := context.AfterFunc(ctx, closeBoth)
	in := bufio.NewReaderSize(stdout, 512)
	ok := fixedNativeRestoreGuard(ctx, stdin, in, db, user, nonce, fence)
	if !stop() || !ok || ctx.Err() != nil {
		closeBoth()
		return nil, false
	}
	return in, true
}

func nativeRestoreGuardStatement(db, user, nonce string) string {
	return restoreGuardStatement(db, user, nonce) + ", CONNECTION_ID() AS opshub_connection"
}
