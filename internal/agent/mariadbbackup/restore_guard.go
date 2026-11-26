package mariadbbackup

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"regexp"
)

var restoreGuardNonce = regexp.MustCompile("^[a-f0-9]{32}$")

// The same already authenticated client's live synchronous stream must
// implement this. Cancellation must unblock both methods in that adapter;
// no native adapter is enabled. This observation is necessary, not proof of
// independent pin authentication, complete metadata visibility or exclusivity.
type restoreGuardSession interface {
	WriteInput(context.Context, []byte) (int, error)
	// ReadGuardFrame must prove completion of exactly this statement,
	// not report a pipe line before trailing output has been settled.
	ReadGuardFrame(context.Context, int) ([]byte, error)
}

type guardedRestoreInput struct {
	ctx     context.Context
	session restoreGuardSession
}

func (g guardedRestoreInput) Write(p []byte) (int, error) {
	if err := g.ctx.Err(); err != nil {
		return 0, err
	}
	return g.session.WriteInput(g.ctx, p)
}

type restoreGuardOutcome uint8

const (
	restoreGuardDenied restoreGuardOutcome = iota
	restoreGuardDispatchProtected
	restoreGuardWriteUnknown
	restoreGuardInputSentUnverified
)

// This emits the sole read-only query before exposing any prepared bytes.
// Guard success only allows a stream transfer, not a DB completion receipt.
// The caller must already own durable dispatch intent and separately prove
// the one-client pin, scope, empty-instance/sole-writer and no-reconnect rules.
func handoffAfterRestoreGuard(ctx context.Context, session restoreGuardSession, staged io.Reader, size int64, db, user, nonce string) restoreGuardOutcome {
	if ctx.Err() != nil || session == nil || staged == nil || size < 1 || size > maxDumpBytes ||
		!dbName.MatchString(db) || !dbName.MatchString(user) || !restoreGuardNonce.MatchString(nonce) {
		return restoreGuardDenied
	}
	query := []byte(restoreGuardStatement(db, user, nonce) + ";\n")
	pipe := guardedRestoreInput{ctx, session}
	if n, err := pipe.Write(query); err != nil || n != len(query) {
		return restoreGuardDenied
	}
	frame, err := session.ReadGuardFrame(ctx, 64)
	if err != nil || !bytes.Equal(frame, []byte(nonce+"\n")) || ctx.Err() != nil {
		return restoreGuardDenied
	}
	n, err := io.Copy(pipe, io.LimitReader(cancellableReader{ctx, staged}, size))
	if err != nil || n != size || ctx.Err() != nil {
		return restoreGuardWriteUnknown
	}
	return restoreGuardInputSentUnverified
}

func restoreGuardStatement(db, user, nonce string) string {
	// Names and nonce are restricted ASCII grammar: no quoting metacharacters.
	const format = "SELECT CASE WHEN BINARY DATABASE() = '%[1]s' AND BINARY SUBSTRING_INDEX(CURRENT_USER(),'@',1) = '%[2]s' " +
		"AND EXISTS (SELECT 1 FROM information_schema.SESSION_STATUS WHERE VARIABLE_NAME='SSL_CIPHER' AND VARIABLE_VALUE <> '') " +
		"AND NOT EXISTS (SELECT 1 FROM information_schema.TABLES WHERE BINARY TABLE_SCHEMA = '%[1]s') " +
		"AND NOT EXISTS (SELECT 1 FROM information_schema.ROUTINES WHERE BINARY ROUTINE_SCHEMA = '%[1]s') " +
		"AND NOT EXISTS (SELECT 1 FROM information_schema.TRIGGERS WHERE BINARY TRIGGER_SCHEMA = '%[1]s') " +
		"AND NOT EXISTS (SELECT 1 FROM information_schema.EVENTS WHERE BINARY EVENT_SCHEMA = '%[1]s') " +
		"THEN '%[3]s' ELSE 'denied' END AS opshub_probe"
	return fmt.Sprintf(format, db, user, nonce)
}
