package backup

import (
	"context"
	"errors"
	"io"
	"time"

	agentv1 "opshub/gen/opshub/agent/v1"
)

const (
	MySQLRestoreNotDispatched = "not_dispatched"
	MySQLRestoreExitReported  = "command_exit_zero_unverified"
	MySQLRestoreNonzero       = "command_nonzero_partial_possible"
	MySQLRestoreUnknown       = "unknown"
)

var errRestoreMySQLNonzero = errors.New("MySQL-family restore reported a nonzero status; partial writes possible")
var errRestoreMySQLUnknown = errors.New("MySQL-family restore outcome is unknown; partial writes possible")
var errRestoreMySQLNotDispatched = errors.New("MySQL-family restore was not dispatched")

// MySQLRestoreObservation is for legacy backup-record restores only. The
// outer shell's exit code is not evidence of client startup or a successful
// upstream archive read, complete restore, or rollback.
func MySQLRestoreObservation(err error) string {
	switch {
	case err == nil:
		return MySQLRestoreExitReported
	case errors.Is(err, errRestoreMySQLNonzero):
		return MySQLRestoreNonzero
	case errors.Is(err, errRestoreMySQLUnknown):
		return MySQLRestoreUnknown
	default:
		// Restore calls this sender only at its final operation boundary.
		// All earlier failures are before DB-client dispatch.
		return MySQLRestoreNotDispatched
	}
}

// Same command, flags and environment as the legacy Restore path. Never
// expose/retain stdout or stderr (which can contain database data). Once an
// RPC has been attempted, only one explicit exit and clean EOF constitute an
// observed exit; transport loss cannot establish non-execution or rollback.
func runMySQLLegacyRestore(ctx context.Context, ctrl agentv1.AgentControlServiceClient, script string, env []string) error {
	if ctx.Err() != nil {
		return errRestoreMySQLNotDispatched
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Hour)
	defer cancel()
	stream, err := ctrl.Exec(ctx, &agentv1.ExecRequest{Argv: []string{"sh", "-c", script}, Env: env, Dir: "/", TimeoutSeconds: 6 * 3600})
	if err != nil || stream == nil {
		return errRestoreMySQLUnknown
	}
	var exit int32
	seenExit := false
	for {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) && seenExit && ctx.Err() == nil {
			if exit != 0 {
				return errRestoreMySQLNonzero
			}
			return nil
		}
		if err != nil || msg == nil || seenExit {
			return errRestoreMySQLUnknown
		}
		switch p := msg.GetPayload().(type) {
		case *agentv1.ExecResponse_Stdout, *agentv1.ExecResponse_Stderr:
		case *agentv1.ExecResponse_ExitCode:
			exit, seenExit = p.ExitCode, true
		default:
			return errRestoreMySQLUnknown
		}
	}
}
