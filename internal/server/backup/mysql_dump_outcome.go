package backup

import (
	"context"
	"errors"
	"io"
	"strings"
	"time"

	agentv1 "opshub/gen/opshub/agent/v1"
)

const (
	maxMySQLExecReceipt     = 64
	maxMySQLExecDiagnostics = 4096 // legacy script itself caps the dump diagnostic at 2000 bytes
)

var (
	errMySQLDumpUnconfirmed = errors.New("MySQL / MariaDB 转储回执未确认，未发布备份")
	errMySQLDumpFailed      = errors.New("MySQL / MariaDB 转储命令失败，未发布备份")
)

type mysqlExecReceipt struct {
	stdout      string
	diagnostics bool
	exit        int32
}

// Observe one complete MySQL-family backup Exec result. A terminal payload
// is not the gRPC status; only clean completion can confirm its observation.
// Bounded stdout belongs to the caller's command-specific receipt grammar.
func observeMySQLExec(ctx context.Context, ctrl agentv1.AgentControlServiceClient, script string, env []string, timeout time.Duration) (mysqlExecReceipt, bool) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if ctx.Err() != nil {
		return mysqlExecReceipt{}, false
	}
	stream, err := ctrl.Exec(ctx, &agentv1.ExecRequest{
		Argv: []string{"sh", "-c", script}, Env: env, Dir: "/", TimeoutSeconds: uint32(timeout / time.Second),
	})
	if err != nil || stream == nil {
		return mysqlExecReceipt{}, false
	}

	var receipt [maxMySQLExecReceipt]byte
	n, diagnostics := 0, 0
	var exit int32
	terminal := false
	for {
		frame, err := stream.Recv()
		if err == io.EOF && frame == nil && terminal && ctx.Err() == nil {
			break
		}
		if err != nil || frame == nil || terminal {
			return mysqlExecReceipt{}, false
		}
		switch p := frame.GetPayload().(type) {
		case *agentv1.ExecResponse_Stdout:
			if len(p.Stdout) < 1 || len(p.Stdout) > len(receipt)-n {
				return mysqlExecReceipt{}, false
			}
			n += copy(receipt[n:], p.Stdout)
		case *agentv1.ExecResponse_Stderr:
			// Diagnostics can contain credentials or database names.
			// Count only; do not retain their contents or return them.
			if len(p.Stderr) < 1 || len(p.Stderr) > maxMySQLExecDiagnostics-diagnostics {
				return mysqlExecReceipt{}, false
			}
			diagnostics += len(p.Stderr)
		case *agentv1.ExecResponse_ExitCode:
			exit, terminal = p.ExitCode, true
		default:
			return mysqlExecReceipt{}, false
		}
	}
	return mysqlExecReceipt{stdout: string(receipt[:n]), diagnostics: diagnostics != 0, exit: exit}, true
}

// Accept size only from one complete Exec stream. The legacy script
// preserves dump and gzip exit status and then emits wc -c; this receipt
// never proves the identity, SHA-256, or validity of those bytes.
func runMySQLDump(ctx context.Context, ctrl agentv1.AgentControlServiceClient, script string, env []string) (int64, error) {
	receipt, ok := observeMySQLExec(ctx, ctrl, script, env, 6*time.Hour)
	if !ok {
		return 0, errMySQLDumpUnconfirmed
	}
	if receipt.exit != 0 {
		return 0, errMySQLDumpFailed
	}
	line, ok := strings.CutSuffix(receipt.stdout, "\n")
	// wc variants may pad the positive count with spaces.
	line = strings.TrimLeft(line, " \t")
	if !ok || receipt.diagnostics || line == "" || strings.IndexFunc(line, func(r rune) bool {
		return r < '0' || r > '9'
	}) >= 0 {
		return 0, errMySQLDumpUnconfirmed
	}
	size, err := backupDumpSize([]byte(line))
	if err != nil {
		return 0, errMySQLDumpUnconfirmed
	}
	return size, nil
}
