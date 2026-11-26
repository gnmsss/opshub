package backup

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/database"
	"opshub/internal/server/store"
)

func TestMySQLRestoreLegacyPipelineExitDoesNotProveArchiveRead(t *testing.T) {
	tmp := t.TempDir()
	// This is not a SQL client: it discards all input and exits. A missing
	// synthetic archive must not look like proof of a completed restore.
	if err := os.WriteFile(filepath.Join(tmp, "mysql"), []byte("#!/bin/sh\n/bin/cat >/dev/null\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	d := database.Client{Inst: &store.DBInstance{Type: "mysql", Mode: "host", Host: "127.0.0.1", Port: 45678, Username: "fixture"}}
	script, err := d.RestoreScript()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", script)
	cmd.Env = append(d.ShellEnv(), "PATH="+tmp+":/usr/bin:/bin", "OPSHUB_DB=fixture", "OPSHUB_FILE="+filepath.Join(tmp, "absent.sql.gz"), "LC_ALL=C")
	var diagnostics bytes.Buffer
	cmd.Stderr = &diagnostics
	if err := cmd.Run(); err == nil || diagnostics.Len() == 0 {
		t.Fatal("CE-BUG-14 regression: missing/corrupt .sql.gz archive must fail non-zero with diagnostics instead of being hidden by downstream zero")
	}
	if MySQLRestoreObservation(nil) != MySQLRestoreExitReported {
		t.Fatal("zero was promoted beyond client exit evidence")
	}
}

func TestMySQLRestoreClientEvidence(t *testing.T) {
	extraAfterExit := artifactExecReply(0, "")
	extraAfterExit.frames = append(extraAfterExit.frames, extraAfterExit.frames[0])
	for _, tc := range []struct {
		name, want   string
		stream       agentv1.AgentControlService_ExecClient
		startErr     error
		cancelBefore bool
	}{
		{"zero, not restored", MySQLRestoreExitReported, artifactExecReply(0, "private synthetic output"), nil, false},
		{"nonzero can leave DDL", MySQLRestoreNonzero, artifactExecReply(1, "private synthetic output"), nil, false},
		{"success frame without clean trailer", MySQLRestoreUnknown, postgresPublicationFailedTrailer{artifactExecReply(0, "")}, nil, false},
		{"nonzero without clean trailer", MySQLRestoreUnknown, postgresPublicationFailedTrailer{artifactExecReply(1, "")}, nil, false},
		{"no terminal frame", MySQLRestoreUnknown, &artifactExecStream{}, nil, false},
		{"multiple terminal frames", MySQLRestoreUnknown, extraAfterExit, nil, false},
		{"RPC initiation ambiguous", MySQLRestoreUnknown, nil, errors.New("synthetic private RPC detail"), false},
		{"already canceled", MySQLRestoreNotDispatched, nil, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.cancelBefore {
				cancel()
			}
			called := 0
			const script = "fixed test script, not executed"
			env := []string{"OPSHUB_FILE=/synthetic"}
			err := runMySQLLegacyRestore(ctx, postgresPublicationFixture{exec: func(req *agentv1.ExecRequest) (agentv1.AgentControlService_ExecClient, error) {
				called++
				if !slices.Equal(req.GetArgv(), []string{"sh", "-c", script}) || !slices.Equal(req.GetEnv(), env) ||
					req.GetDir() != "/" || req.GetTimeoutSeconds() != 6*3600 || len(req.GetStdin()) != 0 {
					t.Fatal("legacy execution protocol changed")
				}
				return tc.stream, tc.startErr
			}}, script, env)
			if value := MySQLRestoreObservation(err); value != tc.want || called > 1 || tc.cancelBefore != (called == 0) {
				t.Fatalf("unexpected restore observation %s, requests=%d", value, called)
			}
			if err != nil && bytes.Contains([]byte(err.Error()), []byte("private")) {
				t.Fatal("sensitive synthetic detail survived")
			}
		})
	}
}
