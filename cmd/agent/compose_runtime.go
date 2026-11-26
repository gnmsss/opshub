package main

import (
	"context"
	"encoding/json"
	"io"
	"os"

	"opshub/internal/agent/control"
)

func composeRuntimeCheck(ctx context.Context, args []string, out io.Writer) int {
	result := struct {
		Status           control.ComposeRuntimeStatus `json:"status"`
		ComposeExecuted  bool                         `json:"compose_executed"`
		MutationsEnabled bool                         `json:"mutations_enabled_by_check"`
	}{Status: control.ComposeRuntimeInputRejected}
	stable := len(args) == 5 && args[4] == "--require-stable-peer"
	if (len(args) == 4 || stable) && args[0] == "--binary-sha256" && args[2] == "--daemon-id" {
		result.Status = control.CheckComposeRuntime(ctx, os.LookupEnv, args[1], args[3], stable)
	}
	if json.NewEncoder(out).Encode(result) != nil || result.Status != control.ComposeRuntimeObserved && result.Status != control.ComposeRuntimeStablePeerObserved {
		return 1
	}
	return 0
}
