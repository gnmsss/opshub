package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestComposeRuntimeCLIFailsWithoutExplicitReadPin(t *testing.T) {
	t.Setenv("OPSHUB_DOCKER_LOCAL_SOCKET", "")
	var out bytes.Buffer
	if code := composeRuntimeCheck(t.Context(), []string{"--binary-sha256", strings.Repeat("a", 64), "--daemon-id", "private-fixture-diagnostic"}, &out); code != 1 {
		t.Fatal("an unset/empty policy admitted the diagnostic")
	}
	if out.String() != "{\"status\":\"configuration_rejected\",\"compose_executed\":false,\"mutations_enabled_by_check\":false}\n" {
		t.Fatal("CLI failed to emit only generic status")
	}
}

func TestComposeRuntimeCLIRejectsUnknownExtendedMode(t *testing.T) {
	t.Setenv("OPSHUB_DOCKER_LOCAL_SOCKET", "")
	for _, arg := range []string{"--require-stable-peer", "--unknown-mode"} {
		var out bytes.Buffer
		if code := composeRuntimeCheck(t.Context(), []string{"--binary-sha256", strings.Repeat("a", 64), "--daemon-id", "fixture", arg}, &out); code != 1 || !strings.Contains(out.String(), "\"status\":\"configuration_rejected\"") {
			t.Fatal("bad or absent peer policy passed")
		}
	}
}
