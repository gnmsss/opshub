package main

import (
	"bytes"
	"runtime"
	"strings"
	"testing"
)

func TestManualMariaDBPreflightRedactedFailure(t *testing.T) {
	for _, args := range [][]string{nil, {"--profile", ""}, {"--profile", "sensitive-marker", "--profile", "duplicate"}} {
		var out bytes.Buffer
		const rejected = "{\"status\":\"local_profile_rejected\",\"database_connected\":false,\"archive_published\":false}\n"
		if code := mariaDBBackupPreflight(args, &out); code != 1 || out.String() != rejected {
			t.Fatal("ambiguous profile selection was not safely rejected")
		}
	}
	var out bytes.Buffer
	if code := mariaDBBackupPreflight([]string{"--profile", "relative-sensitive-marker"}, &out); code != 1 ||
		strings.Contains(out.String(), "sensitive-marker") {
		t.Fatal("invalid profile selection or private value exposed")
	}
	if runtime.GOOS != "linux" && !strings.Contains(out.String(), "\"unsupported_platform\"") {
		t.Fatal("opening local profile must be Linux-only")
	}
}
