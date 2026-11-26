package main

import (
	"bytes"
	"runtime"
	"testing"
)

func TestManualMariaDBBackupEntryFailClosed(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"--profile", "/synthetic/test", "--password-fd", "4"},
		{"--profile", "/synthetic/test", "--password-fd", "3", "--database", "untrusted"},
	} {
		var out bytes.Buffer
		if mariaDBBackup(t.Context(), args, &out) != 1 || out.String() != "{\"status\":\"local_profile_rejected\"}\n" {
			t.Fatal("invalid manual entry not refused or not redacted")
		}
	}
	if runtime.GOOS != "linux" {
		var out bytes.Buffer
		if mariaDBBackup(t.Context(), []string{"--profile", "/synthetic/test", "--password-fd", "3"}, &out) != 1 ||
			out.String() != "{\"status\":\"unsupported_platform\"}\n" {
			t.Fatal("non-Linux platform must not attempt external backup")
		}
	}
}
