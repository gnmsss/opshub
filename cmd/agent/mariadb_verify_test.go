package main

import (
	"bytes"
	"runtime"
	"testing"
)

func TestManualMariaDBVerifyCLIExplicitAndRedacted(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"--profile", "/synthetic/profile", "--sha256", "owner-only-context"},
		{"--profile", "/synthetic/profile", "--receipt", "/synthetic/receipt", "--import"},
	} {
		var out bytes.Buffer
		if mariaDBVerify(t.Context(), args, &out) != 1 || out.String() != "{\"status\":\"local_trusted_receipt_rejected\",\"restore_executed\":false}\n" {
			t.Fatal("invalid verification entry not refused or not redacted")
		}
	}
	if runtime.GOOS != "linux" {
		var out bytes.Buffer
		if mariaDBVerify(t.Context(), []string{"--profile", "/synthetic/profile", "--receipt", "/synthetic/receipt"}, &out) != 1 ||
			out.String() != "{\"status\":\"unsupported_platform\",\"restore_executed\":false}\n" {
			t.Fatal("non-Linux platform must not access archive")
		}
	}
}

func TestManualMariaDBRestoreAdmissionCLIRemainsOffline(t *testing.T) {
	const unsupported = "{\"status\":\"unsupported_platform\",\"target_connected\":false,\"restore_executed\":false}\n"
	const rejected = "{\"status\":\"local_restore_policy_rejected\",\"target_connected\":false,\"restore_executed\":false}\n"
	args := []string{"--source-profile", "/synthetic/profile", "--receipt", "/synthetic/receipt", "--target-profile", "/synthetic/target"}
	for _, bad := range [][]string{nil, args[:len(args)-1], append(args, "--execute"), {"--target-profile", "must-not-echo"}} {
		var out bytes.Buffer
		if mariaDBRestoreAdmission(t.Context(), bad, &out) != 1 || out.String() != rejected {
			t.Fatal("invalid admission entry not refused or not redacted")
		}
	}
	if runtime.GOOS != "linux" {
		var out bytes.Buffer
		if mariaDBRestoreAdmission(t.Context(), args, &out) != 1 || out.String() != unsupported {
			t.Fatal("non-Linux admission must not access archive or target")
		}
		out.Reset()
		if mariaDBRestoreAdmission(t.Context(), append(args, "--stage-sql"), &out) != 1 || out.String() != unsupported {
			t.Fatal("staging must not execute or bypass platform requirement")
		}
	}
}
