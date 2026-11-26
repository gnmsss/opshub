//go:build !linux

package mariadbbackup

import "context"

func CheckLocal(string) Status { return Unsupported }

// BackupLocal is supported only on Linux. The CLI never falls back to
// another client, controller, transport or destination.
func BackupLocal(_ context.Context, _ string) Receipt { return Receipt{Status: Unsupported} }

func VerifyLocal(_ context.Context, _, _ string) Verification {
	return Verification{Status: Unsupported}
}

func BackupSystemdJob(_ context.Context) Receipt { return Receipt{Status: Unsupported} }

func CheckRestoreAdmission(_ context.Context, _, _, _ string) RestoreAdmission {
	return RestoreAdmission{Status: Unsupported}
}

func CheckRestoreStaging(_ context.Context, _, _, _ string) RestoreAdmission {
	return RestoreAdmission{Status: Unsupported}
}
