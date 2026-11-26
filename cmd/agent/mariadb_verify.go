package main

import (
	"context"
	"encoding/json"
	"io"

	"opshub/internal/agent/mariadbbackup"
)

func mariaDBVerify(ctx context.Context, args []string, out io.Writer) int {
	result := mariadbbackup.Verification{Status: mariadbbackup.ReceiptRejected}
	if len(args) == 4 && args[0] == "--profile" && args[1] != "" && args[2] == "--receipt" && args[3] != "" {
		result = mariadbbackup.VerifyLocal(ctx, args[1], args[3])
	}
	if err := json.NewEncoder(out).Encode(result); err != nil || result.Status != mariadbbackup.LocalSnapshotVerified {
		return 1
	}
	return 0
}

func mariaDBRestoreAdmission(ctx context.Context, args []string, out io.Writer) int {
	result := mariadbbackup.RestoreAdmission{Status: mariadbbackup.RestorePolicyRejected}
	stage := len(args) == 7 && args[6] == "--stage-sql"
	if (len(args) == 6 || stage) && args[0] == "--source-profile" && args[1] != "" && args[2] == "--receipt" &&
		args[3] != "" && args[4] == "--target-profile" && args[5] != "" {
		if stage {
			result = mariadbbackup.CheckRestoreStaging(ctx, args[1], args[3], args[5])
		} else {
			result = mariadbbackup.CheckRestoreAdmission(ctx, args[1], args[3], args[5])
		}
	}
	if err := json.NewEncoder(out).Encode(result); err != nil || result.Status != mariadbbackup.RestoreInputVerified && result.Status != mariadbbackup.RestorePinnedInputsVerified && result.Status != mariadbbackup.RestoreSQLStagedOffline {
		return 1
	}
	return 0
}
