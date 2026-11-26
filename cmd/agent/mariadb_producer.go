package main

import (
	"context"
	"encoding/json"
	"io"

	"opshub/internal/agent/mariadbbackup"
)

func mariaDBBackup(ctx context.Context, args []string, out io.Writer) int {
	result := mariadbbackup.Receipt{Status: mariadbbackup.ProfileRejected}
	if len(args) == 4 && args[0] == "--profile" && args[1] != "" &&
		args[2] == "--password-fd" && args[3] == "3" {
		result = mariadbbackup.BackupLocal(ctx, args[1])
	}
	if err := json.NewEncoder(out).Encode(result); err != nil || result.Status != mariadbbackup.LocalPublished {
		return 1
	}
	return 0
}
