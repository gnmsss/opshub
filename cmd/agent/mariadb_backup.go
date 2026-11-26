package main

import (
	"encoding/json"
	"io"

	"opshub/internal/agent/mariadbbackup"
)

func mariaDBBackupPreflight(args []string, out io.Writer) int {
	status := mariadbbackup.ProfileRejected
	if len(args) == 2 && args[0] == "--profile" && args[1] != "" {
		status = mariadbbackup.CheckLocal(args[1])
	}
	v := struct {
		Status            mariadbbackup.Status `json:"status"`
		DatabaseConnected bool                 `json:"database_connected"`
		ArchivePublished  bool                 `json:"archive_published"`
	}{Status: status}
	if err := json.NewEncoder(out).Encode(v); err != nil || status != mariadbbackup.Ready {
		return 1
	}
	return 0
}
