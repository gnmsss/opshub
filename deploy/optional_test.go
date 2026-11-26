package deploy

import (
	"os"
	"strings"
	"testing"
)

func TestMariaDBOptionalUnitExplicitOnly(t *testing.T) {
	raw, err := os.ReadFile("optional/opshub-mariadb-backup.service")
	if err != nil {
		t.Fatal("optional unit missing")
	}
	parts := strings.Split(string(raw), "\n")
	have := map[string]bool{}
	for _, p := range parts {
		if p == "" {
			continue
		}
		if have[p] || strings.HasPrefix(p, "Exec") && p != "ExecStart=/usr/local/bin/opshub-agent backup-mariadb" ||
			strings.HasPrefix(p, "StartLimit") || strings.HasPrefix(p, "WantedBy=") || p == "[Install]" {
			t.Fatal("unit gained automation, arguments or duplicate directives")
		}
		have[p] = true
	}
	for _, key := range []string{
		"Type=oneshot", "User=opshub-mariadb-backup", "Group=opshub-mariadb-backup",
		"Restart=no", "ExecStart=/usr/local/bin/opshub-agent backup-mariadb", "StandardInput=null",
		"LoadCredentialEncrypted=mariadb_password:/etc/opshub-mariadb-backup/mariadb_password.cred",
		"NoNewPrivileges=yes", "CapabilityBoundingSet=", "AmbientCapabilities=", "LimitCORE=0",
		"ProtectSystem=strict", "IPAddressDeny=any", "IPAddressAllow=127.0.0.1/32",
		"SocketBindDeny=any", "ReadWritePaths=/var/lib/opshub-mariadb-backup",
	} {
		if !have[key] {
			t.Fatal("optional unit lost a required restriction")
		}
	}
	if strings.Contains(string(InstallScript), "opshub-mariadb-job") || strings.Contains(string(InstallScript), "backup-mariadb") {
		t.Fatal("optional MariaDB runtime must not be part of normal installation")
	}
}
