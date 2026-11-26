package database

import (
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/store"
)

func TestPasswordNeverInArgv(t *testing.T) {
	const pw = "Sup3r_Secret!"
	for _, inst := range []*store.DBInstance{
		{Type: "mysql", Mode: "container", Container: "db", Username: "root"},
		{Type: "postgres", Mode: "host", Host: "127.0.0.1", Port: 5432, Username: "postgres"},
		{Type: "redis", Mode: "container", Container: "cache"},
	} {
		c := Client{Inst: inst, Password: pw}
		argv, env := c.Argv("tool", "--x")
		if strings.Contains(strings.Join(argv, " "), pw) {
			t.Errorf("%s: password leaked into argv: %v", inst.Type, argv)
		}
		if !strings.Contains(strings.Join(env, " "), pw) {
			t.Errorf("%s: password must be passed via env", inst.Type)
		}
		if strings.Contains(c.ShellPrefix("tool"), pw) {
			t.Errorf("%s: password leaked into shell prefix", inst.Type)
		}
		if inst.Mode == "container" {
			// `docker exec -e NAME` (no value) forwards the variable.
			joined := strings.Join(argv, " ")
			if !strings.Contains(joined, "-e "+c.pwEnv()+" ") {
				t.Errorf("%s: expected docker exec -e %s: %v", inst.Type, c.pwEnv(), argv)
			}
		}
	}
}

func TestRedisPasswordlessOmitsREDISCLIAuth(t *testing.T) {
	for _, inst := range []*store.DBInstance{
		{Type: "redis", Mode: "host", Host: "127.0.0.1", Port: 6379},
		{Type: "redis", Mode: "container", Container: "cache"},
	} {
		c := Client{Inst: inst, Password: ""}
		argv, env := c.Argv("redis-cli", "PING")
		if strings.Contains(strings.Join(env, " "), "REDISCLI_AUTH") {
			t.Errorf("%s passwordless redis must omit REDISCLI_AUTH from Argv env, got %v", inst.Mode, env)
		}
		if strings.Contains(strings.Join(argv, " "), "REDISCLI_AUTH") {
			t.Errorf("%s passwordless redis must omit -e REDISCLI_AUTH from Argv, got %v", inst.Mode, argv)
		}
		if strings.Contains(strings.Join(c.ShellEnv(), " "), "REDISCLI_AUTH") {
			t.Errorf("%s passwordless redis must omit REDISCLI_AUTH from ShellEnv, got %v", inst.Mode, c.ShellEnv())
		}
		if strings.Contains(c.ShellPrefix("redis-cli"), "REDISCLI_AUTH") {
			t.Errorf("%s passwordless redis must omit -e REDISCLI_AUTH from ShellPrefix, got %s", inst.Mode, c.ShellPrefix("redis-cli"))
		}
	}
}

func TestValidation(t *testing.T) {
	for _, bad := range []string{"", "a-b", "x`;DROP", "a b", "名字", strings.Repeat("a", 65)} {
		if ValidName(bad) == nil {
			t.Errorf("name %q should be rejected", bad)
		}
	}
	for _, bad := range []string{"short", "has'quote1", `back\slash`, "dollar$1234", "space here1", "tick`12345"} {
		if ValidPassword(bad) == nil {
			t.Errorf("password %q should be rejected", bad)
		}
	}
	if ValidPassword("Good_pw-123!") != nil || ValidName("shop_2024") != nil {
		t.Error("valid values rejected")
	}
	bad := []*store.DBInstance{
		{Type: "oracle", Mode: "container", Container: "x", Username: "u"},
		{Type: "mysql", Mode: "container", Container: "-rm", Username: "root"},
		{Type: "mysql", Mode: "host", Host: "a;b", Port: 3306, Username: "root"},
		{Type: "mysql", Mode: "host", Host: "1.2.3.4", Port: 0, Username: "root"},
		{Type: "mysql", Mode: "container", Container: "db", Username: "root;x"},
	}
	for _, d := range bad {
		if ValidateInstance(d) == nil {
			t.Errorf("instance %+v should be rejected", d)
		}
	}
}

func TestDetectType(t *testing.T) {
	cases := map[string]string{
		"mysql:8.4": "mysql", "mariadb:11": "mysql", "bitnami/mysql:8": "mysql",
		"postgres:17-alpine": "postgres", "postgis/postgis:16": "postgres",
		"redis:7-alpine": "redis", "valkey/valkey:8": "redis",
		"nginx:1.27": "", "registry.example.com:5000/redis-exporter:1": "redis",
	}
	for img, want := range cases {
		if got := DetectType(img); got != want {
			t.Errorf("DetectType(%q) = %q, want %q", img, got, want)
		}
	}
}

func TestCEBatch2_MariaDB11FallbackAndShellProbe(t *testing.T) {
	// 1. Container mode: `mysql` missing (MariaDB 11 image) automatically retries with `mariadb`.
	var seenTools []string
	ctrl := &fakeDBControl{
		handler: func(req *agentv1.ExecRequest) (string, string, int32) {
			argv := req.GetArgv()
			joined := strings.Join(argv, " ")
			if strings.Contains(joined, "MariaSecret99!") {
				t.Errorf("password leaked into argv: %v", argv)
			}
			// Container argv: docker exec -i -e MYSQL_PWD <container> <tool> ...
			tool := argv[6]
			seenTools = append(seenTools, tool)
			if tool == "mysql" {
				return "", `OCI runtime exec failed: exec: "mysql": executable file not found in $PATH`, 126
			}
			if tool == "mariadb" {
				return "11.4.3-MariaDB\n", "", 0
			}
			return "", "unexpected tool", 1
		},
	}
	c := Client{
		Inst:     &store.DBInstance{Type: "mysql", Mode: "container", Container: "qa-mariadb", Username: "root"},
		Password: "MariaSecret99!",
		Ctrl:     ctrl,
	}
	ver, err := c.Ping(context.Background())
	if err != nil {
		t.Fatalf("CE-BUG-13 regression: Ping on MariaDB 11 container failed: %v", err)
	}
	if ver != "11.4.3-MariaDB" {
		t.Fatalf("Ping version = %q, want 11.4.3-MariaDB", ver)
	}
	if len(seenTools) != 2 || seenTools[0] != "mysql" || seenTools[1] != "mariadb" {
		t.Fatalf("expected mysql -> mariadb fallback, got %v", seenTools)
	}

	// 2. ShellPrefix for mysql/mysqldump probes mariadb/mariadb-dump with fallback in both modes.
	contDump := c.ShellPrefix("mysqldump")
	if !strings.Contains(contDump, "mariadb-dump") || !strings.Contains(contDump, "mysqldump") {
		t.Fatalf("container mysqldump ShellPrefix missing mariadb-dump fallback: %s", contDump)
	}
	contCLI := c.ShellPrefix("mysql")
	if !strings.Contains(contCLI, "mariadb") || !strings.Contains(contCLI, "mysql") {
		t.Fatalf("container mysql ShellPrefix missing mariadb fallback: %s", contCLI)
	}
	hostClient := Client{
		Inst:     &store.DBInstance{Type: "mysql", Mode: "host", Host: "127.0.0.1", Port: 3306, Username: "root"},
		Password: "MariaSecret99!",
	}
	hostDump := hostClient.ShellPrefix("mysqldump")
	if !strings.Contains(hostDump, "mariadb-dump") || !strings.Contains(hostDump, "mysqldump") {
		t.Fatalf("host mysqldump ShellPrefix missing mariadb-dump fallback: %s", hostDump)
	}
}

func TestCEBatch2_RestoreScriptRejectsCorruptedGzipUnderPOSIXSh(t *testing.T) {
	dir := t.TempDir()
	// Create a stub `psql` binary that consumes stdin and always exits 0 (simulating the
	// exact CE-BUG-14 condition where psql exited 0 after gunzip died on corrupt trailing bytes).
	fakeBinDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(fakeBinDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fakePsql := filepath.Join(fakeBinDir, "psql")
	if err := os.WriteFile(fakePsql, []byte("#!/bin/sh\ncat >/dev/null\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	c := Client{
		Inst:     &store.DBInstance{Type: "postgres", Mode: "host", Host: "127.0.0.1", Port: 5432, Username: "postgres"},
		Password: "pg-password",
	}
	script, err := c.RestoreScript()
	if err != nil {
		t.Fatalf("RestoreScript: %v", err)
	}

	// Build a valid .sql.gz and a corrupted .sql.gz (garbage trailing bytes / truncated body).
	var gzBuf bytes.Buffer
	zw := gzip.NewWriter(&gzBuf)
	_, _ = zw.Write([]byte("SELECT 1;\n"))
	_ = zw.Close()

	validFile := filepath.Join(dir, "good.sql.gz")
	if err := os.WriteFile(validFile, gzBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	corruptBytes := append([]byte(nil), gzBuf.Bytes()...)
	corruptBytes[len(corruptBytes)-1] ^= 0xFF
	corruptBytes[len(corruptBytes)-2] ^= 0xAA
	corruptFile := filepath.Join(dir, "broken.sql.gz")
	if err := os.WriteFile(corruptFile, corruptBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	run := func(file string) ([]byte, error) {
		cmd := exec.Command("/bin/sh", "-c", script)
		cmd.Env = append(os.Environ(),
			"PATH="+fakeBinDir+":"+os.Getenv("PATH"),
			"OPSHUB_DB=qa_pg_db",
			"OPSHUB_DBHOST=127.0.0.1",
			"OPSHUB_DBPORT=5432",
			"OPSHUB_DBUSER=postgres",
			"OPSHUB_FILE="+file,
		)
		return cmd.CombinedOutput()
	}

	if out, err := run(validFile); err != nil {
		t.Fatalf("valid .sql.gz restore failed unexpectedly: %v (out=%s)", err, string(out))
	}
	if out, err := run(corruptFile); err == nil {
		t.Fatalf("CE-BUG-14 regression: corrupted .sql.gz restore exited 0 instead of failing! out=%s", string(out))
	}
}
