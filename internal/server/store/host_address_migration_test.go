package store

import (
	"net/url"
	"os"
	"path/filepath"
	"testing"

	platformdb "opshub/internal/platform/db"
)

func TestMigration45AddressColumnsAndManualOverride(t *testing.T) {
	t.Run("SQLite", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "v44.db")
		exerciseAddressMigration(t, func() (*Store, error) { return Open(file) })
	})
	t.Run("PostgreSQL", func(t *testing.T) {
		dsn := os.Getenv("OPSHUB_TEST_PG_DSN")
		if dsn == "" {
			t.Skip("OPSHUB_TEST_PG_DSN not set")
		}
		base, err := platformdb.OpenPostgres(platformdb.PostgresConfig{DSN: dsn})
		if err != nil {
			t.Fatal(err)
		}
		defer base.Close()
		schema := "opshub_migration45_" + RandomToken(8)
		if _, err := base.Exec("CREATE SCHEMA " + schema); err != nil {
			t.Fatal(err)
		}
		defer func() { _, _ = base.Exec("DROP SCHEMA " + schema + " CASCADE") }()
		database, err := url.Parse(dsn)
		if err != nil {
			t.Fatal(err)
		}
		query := database.Query()
		query.Set("search_path", schema)
		database.RawQuery = query.Encode()
		exerciseAddressMigration(t, func() (*Store, error) { return OpenPostgres(database.String()) })
	})
}

func exerciseAddressMigration(t *testing.T, open func() (*Store, error)) {
	t.Helper()
	ctx := t.Context()
	st, err := open()
	if err != nil {
		t.Fatal(err)
	}
	// Simulate an interrupted V44 upgrade. public_ip is already present,
	// while the previous ledger entry and legacy JSON are still in place.
	for _, statement := range []string{
		"DELETE FROM schema_version WHERE version > 44",
		"ALTER TABLE servers DROP COLUMN lan_ip",
		"ALTER TABLE servers DROP COLUMN public_ip_source",
		`INSERT INTO servers(id,name,secret_hash,created_at,mode,host_json)
		 VALUES ('legacy','fixture','unused',10,'agent','{"ip_addrs":["172.24.46.14","100.64.0.4","8.8.4.4","127.0.0.1"]}'),
		        ('modern','modern','unused',10,'agent','{"ip_addrs":["8.8.4.4"],"capabilities":["ip_discovery_v1"]}')`,
	} {
		if _, err := st.db.Exec(statement); err != nil {
			st.Close()
			t.Fatal(statement, err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = open()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if v, err := st.SchemaVersion(ctx); v != 45 || err != nil {
		t.Fatal("migration ledger", v, err)
	}
	expect := HostAddresses{LANIP: "172.24.46.14", PublicIP: "8.8.4.4", PublicIPSource: "nic"}
	var actual HostAddresses
	if err := st.db.QueryRowContext(ctx, "SELECT lan_ip, public_ip, public_ip_source FROM servers WHERE id='legacy'").Scan(&actual.LANIP, &actual.PublicIP, &actual.PublicIPSource); err != nil || actual != expect {
		t.Fatal("stored legacy backfill", actual, err)
	}
	if row, err := st.GetServer(ctx, "modern"); err != nil || row.HostAddresses != (HostAddresses{}) {
		t.Fatal("explicit modern absence was overwritten", row, err)
	}
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for range 2 {
		if err := migrateHostAddresses(ctx, tx, st.db.Dialect()); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec("UPDATE servers SET lan_ip='', public_ip='', public_ip_source='' WHERE id='legacy'"); err != nil {
		t.Fatal(err)
	}
	if row, err := st.GetServer(ctx, "legacy"); err != nil || row.HostAddresses != expect {
		t.Fatal("read fallback", row, err)
	}
	if _, err := st.db.Exec("UPDATE servers SET public_ip='1.1.1.1', public_ip_source='manual' WHERE id='modern'"); err != nil {
		t.Fatal(err)
	}
	report := HostInfo{Capabilities: []string{"ip_discovery_v1"}, Addresses: HostAddresses{PublicIP: "8.8.8.8", PublicIPSource: "imds", LANIP: "10.0.0.1"}}
	if ok, err := st.BeginAgentHostInventory(ctx, "modern", "default", "", "test", report, false); !ok || err != nil {
		t.Fatal("hello", ok, err)
	}
	report.Addresses = HostAddresses{LANIP: "10.0.0.2"}
	if ok, err := st.UpdateAgentHostAddresses(ctx, "modern", "default", "test", report); !ok || err != nil {
		t.Fatal("heartbeat", ok, err)
	}
	if row, err := st.GetServer(ctx, "modern"); err != nil || row.PublicIP != "1.1.1.1" || row.PublicIPSource != "manual" || row.LANIP != "10.0.0.2" {
		t.Fatal("manual override was lost", row, err)
	}
}
