package store_test

import (
	"opshub/internal/server/store"
	"os"
	"testing"
)

func TestPostgresNativeNginxPathMigrationAndRoundTrip(t *testing.T) {
	st := openTestPostgres(t)
	ctx := t.Context()
	if _, err := st.PlatformDB().ExecContext(ctx, `INSERT INTO servers(id,name,secret_hash,created_at) VALUES('path-test','retained','synthetic',123)`); err != nil {
		t.Fatal(err)
	}
	env := &store.WebEnv{ServerID: "path-test", Mode: "native", BaseDir: "/opt/opshub", HTTPPort: 80, HTTPSPort: 443, NginxVersion: "1.27.1.2", NginxBin: "/usr/local/openresty/nginx/sbin/nginx", NginxConfDir: "/usr/local/openresty/nginx/conf/conf.d"}
	if err := st.SaveWebEnv(ctx, env); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetWebEnv(ctx, env.ServerID)
	if err != nil || *got != *env {
		t.Fatal(got, err)
	}
	// Simulate a partially applied upgrade: preserve nginx_bin and legacy row data,
	// omit nginx_conf_dir and rerun the final migration through OpenPostgres.
	if _, err = st.PlatformDB().ExecContext(ctx, `ALTER TABLE web_envs DROP COLUMN nginx_conf_dir; DELETE FROM schema_version WHERE version=(SELECT MAX(version) FROM schema_version)`); err != nil {
		t.Fatal(err)
	}
	if err = st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := store.OpenPostgres(os.Getenv("OPSHUB_TEST_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	got, err = st2.GetWebEnv(ctx, env.ServerID)
	if err != nil || got.NginxBin != env.NginxBin || got.NginxConfDir != "" || got.NginxVersion != env.NginxVersion || got.CreatedAt != env.CreatedAt {
		t.Fatal(got, err)
	}
	if err = st2.SaveWebEnv(ctx, env); err != nil {
		t.Fatal(err)
	}
	st3, err := store.OpenPostgres(os.Getenv("OPSHUB_TEST_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer st3.Close()
	got, err = st3.GetWebEnv(ctx, env.ServerID)
	if err != nil || *got != *env {
		t.Fatal(got, err)
	}
}
