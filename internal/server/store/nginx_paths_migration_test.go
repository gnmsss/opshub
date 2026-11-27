package store

import (
	"database/sql"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

func TestNativeNginxPathMigrationLegacyPartialAndRepeat(t *testing.T) {
	for _, partial := range []int{0, 1, 2} {
		t.Run(string(rune('0'+partial)), func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "legacy.db")
			db, err := sql.Open("sqlite", file)
			if err != nil {
				t.Fatal(err)
			}
			cut := slices.Index(migrations, nginxPathsMigration)
			if cut < 0 {
				t.Fatal("migration absent")
			}
			if _, err = db.Exec(`CREATE TABLE schema_version(version INTEGER NOT NULL)`); err != nil {
				t.Fatal(err)
			}
			for i, m := range migrations[:cut] {
				if _, err = db.Exec(m); err != nil {
					t.Fatal(i, err)
				}
			}
			if _, err = db.Exec(`INSERT INTO schema_version VALUES(?);
INSERT INTO servers(id,name,secret_hash,created_at) VALUES('nginx-path-test','retained-name','synthetic',1);
INSERT INTO web_envs(server_id,mode,base_dir,http_port,https_port,nginx_version,created_at) VALUES('nginx-path-test','native','/opt/opshub',80,443,'1.24.0',123)`, cut); err != nil {
				t.Fatal(err)
			}
			for _, col := range []string{"nginx_bin", "nginx_conf_dir"}[:partial] {
				if _, err = db.Exec("ALTER TABLE web_envs ADD COLUMN " + col + " TEXT NOT NULL DEFAULT ''"); err != nil {
					t.Fatal(err)
				}
			}
			if err = db.Close(); err != nil {
				t.Fatal(err)
			}
			st, err := Open(file)
			if err != nil {
				t.Fatal(err)
			}
			ctx := t.Context()
			old, err := st.GetWebEnv(ctx, "nginx-path-test")
			if err != nil {
				t.Fatal(err)
			}
			if old.NginxBin != "" || old.NginxConfDir != "" || old.NginxVersion != "1.24.0" || old.CreatedAt != 123 || old.Mode != "native" {
				t.Fatalf("legacy data mutated: %+v", old)
			}
			old.NginxBin = "/www/server/nginx/sbin/nginx"
			old.NginxConfDir = "/www/server/panel/vhost/nginx"
			if err = st.SaveWebEnv(ctx, old); err != nil {
				t.Fatal(err)
			}
			// Exercise idempotence independently of the schema-version short circuit.
			tx, err := st.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if err = migrateNginxPaths(ctx, tx, st.db.Dialect()); err != nil {
					t.Fatal(err)
				}
			}
			if err = tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if err = st.Close(); err != nil {
				t.Fatal(err)
			}
			st, err = Open(file)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			got, err := st.GetWebEnv(ctx, old.ServerID)
			if err != nil || !reflect.DeepEqual(got, old) {
				t.Fatal(got, old, err)
			}
		})
	}
}
