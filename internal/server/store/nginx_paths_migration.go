package store

import (
	"context"

	platformdb "opshub/internal/platform/db"
)

// A ledger entry with an idempotent per-column migration under the existing
// database migration lock, including databases with a partially applied patch.
const nginxPathsMigration = `ALTER TABLE web_envs ADD COLUMN nginx_bin TEXT NOT NULL DEFAULT '';
ALTER TABLE web_envs ADD COLUMN nginx_conf_dir TEXT NOT NULL DEFAULT '';`

func migrateNginxPaths(ctx context.Context, tx *platformdb.Tx, dialect platformdb.Dialect) error {
	return addInventoryTextColumns(ctx, tx, dialect, "web_envs", []string{"nginx_bin", "nginx_conf_dir"})
}

// Names are migration constants. Each column is checked independently.
func addInventoryTextColumns(ctx context.Context, tx *platformdb.Tx, dialect platformdb.Dialect, table string, columns []string) error {
	for _, column := range columns {
		if dialect == platformdb.DialectPostgres {
			if _, err := tx.ExecContext(ctx, "ALTER TABLE "+table+" ADD COLUMN IF NOT EXISTS "+column+" TEXT NOT NULL DEFAULT ''"); err != nil {
				return err
			}
			continue
		}
		rows, err := tx.QueryContext(ctx, "PRAGMA table_info("+table+")")
		if err != nil {
			return err
		}
		exists := false
		for rows.Next() {
			var cid, notnull, pk int
			var name, kind string
			var defaultValue any
			if err := rows.Scan(&cid, &name, &kind, &notnull, &defaultValue, &pk); err != nil {
				rows.Close()
				return err
			}
			if name == column {
				exists = true
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		if !exists {
			if _, err := tx.ExecContext(ctx, "ALTER TABLE "+table+" ADD COLUMN "+column+" TEXT NOT NULL DEFAULT ''"); err != nil {
				return err
			}
		}
	}
	return nil
}
