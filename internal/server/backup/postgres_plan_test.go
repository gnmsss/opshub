package backup

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

func newPostgresPlanFixture(t *testing.T) (*Manager, Spec, store.DBInstance, store.Storage) {
	t.Helper()
	return newDatabasePlanFixture(t, "postgres", 5432)
}

func newDatabasePlanFixture(t *testing.T, kind string, port int) (*Manager, Spec, store.DBInstance, store.Storage) {
	t.Helper()
	ctx := t.Context()
	st, err := store.Open(filepath.Join(t.TempDir(), "synthetic.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	box, err := secret.New(bytes.Repeat([]byte{42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.CreateUser(ctx, "synthetic", "not-a-real-login")
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := st.CreateEnrollToken(ctx, u.ID, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	host, _, err := st.RegisterServer(ctx, tok, store.HostInfo{Hostname: "synthetic"})
	if err != nil {
		t.Fatal(err)
	}
	instance := store.DBInstance{ServerID: host.ID, Name: "synthetic-instance",
		Type: kind, Mode: "host", Host: "127.0.0.1", Port: port, Username: "synthetic_user",
		Password: box.Encrypt("fixture-only-password")}
	if err := st.SaveDBInstance(ctx, &instance); err != nil {
		t.Fatal(err)
	}
	loaded, err := st.GetDBInstance(ctx, instance.ID)
	if err != nil {
		t.Fatal(err)
	}
	instance = *loaded
	dest := store.Storage{Name: "synthetic-destination", Type: "server",
		Config: store.StorageConfig{Dir: "/synthetic/original"}}
	if err := st.SaveStorage(ctx, &dest); err != nil {
		t.Fatal(err)
	}
	return NewManager(st, nil, box, slog.New(slog.NewTextHandler(io.Discard, nil))),
		Spec{ServerID: host.ID, Kind: kind, Source: store.BackupSource{InstanceID: instance.ID, Database: "fixture_db"}, StorageID: dest.ID},
		instance, dest
}

func TestPostgresBackupPlanKeepsValidatedSourceAndDestination(t *testing.T) {
	m, spec, _, original := newPostgresPlanFixture(t)
	for _, tc := range []struct{ db, tool string }{{"fixture_db", "pg_dump "}, {"", "pg_dumpall "}} {
		spec.Source.Database = tc.db
		plan, err := m.prepareBackupPlan(t.Context(), spec)
		if err != nil {
			t.Fatal(err)
		}
		dest, err := m.plannedBackupStorage(t.Context(), plan)
		if err != nil || *dest != original {
			t.Fatal("unchanged destination rejected or replaced")
		}
		cmd, env, ext, okRC, err := m.dumpCommand(t.Context(), plan)
		if err != nil || !strings.HasPrefix(cmd, tc.tool) || ext != "sql.gz" || okRC != "0" {
			t.Fatal("unchanged backup command semantics changed")
		}
		for _, field := range []string{"OPSHUB_DB=" + tc.db, "OPSHUB_DBHOST=127.0.0.1", "OPSHUB_DBPORT=5432", "PGPASSWORD=fixture-only-password"} {
			if !slices.Contains(env, field) {
				t.Fatal("dump environment did not use the verified snapshot")
			}
		}
		dest.Config.Dir = "/caller/changed"
		next, err := m.plannedBackupStorage(t.Context(), plan)
		if err != nil || *next != original {
			t.Fatal("caller could mutate plan storage")
		}
	}
}

func TestPostgresBackupPlanNeverRetargetsAfterCheck(t *testing.T) {
	m, spec, inst, dest := newPostgresPlanFixture(t)
	ctx := t.Context()
	plan, err := m.prepareBackupPlan(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	selected, err := m.plannedBackupStorage(ctx, plan)
	if err != nil {
		t.Fatal(err)
	}
	// Later changes are not incorporated into already selected inputs.
	inst.Host, dest.Config.Dir = "127.0.0.2", "/synthetic/replacement"
	if err := m.store.SaveDBInstance(ctx, &inst); err != nil {
		t.Fatal(err)
	}
	if err := m.store.SaveStorage(ctx, &dest); err != nil {
		t.Fatal(err)
	}
	target, err := m.Target(selected)
	if err != nil || target != (serverTarget{dir: "/synthetic/original"}) {
		t.Fatal("target deviated from the checked selection")
	}
	_, env, _, _, err := m.dumpCommand(ctx, plan)
	if err != nil || !slices.Contains(env, "OPSHUB_DBHOST=127.0.0.1") || slices.Contains(env, "OPSHUB_DBHOST=127.0.0.2") {
		t.Fatal("dump deviated from the checked selection")
	}
}

func TestPostgresBackupPlanAllowsInstanceDisplayMetadataEdit(t *testing.T) {
	m, spec, inst, _ := newPostgresPlanFixture(t)
	plan, err := m.prepareBackupPlan(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	inst.Name, inst.Version = "different label", "different version display"
	if err := m.store.SaveDBInstance(t.Context(), &inst); err != nil {
		t.Fatal(err)
	}
	if _, err := m.plannedBackupStorage(t.Context(), plan); err != nil {
		t.Fatal("harmless display metadata edit rejected")
	}
}

func TestPostgresBackupPlanRefusesChangedConfigsBeforeDispatch(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
		edit func(*testing.T, *Manager, store.DBInstance, store.Storage)
	}{
		{"instance retargeted", errPostgresSourceChanged, func(t *testing.T, m *Manager, inst store.DBInstance, _ store.Storage) {
			inst.Host, inst.Port = "127.0.0.2", 15432
			if err := m.store.SaveDBInstance(t.Context(), &inst); err != nil {
				t.Fatal(err)
			}
		}},
		{"credential rotated", errPostgresSourceChanged, func(t *testing.T, m *Manager, inst store.DBInstance, _ store.Storage) {
			inst.Password = m.box.Encrypt("replacement-fixture-credential")
			if err := m.store.SaveDBInstance(t.Context(), &inst); err != nil {
				t.Fatal(err)
			}
		}},
		{"instance edited then restored", errPostgresSourceChanged, func(t *testing.T, m *Manager, inst store.DBInstance, _ store.Storage) {
			original := inst
			inst.Host, inst.Port = "127.0.0.2", 15432
			if err := m.store.SaveDBInstance(t.Context(), &inst); err != nil {
				t.Fatal(err)
			}
			if err := m.store.SaveDBInstance(t.Context(), &original); err != nil {
				t.Fatal(err)
			}
			current, err := m.store.GetDBInstance(t.Context(), original.ID)
			if err != nil || current.PostgresBackupRevision != original.PostgresBackupRevision+2 {
				t.Fatal("source changes did not durably advance the revision")
			}
			current.PostgresBackupRevision = original.PostgresBackupRevision
			if *current != original {
				t.Fatal("test did not restore the original connection fields")
			}
		}},
		{"instance removed", errPostgresSourceChanged, func(t *testing.T, m *Manager, inst store.DBInstance, _ store.Storage) {
			if err := m.store.DeleteDBInstance(t.Context(), inst.ID); err != nil {
				t.Fatal(err)
			}
		}},
		{"storage retargeted", errPostgresDestChanged, func(t *testing.T, m *Manager, _ store.DBInstance, dest store.Storage) {
			dest.Config.Dir = "/synthetic/replacement"
			if err := m.store.SaveStorage(t.Context(), &dest); err != nil {
				t.Fatal(err)
			}
		}},
		{"storage revision changed", errPostgresDestChanged, func(t *testing.T, m *Manager, _ store.DBInstance, dest store.Storage) {
			if err := m.store.SaveStorage(t.Context(), &dest); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, spec, instance, dest := newPostgresPlanFixture(t)
			ctx := t.Context()
			job := store.BackupJob{Name: "synthetic-job", ServerID: spec.ServerID, Kind: spec.Kind, Source: spec.Source,
				StorageID: spec.StorageID, Schedule: store.Schedule{Kind: "daily"}, Keep: 1}
			if err := m.store.SaveJob(ctx, &job); err != nil {
				t.Fatal(err)
			}
			spec.JobID = &job.ID
			plan, err := m.prepareBackupPlan(ctx, spec)
			if err != nil {
				t.Fatal(err)
			}
			// Leave two successful historical records; a rejected attempt
			// must not run retention or reach the unavailable (nil) Hub.
			for i := int64(1); i <= 2; i++ {
				previous := store.BackupRecord{JobID: spec.JobID, ServerID: spec.ServerID, Kind: spec.Kind, Source: spec.Source,
					StorageID: spec.StorageID, Location: "/synthetic/history.sql.gz", Size: 1, Status: "success", StartedAt: i, FinishedAt: i}
				if err := m.store.SaveRecord(ctx, &previous); err != nil {
					t.Fatal(err)
				}
			}
			rec := store.BackupRecord{JobID: spec.JobID, ServerID: spec.ServerID, Kind: spec.Kind, Source: spec.Source,
				StorageID: spec.StorageID, Status: "running", StartedAt: 3}
			if err := m.store.SaveRecord(ctx, &rec); err != nil {
				t.Fatal(err)
			}
			// Deterministic edit in the asynchronous admission/worker gap.
			tc.edit(t, m, instance, dest)
			if err := m.execute(ctx, plan, &rec); !errors.Is(err, tc.want) {
				t.Fatalf("unchanged, replaced, or mislabeled attempt: %v", err)
			}
			m.run(ctx, plan, &rec)
			got, err := m.store.GetRecord(ctx, rec.ID)
			if err != nil || got.Status != "failed" || got.Error != tc.want.Error() || got.Location != "" ||
				got.Size != 0 || got.ArtifactSHA256 != "" || got.StorageRevision != 0 {
				t.Fatal("rejected attempt did not leave a failed, non-evidence record")
			}
			rows, err := m.store.ListRecords(ctx, job.ID, 10)
			if err != nil || len(rows) != 3 || rows[1].Status != "success" || rows[2].Status != "success" {
				t.Fatal("rejected attempt touched historical records")
			}
			if plan.database.instance != instance || plan.database.storage != dest {
				t.Fatal("rejected attempt mutated its snapshot")
			}
		})
	}
}
