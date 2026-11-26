package backup

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/database"
	"opshub/internal/server/store"
)

type mysqlRestoreFetch struct {
	Target
	fetch func(agentv1.AgentControlServiceClient, string) (string, func(), error)
}

func (f mysqlRestoreFetch) Fetch(_ context.Context, ctrl agentv1.AgentControlServiceClient, location string) (string, func(), error) {
	return f.fetch(ctrl, location)
}

func newMySQLRestoreRecord(t *testing.T, m *Manager, spec Spec) store.BackupRecord {
	t.Helper()
	r := store.BackupRecord{ServerID: spec.ServerID, Kind: spec.Kind, StorageID: spec.StorageID, Source: spec.Source,
		Status: "success", StartedAt: 1, FinishedAt: 2, Size: 100, Location: "/synthetic/prior.sql.gz"}
	if err := m.store.SaveRecord(t.Context(), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestMySQLRestoreRetainsUnchangedLegacyScope(t *testing.T) {
	for _, tc := range []struct{ mode, db string }{
		{"host", "fixture_db"}, {"host", ""}, {"container", "fixture_db"}, {"container", ""},
	} {
		t.Run(tc.mode+"/"+tc.db, func(t *testing.T) {
			ctx := t.Context()
			m, spec, instance, storage := newDatabasePlanFixture(t, "mysql", 3306)
			instance.Mode = tc.mode
			if tc.mode == "container" {
				instance.Container = "synthetic-container"
			}
			if err := m.store.SaveDBInstance(ctx, &instance); err != nil {
				t.Fatal(err)
			}
			spec.Source.Database = tc.db
			record := newMySQLRestoreRecord(t, m, spec)
			legacy := database.Client{Inst: &instance, Password: "fixture-only-password"}
			script, err := legacy.RestoreScript()
			if err != nil {
				t.Fatal(err)
			}
			if tc.db == "" {
				script = strings.Replace(script, ` "$OPSHUB_DB"`, "", 1)
			}
			wantEnv := append(legacy.ShellEnv(), "OPSHUB_DB="+tc.db, "OPSHUB_FILE="+record.Location)
			controls, fetched, dispatched, cleaned := 0, 0, 0, 0
			ctrl := &postgresPublicationFixture{exec: func(req *agentv1.ExecRequest) (agentv1.AgentControlService_ExecClient, error) {
				dispatched++
				if !slices.Equal(req.GetArgv(), []string{"sh", "-c", script}) || !slices.Equal(req.GetEnv(), wantEnv) {
					t.Fatal("restore stopped using the original command or changed its inputs")
				}
				return artifactExecReply(0, ""), nil
			}}
			err = m.restoreMySQL(ctx, record, func(id string) (agentv1.AgentControlServiceClient, error) {
				controls++
				if id != record.ServerID {
					t.Fatal("wrong control server")
				}
				// Display/observed version alone do not change command inputs.
				instance.Name, instance.Version = "synthetic renamed", "synthetic newer"
				return ctrl, m.store.SaveDBInstance(ctx, &instance)
			}, func(st *store.Storage) (Target, error) {
				if *st != storage {
					t.Fatal("storage was replaced")
				}
				return mysqlRestoreFetch{fetch: func(c agentv1.AgentControlServiceClient, loc string) (string, func(), error) {
					fetched++
					if c != ctrl || loc != record.Location {
						t.Fatal("fetch did not use exact selected control and location")
					}
					file, _, err := (serverTarget{}).Fetch(ctx, c, loc)
					return file, func() { cleaned++ }, err
				}}, nil
			})
			if err != nil || MySQLRestoreObservation(err) != MySQLRestoreExitReported || controls != 1 || fetched != 1 || dispatched != 1 || cleaned != 1 {
				t.Fatalf("unexpected restore calls control=%d fetch=%d dispatch=%d cleanup=%d: %v", controls, fetched, dispatched, cleaned, err)
			}
			if got, err := m.store.GetRecord(ctx, record.ID); err != nil || *got != record {
				t.Fatal("restore modified the record")
			}
		})
	}
}

func TestMySQLRestoreRejectsObservedDriftBeforeDispatch(t *testing.T) {
	for _, tc := range []struct {
		phase, change string
		want          error
	}{
		{"control", "source", errMySQLRestoreSourceChanged},
		{"fetch", "source", errMySQLRestoreSourceChanged},
		{"fetch", "source-aba", errMySQLRestoreSourceChanged},
		{"control", "storage", errMySQLRestoreStorageChanged},
		{"fetch", "storage-aba", errMySQLRestoreStorageChanged},
		{"fetch", "storage-same", errMySQLRestoreStorageChanged},
		{"fetch", "deleted-record", errMySQLRestoreRecordChanged},
		{"fetch", "deleted-instance", errMySQLRestoreSourceChanged},
	} {
		t.Run(tc.phase+"/"+tc.change, func(t *testing.T) {
			ctx := t.Context()
			m, spec, instance, storage := newDatabasePlanFixture(t, "mysql", 3306)
			record := newMySQLRestoreRecord(t, m, spec)
			edit := func() {
				t.Helper()
				switch tc.change {
				case "source", "source-aba":
					changed := instance
					changed.Host, changed.Port, changed.Container = "127.0.0.2", 3307, "not-the-frozen-target"
					if err := m.store.SaveDBInstance(ctx, &changed); err != nil {
						t.Fatal(err)
					}
					if tc.change == "source-aba" {
						if err := m.store.SaveDBInstance(ctx, &instance); err != nil {
							t.Fatal(err)
						}
					}
				case "storage", "storage-aba", "storage-same":
					changed := storage
					if tc.change != "storage-same" {
						changed.Config.Dir = "/synthetic/redirected"
					}
					if err := m.store.SaveStorage(ctx, &changed); err != nil {
						t.Fatal(err)
					}
					if tc.change == "storage-aba" {
						if err := m.store.SaveStorage(ctx, &storage); err != nil {
							t.Fatal(err)
						}
					}
				case "deleted-record":
					if err := m.store.DeleteRecord(ctx, record.ID); err != nil {
						t.Fatal(err)
					}
				case "deleted-instance":
					if err := m.store.DeleteDBInstance(ctx, instance.ID); err != nil {
						t.Fatal(err)
					}
				}
			}
			ctrl := &postgresPublicationFixture{exec: func(*agentv1.ExecRequest) (agentv1.AgentControlService_ExecClient, error) {
				t.Fatal("configuration drift allowed command dispatch")
				return nil, nil
			}}
			controls, builds, fetched, cleaned := 0, 0, 0, 0
			err := m.restoreMySQL(ctx, record, func(id string) (agentv1.AgentControlServiceClient, error) {
				controls++
				if id != spec.ServerID {
					t.Fatal("wrong control server")
				}
				if tc.phase == "control" {
					edit()
				}
				return ctrl, nil
			}, func(*store.Storage) (Target, error) {
				builds++
				return mysqlRestoreFetch{fetch: func(agentv1.AgentControlServiceClient, string) (string, func(), error) {
					fetched++
					edit()
					return "/synthetic/staged.sql.gz", func() { cleaned++ }, nil
				}}, nil
			})
			want := 0
			if tc.phase == "fetch" {
				want = 1
			}
			if !errors.Is(err, tc.want) || MySQLRestoreObservation(err) != MySQLRestoreNotDispatched || controls != 1 || builds != want || fetched != want || cleaned != want {
				t.Fatalf("drift got %v with control=%d target=%d fetch=%d cleanup=%d", err, controls, builds, fetched, cleaned)
			}
		})
	}
}

func TestMySQLRestoreRejectsStaleOrWrongInitialSelection(t *testing.T) {
	ctx := t.Context()
	m, spec, instance, _ := newDatabasePlanFixture(t, "mysql", 3306)
	good := newMySQLRestoreRecord(t, m, spec)

	// A stored record cannot point at an instance on another server or
	// load through the other engine's command builder.
	otherToken, _, err := m.store.CreateEnrollToken(ctx, 1, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := m.store.RegisterServer(ctx, otherToken, store.HostInfo{Hostname: "synthetic-other"})
	if err != nil {
		t.Fatal(err)
	}
	for _, wrong := range []store.DBInstance{
		{ServerID: other.ID, Type: "mysql", Mode: "host", Name: "other", Host: "127.0.0.1", Username: "fixture"},
		{ServerID: instance.ServerID, Type: "postgres", Mode: "host", Name: "other-engine", Host: "127.0.0.1", Username: "fixture"},
	} {
		if err := m.store.SaveDBInstance(ctx, &wrong); err != nil {
			t.Fatal(err)
		}
		wrongSpec := spec
		wrongSpec.Source.InstanceID = wrong.ID
		err = m.restoreMySQL(ctx, newMySQLRestoreRecord(t, m, wrongSpec), nil, nil)
		if !errors.Is(err, errMySQLRestoreSourceChanged) {
			t.Fatalf("wrong source got %v", err)
		}
	}

	for _, change := range []func(*store.BackupRecord){
		func(r *store.BackupRecord) { r.Source.Database = "" },
		func(r *store.BackupRecord) { r.Source.Database = "-invalid" },
		func(r *store.BackupRecord) { r.Location = "/synthetic/unselected.sql.gz" },
		func(r *store.BackupRecord) { r.StorageID++ },
		func(r *store.BackupRecord) { r.ServerID = other.ID },
		func(r *store.BackupRecord) { r.FinishedAt++ },
	} {
		stale := good
		change(&stale)
		err := m.restoreMySQL(ctx, stale, nil, nil)
		if !errors.Is(err, errMySQLRestoreRecordChanged) {
			t.Fatalf("stale record got %v", err)
		}
	}
}

func TestMySQLRestoreStopsOnControlOrFetchFailure(t *testing.T) {
	for _, phase := range []string{"control", "target", "fetch"} {
		t.Run(phase, func(t *testing.T) {
			m, spec, _, _ := newDatabasePlanFixture(t, "mysql", 3306)
			record := newMySQLRestoreRecord(t, m, spec)
			sentinel := errors.New("synthetic failure")
			ctrl := &postgresPublicationFixture{exec: func(*agentv1.ExecRequest) (agentv1.AgentControlService_ExecClient, error) {
				t.Fatal("preparation failure reached command")
				return nil, nil
			}}
			err := m.restoreMySQL(t.Context(), record, func(string) (agentv1.AgentControlServiceClient, error) {
				if phase == "control" {
					return nil, sentinel
				}
				return ctrl, nil
			}, func(*store.Storage) (Target, error) {
				switch phase {
				case "control":
					t.Fatal("control failure reached target")
				case "target":
					return nil, sentinel
				}
				return mysqlRestoreFetch{fetch: func(agentv1.AgentControlServiceClient, string) (string, func(), error) {
					return "", nil, sentinel
				}}, nil
			})
			if !errors.Is(err, sentinel) || MySQLRestoreObservation(err) != MySQLRestoreNotDispatched {
				t.Fatalf("unexpected error/status for preparation failure: %v", err)
			}
		})
	}
}
