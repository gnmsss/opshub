package backup

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"google.golang.org/grpc"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/store"
)

type mysqlPlanProbe struct {
	agentv1.AgentControlServiceClient
	exec    func(*agentv1.ExecRequest)
	cleanup int
}

var stoppedSyntheticDump = errors.New("synthetic dump stopped at protocol boundary")

func (f *mysqlPlanProbe) Exec(_ context.Context, r *agentv1.ExecRequest, _ ...grpc.CallOption) (agentv1.AgentControlService_ExecClient, error) {
	f.exec(r)
	return nil, stoppedSyntheticDump
}

func (f *mysqlPlanProbe) Remove(_ context.Context, r *agentv1.RemoveRequest, _ ...grpc.CallOption) (*agentv1.RemoveResponse, error) {
	if len(r.GetPaths()) == 1 && strings.HasPrefix(r.GetPaths()[0], "/tmp/opshub-backup-") {
		f.cleanup++
	}
	return &agentv1.RemoveResponse{}, nil
}

func TestMySQLBackupPlanKeepsManualAndScheduledInputs(t *testing.T) {
	for _, mode := range []string{"manual single", "scheduled all"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			m, spec, inst, dest := newDatabasePlanFixture(t, "mysql", 3306)
			var originalJobID int64
			if mode == "scheduled all" {
				originalJobID = 17
				spec.JobID = &originalJobID
				spec.Source.Database = ""
			}
			plan, err := m.prepareBackupPlan(ctx, spec)
			if err != nil {
				t.Fatal(err)
			}
			if spec.JobID != nil {
				originalJobID = 18
				if plan.spec.JobID == spec.JobID || *plan.spec.JobID != 17 {
					t.Fatal("scheduled worker did not freeze job ID")
				}
			}
			inst.Name, inst.Version = "new display name", "not proof of actual engine"
			if err := m.store.SaveDBInstance(ctx, &inst); err != nil {
				t.Fatal(err)
			}
			want := `--databases "$OPSHUB_DB"`
			if spec.Source.Database == "" {
				want = "--all-databases"
			}
			calls := 0
			probe := &mysqlPlanProbe{exec: func(req *agentv1.ExecRequest) {
				calls++
				argv := req.GetArgv()
				if len(argv) != 3 || !strings.Contains(argv[2], "mysqldump") || !strings.Contains(argv[2], want) ||
					strings.Contains(argv[2], "fixture-only-password") || !slices.Contains(req.GetEnv(), "OPSHUB_DBHOST=127.0.0.1") ||
					!slices.Contains(req.GetEnv(), "OPSHUB_DBPORT=3306") || !slices.Contains(req.GetEnv(), "OPSHUB_DB="+spec.Source.Database) {
					t.Fatal("dump lost frozen original or changed legacy scope")
				}
			}}
			rec := &store.BackupRecord{ID: 5, Label: "synthetic"}
			if err := m.executeBackupWithControl(ctx, plan, rec, func(id string) (agentv1.AgentControlServiceClient, error) {
				if id != spec.ServerID {
					t.Fatal("wrong synthetic Agent identity")
				}
				return probe, nil
			}); !errors.Is(err, errMySQLDumpUnconfirmed) || calls != 1 || probe.cleanup != 1 {
				t.Fatalf("expected one bounded protocol interception, got %v (%d,%d)", err, calls, probe.cleanup)
			}
			st, err := m.plannedBackupStorage(ctx, plan)
			if err != nil || *st != dest || rec.ArtifactSHA256 != "" || rec.StorageRevision != 0 {
				t.Fatal("fixture recorded imaginary SQL artifact evidence")
			}
		})
	}
}

func TestMySQLBackupPlanDriftBeforeDumpSkipsCleanupAndRetention(t *testing.T) {
	for _, tt := range []struct {
		name, edit    string
		duringControl bool
		controlFails  bool
		want          error
	}{
		{"precheck rejects source ABA", "source", false, false, errMySQLSourceChanged},
		{"precheck rejects storage ABA", "storage", false, false, errMySQLDestChanged},
		{"late source edit rejected", "source", true, false, errMySQLSourceChanged},
		{"late storage edit rejected", "storage", true, false, errMySQLDestChanged},
		{"late deletion rejected", "delete", true, false, errMySQLSourceChanged},
		{"late storage edit plus unavailable Agent", "storage", true, true, errMySQLDestChanged},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := t.Context()
			m, spec, inst, dest := newDatabasePlanFixture(t, "mysql", 3306)
			job := store.BackupJob{Name: "synthetic", ServerID: spec.ServerID, Kind: spec.Kind, Source: spec.Source,
				StorageID: dest.ID, Schedule: store.Schedule{Kind: "daily"}, Keep: 1}
			if err := m.store.SaveJob(ctx, &job); err != nil {
				t.Fatal(err)
			}
			spec.JobID = &job.ID
			plan, err := m.prepareBackupPlan(ctx, spec)
			if err != nil {
				t.Fatal(err)
			}
			newRow := func(status string, n int64) *store.BackupRecord {
				t.Helper()
				r := &store.BackupRecord{JobID: spec.JobID, ServerID: spec.ServerID, Kind: spec.Kind, Source: spec.Source,
					StorageID: dest.ID, Status: status, StartedAt: n}
				if status == "success" {
					r.Size, r.Location, r.FinishedAt = 1, "/synthetic/prior.sql.gz", n
				}
				if err := m.store.SaveRecord(ctx, r); err != nil {
					t.Fatal(err)
				}
				return r
			}
			oldOne, oldTwo := newRow("success", 1), newRow("success", 2)
			rec := newRow("running", 3)
			edit := func() {
				t.Helper()
				switch tt.edit {
				case "source":
					changed := inst
					changed.Host = "127.0.0.2"
					if err := m.store.SaveDBInstance(ctx, &changed); err != nil {
						t.Fatal(err)
					}
					if !tt.duringControl {
						if err := m.store.SaveDBInstance(ctx, &inst); err != nil {
							t.Fatal(err)
						}
					}
				case "storage":
					changed, original := dest, dest
					changed.Config.Dir = "/synthetic/new-destination"
					if err := m.store.SaveStorage(ctx, &changed); err != nil {
						t.Fatal(err)
					}
					if !tt.duringControl {
						if err := m.store.SaveStorage(ctx, &original); err != nil {
							t.Fatal(err)
						}
					}
				case "delete":
					if err := m.store.DeleteDBInstance(ctx, inst.ID); err != nil {
						t.Fatal(err)
					}
				}
			}
			if !tt.duringControl {
				edit()
			}
			probe := &mysqlPlanProbe{exec: func(*agentv1.ExecRequest) { t.Fatal("configuration drift reached dump dispatch") }}
			controlCalls := 0
			err = m.executeBackupWithControl(ctx, plan, rec, func(string) (agentv1.AgentControlServiceClient, error) {
				controlCalls++
				if tt.duringControl {
					edit()
				}
				if tt.controlFails {
					return nil, stoppedSyntheticDump
				}
				return probe, nil
			})
			expectedCalls := 0
			if tt.duringControl {
				expectedCalls = 1
			}
			if !errors.Is(err, tt.want) || probe.cleanup != 0 || controlCalls != expectedCalls {
				t.Fatalf("drift rejected incorrectly or reached cleanup: %v", err)
			}
			// Now the database change is visible even at worker entry. The
			// production finalizer must record failure without a nil-Hub touch
			// (dump or retention) or changing either previous artifact record.
			m.run(ctx, plan, rec)
			got, err := m.store.GetRecord(ctx, rec.ID)
			if err != nil || got.Status != "failed" || got.Error != tt.want.Error() || got.ArtifactSHA256 != "" ||
				got.StorageRevision != 0 || got.Location != "" || got.Size != 0 {
				t.Fatal("expected failed attempt with no asserted archive evidence")
			}
			for _, old := range []*store.BackupRecord{oldOne, oldTwo} {
				after, err := m.store.GetRecord(ctx, old.ID)
				if err != nil || after.Status != old.Status || after.Location != old.Location || after.Size != old.Size {
					t.Fatal("scope drift ran retention on a previous backup")
				}
			}
		})
	}
}
