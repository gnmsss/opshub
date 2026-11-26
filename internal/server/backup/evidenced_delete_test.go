package backup

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/store"
)

type evidencedDeleteProbe struct {
	agentv1.AgentControlServiceClient
	paths [][]string
	err   error
}

func (p *evidencedDeleteProbe) Remove(_ context.Context, request *agentv1.RemoveRequest, _ ...grpc.CallOption) (*agentv1.RemoveResponse, error) {
	p.paths = append(p.paths, slices.Clone(request.GetPaths()))
	if p.err != nil {
		return nil, p.err
	}
	return &agentv1.RemoveResponse{}, nil
}

func TestEvidencedDirectoryDeleteChecksOriginalStorage(t *testing.T) {
	for _, tc := range []struct {
		name         string
		published    bool
		late         bool
		failure      bool
		wantControls int
		wantRemoves  int
	}{
		{"unchanged", true, false, false, 1, 1},
		{"legacy directory after location edit", false, false, false, 1, 1},
		{"location changed", true, false, false, 0, 0},
		{"type changed", true, false, false, 0, 0},
		{"same values new revision", true, false, false, 0, 0},
		{"wrong lexical root", true, false, false, 0, 0},
		{"changed during control", true, true, false, 1, 0},
		{"ABA during control", true, true, false, 1, 0},
		{"remove acknowledgement lost", true, false, true, 1, 1},
	} {
		for _, automatic := range []bool{false, true} {
			mode := "manual"
			if automatic {
				mode = "retention"
			}
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				ctx := t.Context()
				m, spec, _, storage := newDatabasePlanFixture(t, "mysql", 3306)
				source := store.BackupSource{Path: "/synthetic/source"}
				job := store.BackupJob{Name: "synthetic dir job", ServerID: spec.ServerID, Kind: "dir", Source: source,
					StorageID: storage.ID, Schedule: store.Schedule{Kind: "daily"}, Keep: 1}
				if err := m.store.SaveJob(ctx, &job); err != nil {
					t.Fatal(err)
				}
				save := func(started int64, archiveLocation string, evidence bool) store.BackupRecord {
					t.Helper()
					r := store.BackupRecord{JobID: &job.ID, ServerID: spec.ServerID, Kind: "dir", Source: source, StorageID: storage.ID,
						Status: "running", StartedAt: started, Label: "synthetic"}
					if err := m.store.SaveRecord(ctx, &r); err != nil {
						t.Fatal(err)
					}
					b := syntheticTarGzip(t, "synthetic artifact")
					r.Status, r.Location, r.Size, r.FinishedAt = "success", archiveLocation, int64(len(b)), started+1
					if evidence {
						r.ArtifactSHA256, r.StorageRevision = fmt.Sprintf("%x", sha256.Sum256(b)), storage.Revision
					}
					if err := m.store.SaveRecord(ctx, &r); err != nil {
						t.Fatal(err)
					}
					return r
				}
				location := "/synthetic/original/host/dir/old.tar.gz"
				if tc.name == "wrong lexical root" {
					location = "/synthetic/original-other/old.tar.gz"
				}
				selected := save(1, location, tc.published)
				latest := save(3, "/synthetic/original/host/dir/new.tar.gz", tc.published)
				edit := func() {
					t.Helper()
					cfg := storage
					switch tc.name {
					case "location changed", "legacy directory after location edit", "changed during control", "ABA during control":
						cfg.Config.Dir = "/synthetic/other"
					case "type changed":
						cfg.Type = "s3" // must be denied before resolving a target or any external API
					}
					if err := m.store.SaveStorage(ctx, &cfg); err != nil {
						t.Fatal(err)
					}
					if tc.name == "ABA during control" {
						original := storage
						if err := m.store.SaveStorage(ctx, &original); err != nil {
							t.Fatal(err)
						}
					}
				}
				if tc.name == "type changed" || tc.name == "location changed" || tc.name == "same values new revision" ||
					tc.name == "legacy directory after location edit" {
					edit()
				}
				probe := &evidencedDeleteProbe{}
				if tc.failure {
					probe.err = status.Error(codes.Unavailable, "synthetic lost acknowledgement")
				}
				resolves := 0
				controller := func(id string) (agentv1.AgentControlServiceClient, error) {
					resolves++
					if id != spec.ServerID {
						t.Fatal("unexpected control target")
					}
					if tc.late {
						edit()
					}
					return probe, nil
				}
				run := func() error {
					if automatic {
						m.applyRetentionWithControl(ctx, job.ID, controller)
						return nil
					}
					return m.deleteRecordWithControl(ctx, &selected, controller)
				}
				err := run()
				if !automatic {
					switch {
					case tc.wantRemoves == 0 && !errors.Is(err, errDeleteBackupStorageChanged):
						t.Fatalf("manual deletion mismatch returned %v", err)
					case tc.failure && !errors.Is(err, probe.err):
						t.Fatalf("manual deletion failure changed: %v", err)
					case tc.wantRemoves == 1 && !tc.failure && err != nil:
						t.Fatal(err)
					}
				}
				if resolves != tc.wantControls || len(probe.paths) != tc.wantRemoves ||
					(tc.wantRemoves == 1 && !slices.Equal(probe.paths[0], []string{location})) {
					t.Fatalf("unwanted resolution, retry or path: controls=%d removals=%v", resolves, probe.paths)
				}
				checkKeep := func() {
					t.Helper()
					row, err := m.store.GetRecord(ctx, selected.ID)
					if err != nil || row.Location != selected.Location || row.Size != selected.Size ||
						row.ArtifactSHA256 != selected.ArtifactSHA256 || row.StorageRevision != selected.StorageRevision || row.Status != "success" {
						t.Fatal("unconfirmed/deferred deletion removed or relabeled record")
					}
				}
				if tc.failure || tc.wantRemoves == 0 {
					checkKeep()
				} else if _, err := m.store.GetRecord(ctx, selected.ID); !errors.Is(err, store.ErrNotFound) {
					t.Fatal("confirmed deletion did not remove the old record")
				}
				if tc.wantRemoves == 0 {
					// A later request or retention run must not dispatch
					// even after values revert; the revision is now newer.
					_ = run()
					if resolves != tc.wantControls || len(probe.paths) != 0 {
						t.Fatal("operation retried on a different storage version")
					}
					checkKeep()
				}
				if row, err := m.store.GetRecord(ctx, latest.ID); err != nil || row.Status != "success" {
					t.Fatal("newest backup did not survive")
				}
			})
		}
	}
}
