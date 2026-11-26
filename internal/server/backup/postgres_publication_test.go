package backup

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os/exec"
	"path"
	"slices"
	"strings"
	"testing"

	agentv1 "opshub/gen/opshub/agent/v1"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type postgresPublicationFixture struct {
	agentv1.AgentControlServiceClient
	exec func(*agentv1.ExecRequest) (agentv1.AgentControlService_ExecClient, error)
}

func (f postgresPublicationFixture) Exec(_ context.Context, req *agentv1.ExecRequest, _ ...grpc.CallOption) (agentv1.AgentControlService_ExecClient, error) {
	return f.exec(req)
}

type postgresPublicationFailedTrailer struct{ *artifactExecStream }

func (f postgresPublicationFailedTrailer) Recv() (*agentv1.ExecResponse, error) {
	frame, err := f.artifactExecStream.Recv()
	if err == io.EOF {
		return nil, status.Error(codes.Unavailable, "synthetic transport ended without clean completion")
	}
	return frame, err
}

func TestPostgresPublicationStaticShellSyntax(t *testing.T) {
	// Syntax checking only. No shell expansion, pg_dump or production
	// tooling runs, and no data or credentials are supplied.
	if out, err := exec.CommandContext(t.Context(), "/bin/sh", "-n", "-c", publishPostgresArchive).CombinedOutput(); err != nil {
		t.Fatalf("invalid static command syntax: %s (%v)", out, err)
	}
}

func TestPostgresPublicationSingleRPCAndReceipt(t *testing.T) {
	sample := []byte("only the fixture knows these synthetic archive bytes")
	hash := fmt.Sprintf("%x", sha256.Sum256(sample))
	for _, scenario := range []string{"confirmed", "marker then lost", "nonzero", "failed trailers", "oversize", "truncated", "unexpected stderr"} {
		t.Run(scenario, func(t *testing.T) {
			m, spec, _, dest := newPostgresPlanFixture(t)
			resolves, calls := 0, 0
			var filename string
			var recordID int64
			ctrl := postgresPublicationFixture{exec: func(req *agentv1.ExecRequest) (agentv1.AgentControlService_ExecClient, error) {
				calls++
				if !slices.Equal(req.GetArgv(), []string{"/bin/sh", "-c", publishPostgresArchive}) || string(req.GetStdin()) != "fixture-only-password\n" ||
					req.GetTimeoutSeconds() != 21600 || req.GetDir() != "/" {
					t.Fatal("expected only the fixed bounded publish RPC")
				}
				for _, entry := range []string{"OPSHUB_DB=fixture_db", "OPSHUB_DBPORT=5432", "OPSHUB_DBUSER=synthetic_user",
					"OPSHUB_BACKUP_DIR=" + dest.Config.Dir} {
					if !slices.Contains(req.GetEnv(), entry) {
						t.Fatal("wrong frozen environment")
					}
				}
				for _, entry := range req.GetEnv() {
					if strings.Contains(entry, "fixture-only-password") {
						t.Fatal("credential leaked into process environment arguments")
					}
					if v, ok := strings.CutPrefix(entry, "OPSHUB_ARCHIVE="); ok {
						filename = v
					}
				}
				rows, err := m.store.ListRecords(t.Context(), 0, 2)
				if err != nil || len(rows) != 1 || rows[0].Status != "running" || rows[0].Size != 0 || rows[0].Location != "" ||
					!strings.HasPrefix(filename, "opshub-postgres-") || path.Base(filename) != filename {
					t.Fatal("RPC not bound to one reserved running record")
				}
				recordID = rows[0].ID
				ack := fmt.Sprintf("%s%d:%s\n", postgresPublicationMarker, len(sample), hash)
				switch scenario {
				case "marker then lost":
					return &artifactExecStream{frames: artifactExecReply(0, ack).frames[:1]}, nil
				case "nonzero":
					return artifactExecReply(1, ack), nil
				case "failed trailers":
					return postgresPublicationFailedTrailer{artifactExecReply(0, ack)}, nil
				case "oversize":
					return artifactExecReply(0, fmt.Sprintf("%s1073741825:%s\n", postgresPublicationMarker, hash)), nil
				case "truncated":
					return artifactExecReply(0, ack[:len(ack)-4]), nil
				case "unexpected stderr":
					s := artifactExecReply(0, ack)
					s.frames = append([]*agentv1.ExecResponse{{Payload: &agentv1.ExecResponse_Stderr{Stderr: []byte("synthetic forbidden detail")}}}, s.frames...)
					return s, nil
				default:
					return artifactExecReply(0, ack), nil
				}
			}}
			id, err := m.publishPostgresOnControl(t.Context(), spec, func(target string) (agentv1.AgentControlServiceClient, context.Context, error) {
				resolves++
				if target != spec.ServerID {
					t.Fatal("publication resolved other Agent")
				}
				return ctrl, t.Context(), nil
			})
			if resolves != 1 || calls != 1 || id != recordID || id <= 0 {
				t.Fatal("unexpected retry, connection replacement or record binding")
			}
			r, getErr := m.store.GetRecord(t.Context(), id)
			if getErr != nil || r.ArtifactSHA256 != "" || r.StorageRevision != 0 {
				t.Fatal("record used directory evidence fields")
			}
			if scenario == "confirmed" {
				if err != nil || r.Status != "success" || r.Location != path.Join(dest.Config.Dir, filename) || r.Size != int64(len(sample)) {
					t.Fatal("valid synchronous publication receipt was not settled")
				}
			} else if err == nil || r.Status != "failed" || r.Location != "" || r.Size != 0 || strings.Contains(r.Error, "forbidden detail") {
				t.Fatal("uncertain publication created false success or leaked stderr")
			}
		})
	}
}

func TestPostgresPublicationRejectsUnsupportedOrStaleBeforeRPC(t *testing.T) {
	for _, scenario := range []string{"all databases", "scheduled", "object store", "outside loopback"} {
		t.Run(scenario, func(t *testing.T) {
			m, spec, instance, dest := newPostgresPlanFixture(t)
			switch scenario {
			case "all databases":
				spec.Source.Database = ""
			case "scheduled":
				job := int64(1)
				spec.JobID = &job
			case "object store":
				dest.Type = "s3"
				if err := m.store.SaveStorage(t.Context(), &dest); err != nil {
					t.Fatal(err)
				}
			case "outside loopback":
				instance.Host = "192.0.2.1"
				if err := m.store.SaveDBInstance(t.Context(), &instance); err != nil {
					t.Fatal(err)
				}
			}
			id, err := m.publishPostgresOnControl(t.Context(), spec, func(_ string) (agentv1.AgentControlServiceClient, context.Context, error) {
				t.Fatal("ineligible target was selected")
				return nil, nil, nil
			})
			if err == nil || id != 0 {
				t.Fatal("unexpected successful reservation")
			}
			r, err := m.store.ListRecords(t.Context(), 0, 10)
			if err != nil || len(r) != 0 {
				t.Fatal("denied plan recorded a job")
			}
		})
	}
}

func TestPostgresPublicationNeverUsesRetiredOrChangedControl(t *testing.T) {
	for _, scenario := range []string{"retired tunnel", "changed source", "changed destination"} {
		t.Run(scenario, func(t *testing.T) {
			m, spec, instance, dest := newPostgresPlanFixture(t)
			id, err := m.publishPostgresOnControl(t.Context(), spec, func(target string) (agentv1.AgentControlServiceClient, context.Context, error) {
				life := t.Context()
				switch scenario {
				case "retired tunnel":
					child, cancel := context.WithCancel(life)
					cancel()
					life = child
				case "changed source":
					instance.Port++
					if err := m.store.SaveDBInstance(t.Context(), &instance); err != nil {
						t.Fatal(err)
					}
				case "changed destination":
					dest.Config.Dir += "-changed"
					if err := m.store.SaveStorage(t.Context(), &dest); err != nil {
						t.Fatal(err)
					}
				}
				return postgresPublicationFixture{exec: func(*agentv1.ExecRequest) (agentv1.AgentControlService_ExecClient, error) {
					t.Fatal("revoked transport or stale configuration reached dispatch")
					return nil, nil
				}}, life, nil
			})
			if id <= 0 || err == nil {
				t.Fatal("did not preserve the reserved attempt")
			}
			r, err := m.store.GetRecord(t.Context(), id)
			if err != nil || r.Status != "failed" || r.Size != 0 || r.Location != "" {
				t.Fatal("no dispatch must never result in successful publication")
			}
		})
	}
}
