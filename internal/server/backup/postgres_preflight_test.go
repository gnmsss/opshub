package backup

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"
	"testing"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/store"
)

func pgPreflightGzip(t *testing.T, body string) []byte {
	t.Helper()
	var out bytes.Buffer
	z := gzip.NewWriter(&out)
	if _, err := io.WriteString(z, body); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func makePubEvidence(b []byte) store.PostgresPublicationEvidence {
	return store.PostgresPublicationEvidence{Bytes: int64(len(b)), SHA256: fmt.Sprintf("%x", sha256.Sum256(b))}
}

func TestPostgresPreflightArchiveBounds(t *testing.T) {
	body := "-- synthetic PostgreSQL fixture\nSELECT 1;\n"
	valid := pgPreflightGzip(t, body)
	other := slices.Clone(valid)
	// Set the gzip XFL field, retaining a valid same-length gzip stream.
	other[8] ^= 1
	invalidCRC := slices.Clone(valid)
	invalidCRC[len(invalidCRC)-8] ^= 1
	joined := append(slices.Clone(valid), valid...)
	extra := append(slices.Clone(valid), 0, 1)
	for _, c := range []struct {
		name         string
		bytes, match []byte
		exp          int64
		want         bool
	}{
		{"exact", valid, valid, int64(len(body)), true},
		{"intact but different same-length compressed bytes", other, valid, 256, false},
		{"truncated", valid[:len(valid)-1], valid, 256, false},
		{"incorrect checksum even if digest matched", invalidCRC, invalidCRC, 256, false},
		{"matching digest for two members still denied", joined, joined, 256, false},
		{"matching digest including trailing data still denied", extra, extra, 256, false},
		{"expanded overrun", valid, valid, int64(len(body) - 1), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := checkPostgresArchive(t.Context(), bytes.NewReader(c.bytes), makePubEvidence(c.match), c.exp)
			if (err == nil) != c.want {
				t.Fatalf("unexpected archive verification: %v", err)
			}
		})
	}
}

type pgPreflightReadFunc func([]byte) (n int, err error)

func (r pgPreflightReadFunc) Read(b []byte) (int, error) { return r(b) }

func TestPostgresPreflightRealScopeAndNoImplicitDispatch(t *testing.T) {
	for _, scenario := range []string{"match", "wrong target", "changed source", "changed storage", "changed during inspection", "old success", "lost receipt"} {
		t.Run(scenario, func(t *testing.T) {
			m, spec, inst, target := newPostgresPlanFixture(t)
			ctx := t.Context()
			compressed := pgPreflightGzip(t, "-- fixture; contents intentionally not parsed or executed")
			want := makePubEvidence(compressed)
			var id int64
			if scenario == "old success" {
				r := store.BackupRecord{ServerID: spec.ServerID, Kind: "postgres", Source: spec.Source, StorageID: spec.StorageID,
					Status: "success", StartedAt: 1, FinishedAt: 2, Size: want.Bytes, Location: "/synthetic/old.sql.gz"}
				if err := m.store.SaveRecord(ctx, &r); err != nil {
					t.Fatal(err)
				}
				id = r.ID
			} else {
				got, err := m.publishPostgresOnControl(ctx, spec, func(_ string) (agentv1.AgentControlServiceClient, context.Context, error) {
					return postgresPublicationFixture{exec: func(*agentv1.ExecRequest) (agentv1.AgentControlService_ExecClient, error) {
						receipt := fmt.Sprintf("%s%d:%s\n", postgresPublicationMarker, want.Bytes, want.SHA256)
						if scenario == "lost receipt" {
							return &artifactExecStream{frames: artifactExecReply(0, receipt).frames[:1]}, nil
						}
						return artifactExecReply(0, receipt), nil
					}}, ctx, nil
				})
				if got <= 0 || (err != nil) != (scenario == "lost receipt") {
					t.Fatal("fixture did not establish expected publication state")
				}
				id = got
			}
			req := store.PostgresPublicationTarget{RecordID: id, ServerID: spec.ServerID, InstanceID: inst.ID, StorageID: target.ID, Database: spec.Source.Database}
			switch scenario {
			case "wrong target":
				req.Database += "other"
			case "changed source":
				inst.Port++
				if err := m.store.SaveDBInstance(ctx, &inst); err != nil {
					t.Fatal(err)
				}
			case "changed storage":
				target.Config.Dir += "-other"
				if err := m.store.SaveStorage(ctx, &target); err != nil {
					t.Fatal(err)
				}
			}
			read := false
			raw := bytes.NewReader(compressed)
			check := m.preflightPostgresArchive(ctx, req, pgPreflightReadFunc(func(b []byte) (int, error) {
				if !read && scenario == "changed during inspection" {
					target.Config.Dir += "-raced"
					if err := m.store.SaveStorage(ctx, &target); err != nil {
						t.Fatal(err)
					}
				}
				read = true
				return raw.Read(b)
			}))
			if scenario == "match" {
				if check != nil || !read {
					t.Fatal("matching evidence not accepted")
				}
			} else if !errors.Is(check, errPostgresPreflightEvidence) || read != (scenario == "changed during inspection") {
				t.Fatalf("inconsistent evidence handling: %v; read=%v", check, read)
			}
		})
	}
}
