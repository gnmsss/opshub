package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestEnrollTokenSingleUseAndExpiry(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	u, _ := s.CreateUser(ctx, "admin", "hash")

	tok, _, _ := s.CreateEnrollToken(ctx, u.ID, time.Hour)
	srv, secret, err := s.RegisterServer(ctx, tok, HostInfo{Hostname: "web-1"})
	if err != nil {
		t.Fatal(err)
	}
	if srv.Name != "web-1" || secret == "" {
		t.Fatalf("unexpected server %+v", srv)
	}
	if _, _, err := s.RegisterServer(ctx, tok, HostInfo{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("token reuse: want ErrNotFound, got %v", err)
	}

	expired, _, _ := s.CreateEnrollToken(ctx, u.ID, -time.Second)
	if _, _, err := s.RegisterServer(ctx, expired, HostInfo{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired token: want ErrNotFound, got %v", err)
	}

	got, _ := s.GetServer(ctx, srv.ID)
	if got.SecretHash != HashToken(secret) {
		t.Fatal("secret must be stored hashed")
	}
}

func TestChangePasswordRevokesOtherSessions(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	u, _ := s.CreateUser(ctx, "admin", "old")
	mine, _ := s.CreateSession(ctx, u.ID, time.Hour)
	other, _ := s.CreateSession(ctx, u.ID, time.Hour)

	if err := s.ChangePassword(ctx, u.ID, "new", mine); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UserBySession(ctx, mine); err != nil {
		t.Fatalf("own session should survive: %v", err)
	}
	if _, err := s.UserBySession(ctx, other); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other session should be revoked, got %v", err)
	}
	got, _ := s.UserByUsername(ctx, "admin")
	if got.PasswordHash != "new" {
		t.Fatal("password not updated")
	}
}

func TestExpiredSessionRejected(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	u, _ := s.CreateUser(ctx, "admin", "x")
	tok, _ := s.CreateSession(ctx, u.ID, -time.Second)
	if _, err := s.UserBySession(ctx, tok); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound for expired session, got %v", err)
	}
}

func TestMetricsBucketingAndCascade(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	u, _ := s.CreateUser(ctx, "admin", "x")
	tok, _, _ := s.CreateEnrollToken(ctx, u.ID, time.Hour)
	srv, _, _ := s.RegisterServer(ctx, tok, HostInfo{})

	base := time.Now().Add(-30*time.Minute).Unix() / 600 * 600 // aligned to 10 min
	for i := int64(0); i < 10; i++ {
		if err := s.InsertMetric(ctx, srv.ID, MetricPoint{TS: base + i*60, CPU: float64(i)}); err != nil {
			t.Fatal(err)
		}
	}
	pts, err := s.QueryMetrics(ctx, srv.ID, time.Unix(base, 0), 300)
	if err != nil {
		t.Fatal(err)
	}
	// 10 minutes in 5-minute buckets -> 2 points averaging 0..4 and 5..9.
	if len(pts) != 2 || pts[0].CPU != 2 || pts[1].CPU != 7 {
		t.Fatalf("unexpected buckets: %+v", pts)
	}

	if err := s.DeleteServer(ctx, srv.ID); err != nil {
		t.Fatal(err)
	}
	pts, _ = s.QueryMetrics(ctx, srv.ID, time.Unix(0, 0), 60)
	if len(pts) != 0 {
		t.Fatal("metrics should be deleted with the server")
	}
}
