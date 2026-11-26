package hub

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	entitlementapp "opshub/internal/modules/entitlement/app"
	entitlementdomain "opshub/internal/modules/entitlement/domain"
	entitlementinfra "opshub/internal/modules/entitlement/infra"
	"opshub/internal/server/store"
)

type spyQuotaGuard struct {
	inner entitlementdomain.QuotaGuard
	calls atomic.Int32
}

func (s *spyQuotaGuard) CheckCanAdd(ctx context.Context, r entitlementdomain.QuotaResource) error {
	s.calls.Add(1)
	return s.inner.CheckCanAdd(ctx, r)
}
func (s *spyQuotaGuard) CheckCanAddN(ctx context.Context, r entitlementdomain.QuotaResource, delta int) error {
	s.calls.Add(1)
	return s.inner.CheckCanAddN(ctx, r, delta)
}
func (s *spyQuotaGuard) PrepareAdmission(ctx context.Context, r entitlementdomain.QuotaResource, delta int) (func(used int) error, error) {
	s.calls.Add(1)
	return s.inner.PrepareAdmission(ctx, r, delta)
}

func TestHubRegisterQuotaGuardAndConcurrency(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "hub_quota.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	ctx := context.Background()
	u, err := st.CreateUser(ctx, "admin", "unused")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	adapter := entitlementinfra.NewStoreAdapter(st)
	entSvc := entitlementapp.NewService(entitlementapp.Config{}, nil, adapter, adapter)
	spy := &spyQuotaGuard{inner: entSvc}
	h := New(st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h.SetQuotaGuard(spy)

	// Register 2 hosts sequentially
	var firstServerID string
	for i := 0; i < 2; i++ {
		tok, _, err := st.CreateEnrollToken(ctx, u.ID, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := h.Register(ctx, &agentv1.RegisterRequest{Token: tok, Host: &agentv1.HostInfo{Hostname: "host"}})
		if err != nil {
			t.Fatalf("register #%d failed: %v", i+1, err)
		}
		if i == 0 {
			firstServerID = resp.GetAgentId()
		}
	}

	// Concurrently race 5 valid tokens for the 1 remaining CE host slot (limit=3)
	const racers = 5
	tokens := make([]string, racers)
	for i := range tokens {
		tok, _, err := st.CreateEnrollToken(ctx, u.ID, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		tokens[i] = tok
	}

	start := make(chan struct{})
	results := make([]error, racers)
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			_, results[idx] = h.Register(ctx, &agentv1.RegisterRequest{
				Token: tokens[idx],
				Host:  &agentv1.HostInfo{Hostname: "racer"},
			})
		}(i)
	}
	close(start)
	wg.Wait()

	succeeded := 0
	exhausted := 0
	var rejectedToken string
	for i, err := range results {
		if err == nil {
			succeeded++
			continue
		}
		if status.Code(err) == codes.ResourceExhausted {
			exhausted++
			if rejectedToken == "" {
				rejectedToken = tokens[i]
			}
			continue
		}
		t.Fatalf("unexpected error from concurrent Register: %v", err)
	}
	if succeeded != 1 || exhausted != racers-1 {
		t.Fatalf("expected 1 success and %d ResourceExhausted, got succeeded=%d exhausted=%d", racers-1, succeeded, exhausted)
	}
	count, err := st.CountServers(ctx)
	if err != nil || count != 3 {
		t.Fatalf("expected exactly 3 registered servers, got count=%d err=%v", count, err)
	}

	// Fake/unauthenticated token at full CE quota MUST return Unauthenticated and NEVER invoke QuotaGuard
	callsBefore := spy.calls.Load()
	_, err = h.Register(ctx, &agentv1.RegisterRequest{Token: "forged-token-probe", Host: &agentv1.HostInfo{Hostname: "probe"}})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("fake token expected Unauthenticated, got %v", err)
	}
	if spy.calls.Load() != callsBefore {
		t.Fatalf("fake token triggered QuotaGuard (%d -> %d)", callsBefore, spy.calls.Load())
	}

	// Rejected valid token must NOT have been consumed; after deleting 1 host, that same token succeeds!
	valid, err := st.ValidateEnrollToken(ctx, rejectedToken)
	if err != nil || !valid {
		t.Fatalf("expected rejected valid token to remain unconsumed, valid=%v err=%v", valid, err)
	}
	if err := st.DeleteServer(ctx, firstServerID); err != nil {
		t.Fatalf("DeleteServer: %v", err)
	}
	if _, err := h.Register(ctx, &agentv1.RegisterRequest{Token: rejectedToken, Host: &agentv1.HostInfo{Hostname: "reused-after-free"}}); err != nil {
		t.Fatalf("expected unconsumed token to succeed after slot freed, got %v", err)
	}
}
