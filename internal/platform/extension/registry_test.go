package extension

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	auditdomain "opshub/internal/modules/audit/domain"
)

type stubGate struct{}

func (stubGate) Evaluate(_ context.Context, _ auditdomain.ChangeProposal) (auditdomain.GateDecision, error) {
	return auditdomain.GateDecision{Action: auditdomain.GateRequireApproval, ProposalID: "prop-42"}, nil
}

type stubExt struct {
	name     string
	shutdown *bool
}

func (s stubExt) Name() string { return s.name }
func (s stubExt) Register(_ context.Context, reg *Registry) error {
	reg.SetChangeGate(stubGate{})
	reg.AddNavItem(NavItem{ID: "approvals", Label: "审批中心", Path: "/approvals", Badge: "EE"})
	reg.AddRouteRegistrar(func(mux *http.ServeMux) {
		mux.HandleFunc("GET /api/ee/ping", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})
	})
	reg.AddShutdownHook(func(_ context.Context) error {
		*s.shutdown = true
		return nil
	})
	return nil
}

func TestRegistryLifecycle(t *testing.T) {
	reg := NewRegistry()

	// Default CE ChangeGate allows everything.
	dec, err := reg.ChangeGate().Evaluate(context.Background(), auditdomain.ChangeProposal{Action: "firewall.update"})
	if err != nil || dec.Action != auditdomain.GateAllow {
		t.Fatalf("expected default noop allow, got %+v err=%v", dec, err)
	}

	var shut bool
	ext := stubExt{name: "ee-stub", shutdown: &shut}
	if err := reg.Register(context.Background(), ext); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := reg.Register(context.Background(), ext); !errors.Is(err, ErrDuplicateExtension) {
		t.Fatalf("expected ErrDuplicateExtension, got %v", err)
	}

	dec, err = reg.ChangeGate().Evaluate(context.Background(), auditdomain.ChangeProposal{Action: "firewall.update"})
	if err != nil || dec.Action != auditdomain.GateRequireApproval || dec.ProposalID != "prop-42" {
		t.Fatalf("expected stub approval gate, got %+v err=%v", dec, err)
	}
	if items := reg.ExtraNavItems(); len(items) != 1 || items[0].ID != "approvals" {
		t.Fatalf("unexpected nav items: %+v", items)
	}

	mux := http.NewServeMux()
	reg.MountRoutes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/ee/ping", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("extension route status=%d want 200", rec.Code)
	}

	if err := reg.Shutdown(context.Background()); err != nil || !shut {
		t.Fatalf("expected shutdown hook to run, shut=%v err=%v", shut, err)
	}
}

type failingExt struct {
	shutdownCalled *bool
}

func (failingExt) Name() string { return "failing-ext" }
func (f failingExt) Register(_ context.Context, reg *Registry) error {
	reg.SetChangeGate(stubGate{})
	reg.AddNavItem(NavItem{ID: "partial", Label: "Partial", Path: "/partial"})
	reg.AddRouteRegistrar(func(mux *http.ServeMux) {
		mux.HandleFunc("GET /api/ee/partial", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})
	})
	reg.AddShutdownHook(func(_ context.Context) error {
		*f.shutdownCalled = true
		return nil
	})
	return errors.New("registration failed mid-way")
}

func TestRegistryAtomicRollbackOnFailure(t *testing.T) {
	reg := NewRegistry()
	var shutCalled bool
	if err := reg.Register(context.Background(), failingExt{shutdownCalled: &shutCalled}); err == nil {
		t.Fatalf("expected Register to fail")
	}
	if len(reg.Names()) != 0 {
		t.Fatalf("failed extension leaked into Names(): %+v", reg.Names())
	}
	if len(reg.ExtraNavItems()) != 0 {
		t.Fatalf("failed extension leaked nav items: %+v", reg.ExtraNavItems())
	}
	dec, err := reg.ChangeGate().Evaluate(context.Background(), auditdomain.ChangeProposal{Action: "site.reload"})
	if err != nil || dec.Action != auditdomain.GateAllow {
		t.Fatalf("failed extension overwrote ChangeGate: %+v err=%v", dec, err)
	}
	mux := http.NewServeMux()
	reg.MountRoutes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/ee/partial", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("failed extension leaked route, status=%d", rec.Code)
	}
	if err := reg.Shutdown(context.Background()); err != nil || shutCalled {
		t.Fatalf("failed extension leaked shutdown hook: called=%v err=%v", shutCalled, err)
	}
}

func TestRegistryFeatureFilteredNavItems(t *testing.T) {
	reg := NewRegistry()
	reg.AddNavItem(NavItem{ID: "always", Label: "Always", Path: "/always"})
	reg.AddNavItem(NavItem{ID: "approvals", Label: "Approvals", Path: "/approvals", RequiredFeature: "approval_gate"})
	reg.AddNavItem(NavItem{ID: "cluster", Label: "HA Cluster", Path: "/cluster", RequiredFeature: "ha_cluster"})

	ceItems := reg.NavItems(func(string) bool { return false })
	if len(ceItems) != 1 || ceItems[0].ID != "always" {
		t.Fatalf("expected only unfiltered nav item in CE, got %+v", ceItems)
	}
	eeItems := reg.NavItems(func(f string) bool { return f == "ha_cluster" })
	if len(eeItems) != 2 || eeItems[0].ID != "always" || eeItems[1].ID != "cluster" {
		t.Fatalf("expected always+cluster nav items, got %+v", eeItems)
	}
}
