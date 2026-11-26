package ha

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	platformdb "opshub/internal/platform/db"
)

func TestLocalElectorImmediateLeadership(t *testing.T) {
	el := NewLocalElector("local-1")
	if el.NodeID() != "local-1" {
		t.Fatalf("NodeID=%q", el.NodeID())
	}

	lease, ok, err := el.AcquireLease(context.Background(), LeaseCronScheduler, 10*time.Second)
	if err != nil || !ok || lease.FencingToken != 1 {
		t.Fatalf("AcquireLease: lease=%+v ok=%v err=%v", lease, ok, err)
	}
	if !el.IsLeader(LeaseCronScheduler) {
		t.Fatal("expected IsLeader true")
	}

	ctx, cancel := context.WithCancel(context.Background())
	ran := make(chan struct{})
	go el.RunAsLeader(ctx, LeaseBackupLoop, func(lctx context.Context) {
		close(ran)
		<-lctx.Done()
	})
	<-ran
	if !el.IsLeader(LeaseBackupLoop) {
		t.Fatal("expected IsLeader true while running")
	}
	cancel()

	if err := el.Heartbeat(context.Background(), ClusterNode{Hostname: "local-host", Version: "2.0"}); err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	nodes, err := el.ListNodes(context.Background(), time.Now().Add(-time.Minute))
	if err != nil || len(nodes) != 1 || nodes[0].NodeID != "local-1" {
		t.Fatalf("ListNodes: %+v err=%v", nodes, err)
	}
}

func runMultiContenderElectionTest(t *testing.T, db *platformdb.DB) {
	t.Helper()
	ctx := context.Background()

	e1 := NewDBElector(db, DBConfig{NodeID: "replica-a", LeaseTTL: 500 * time.Millisecond, RenewInterval: 150 * time.Millisecond, RetryInterval: 80 * time.Millisecond})
	e2 := NewDBElector(db, DBConfig{NodeID: "replica-b", LeaseTTL: 500 * time.Millisecond, RenewInterval: 150 * time.Millisecond, RetryInterval: 80 * time.Millisecond})
	e3 := NewDBElector(db, DBConfig{NodeID: "replica-c", LeaseTTL: 500 * time.Millisecond, RenewInterval: 150 * time.Millisecond, RetryInterval: 80 * time.Millisecond})

	if err := e1.EnsureSchema(ctx); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	leaseName := "test.ha.lease." + DefaultNodeID()

	// 1. Direct Acquire/Renew/Release semantics and fencing token progression.
	l1, ok, err := e1.AcquireLease(ctx, leaseName, 400*time.Millisecond)
	if err != nil || !ok || l1.FencingToken != 1 {
		t.Fatalf("e1 AcquireLease: lease=%+v ok=%v err=%v", l1, ok, err)
	}
	// Contender 2 MUST NOT steal active lease.
	if _, ok2, err2 := e2.AcquireLease(ctx, leaseName, 400*time.Millisecond); err2 != nil || ok2 {
		t.Fatalf("e2 should not steal active lease: ok=%v err=%v", ok2, err2)
	}
	// Contender 2 MUST NOT renew e1's lease.
	if _, ok2, err2 := e2.RenewLease(ctx, leaseName, 400*time.Millisecond); err2 != nil || ok2 {
		t.Fatalf("e2 should not renew e1 lease: ok=%v err=%v", ok2, err2)
	}
	// Holder 1 renews cleanly.
	if _, ok1, err1 := e1.RenewLease(ctx, leaseName, 400*time.Millisecond); err1 != nil || !ok1 {
		t.Fatalf("e1 RenewLease failed: ok=%v err=%v", ok1, err1)
	}
	// Contender 2 ReleaseLease must not delete e1's lease.
	if err := e2.ReleaseLease(ctx, leaseName); err != nil {
		t.Fatalf("e2 ReleaseLease: %v", err)
	}
	if _, ok3, err3 := e3.AcquireLease(ctx, leaseName, 400*time.Millisecond); err3 != nil || ok3 {
		t.Fatalf("e3 stole lease after non-holder release: ok=%v err=%v", ok3, err3)
	}

	// TTL expiry failover: let lease expire without releasing, verify e2 takes over with fencing_token = 2.
	time.Sleep(460 * time.Millisecond)
	l2, ok2, err2 := e2.AcquireLease(ctx, leaseName, 400*time.Millisecond)
	if err2 != nil || !ok2 || l2.FencingToken <= l1.FencingToken {
		t.Fatalf("expected e2 takeover after expiry with higher fencing token: l2=%+v ok=%v err=%v", l2, ok2, err2)
	}
	if err := e2.ReleaseLease(ctx, leaseName); err != nil {
		t.Fatalf("e2 ReleaseLease: %v", err)
	}

	// 2. Live 3-replica RunAsLeader mutual exclusion & graceful failover test.
	loopLease := "test.ha.loop." + DefaultNodeID()
	var activeLeaders atomic.Int32
	var maxConcurrent atomic.Int32
	electedCh := make(chan string, 10)

	ctx1, cancel1 := context.WithCancel(ctx)
	ctx2, cancel2 := context.WithCancel(ctx)
	ctx3, cancel3 := context.WithCancel(ctx)
	defer cancel1()
	defer cancel2()
	defer cancel3()

	var wg sync.WaitGroup
	startContender := func(el *DBElector, c context.Context) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			el.RunAsLeader(c, loopLease, func(leaderCtx context.Context) {
				cur := activeLeaders.Add(1)
				for {
					prev := maxConcurrent.Load()
					if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
						break
					}
				}
				select {
				case electedCh <- el.NodeID():
				default:
				}
				<-leaderCtx.Done()
				activeLeaders.Add(-1)
			})
		}()
	}

	startContender(e1, ctx1)
	startContender(e2, ctx2)
	startContender(e3, ctx3)

	// Wait for first leader election.
	var firstLeader string
	select {
	case firstLeader = <-electedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for initial leader election")
	}

	// Kill the active leader and verify a different replica takes over cleanly.
	switch firstLeader {
	case "replica-a":
		cancel1()
	case "replica-b":
		cancel2()
	case "replica-c":
		cancel3()
	}

	var secondLeader string
	select {
	case secondLeader = <-electedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for failover leader election")
	}
	if secondLeader == firstLeader {
		t.Fatalf("expected failover to a different replica, both were %q", secondLeader)
	}

	cancel1()
	cancel2()
	cancel3()
	wg.Wait()

	if maxConcurrent.Load() != 1 {
		t.Fatalf("mutual exclusion violated: maxConcurrent leaders = %d, want 1", maxConcurrent.Load())
	}

	// 3. Cluster heartbeat registry test.
	now := time.Now().UTC()
	for _, n := range []ClusterNode{
		{NodeID: "replica-a", Hostname: "host-a", AdvertiseAddr: "10.0.0.1:8080", Version: "2.0.0", LastHeartbeatAtMs: now.UnixMilli(), IsLeader: true},
		{NodeID: "replica-b", Hostname: "host-b", AdvertiseAddr: "10.0.0.2:8080", Version: "2.0.0", LastHeartbeatAtMs: now.UnixMilli(), IsLeader: false},
	} {
		if err := e1.Heartbeat(ctx, n); err != nil {
			t.Fatalf("Heartbeat %s: %v", n.NodeID, err)
		}
	}
	nodes, err := e2.ListNodes(ctx, now.Add(-time.Minute))
	if err != nil || len(nodes) < 2 {
		t.Fatalf("ListNodes: %+v err=%v", nodes, err)
	}

	// 4. Epoch-guarded DeleteAgentRoute prevents stale disconnect from removing a newer route.
	if err := e1.UpsertAgentRoute(ctx, AgentRoute{
		AgentID:          "agent-epoch-1",
		OwnerNodeID:      "replica-a",
		PeerAddr:         "10.0.0.1:8443",
		LeaseExpiresAtMs: time.Now().UTC().Add(30 * time.Second).UnixMilli(),
	}); err != nil {
		t.Fatalf("UpsertAgentRoute 1: %v", err)
	}
	r1, err := e1.GetAgentRoute(ctx, "agent-epoch-1")
	if err != nil || r1.Epoch != 1 {
		t.Fatalf("GetAgentRoute 1: r=%+v err=%v", r1, err)
	}
	// Agent reconnects to same replica -> epoch bumps to 2.
	if err := e1.UpsertAgentRoute(ctx, AgentRoute{
		AgentID:          "agent-epoch-1",
		OwnerNodeID:      "replica-a",
		PeerAddr:         "10.0.0.1:8443",
		LeaseExpiresAtMs: time.Now().UTC().Add(30 * time.Second).UnixMilli(),
	}); err != nil {
		t.Fatalf("UpsertAgentRoute 2: %v", err)
	}
	// Stale connection (epoch 1) disconnect MUST NOT delete epoch 2 route!
	if err := e1.DeleteAgentRoute(ctx, "agent-epoch-1", "replica-a", 1); err != nil {
		t.Fatalf("DeleteAgentRoute stale: %v", err)
	}
	r2, err := e1.GetAgentRoute(ctx, "agent-epoch-1")
	if err != nil || r2.Epoch != 2 {
		t.Fatalf("stale DeleteAgentRoute should preserve epoch 2 route: r=%+v err=%v", r2, err)
	}
	// Active connection (epoch 2) disconnect deletes cleanly.
	if err := e1.DeleteAgentRoute(ctx, "agent-epoch-1", "replica-a", 2); err != nil {
		t.Fatalf("DeleteAgentRoute active: %v", err)
	}
	if _, err := e1.GetAgentRoute(ctx, "agent-epoch-1"); err != ErrAgentReconnecting {
		t.Fatalf("expected ErrAgentReconnecting after active delete, got %v", err)
	}
}

func TestDBElectorSQLiteFailover(t *testing.T) {
	db, err := platformdb.OpenSQLite(filepath.Join(t.TempDir(), "ha.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer db.Close()
	runMultiContenderElectionTest(t, db)
}

func TestDBElectorPostgresMultiContenderFailover(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("OPSHUB_TEST_PG_DSN"))
	if dsn == "" {
		t.Skip("OPSHUB_TEST_PG_DSN not set; skipping live PostgreSQL HA election test")
	}

	// Isolate HA test tables in a dedicated schema so parallel store tests
	// resetting the public schema cannot interfere.
	const schema = "opshub_ha_test"
	adminDB, err := platformdb.OpenPostgres(platformdb.PostgresConfig{DSN: dsn})
	if err != nil {
		t.Fatalf("OpenPostgres admin: %v", err)
	}
	if _, err := adminDB.Exec(`DROP SCHEMA IF EXISTS ` + schema + ` CASCADE; CREATE SCHEMA ` + schema); err != nil {
		adminDB.Close()
		t.Fatalf("create isolated HA schema: %v", err)
	}
	t.Cleanup(func() {
		_, _ = adminDB.Exec(`DROP SCHEMA IF EXISTS ` + schema + ` CASCADE`)
		_ = adminDB.Close()
	})

	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	scopedDSN := dsn + sep + "search_path=" + schema

	db, err := platformdb.OpenPostgres(platformdb.PostgresConfig{DSN: scopedDSN})
	if err != nil {
		t.Fatalf("OpenPostgres scoped: %v", err)
	}
	defer db.Close()

	runMultiContenderElectionTest(t, db)

	// Verify PostgreSQL pinned-connection advisory lock has zero pool leaks:
	// with MaxOpenConns=25, holder 1 acquires, contender 2 fails while held,
	// holder 1 unlocks on its exact pinned conn, then contender 2 acquires cleanly.
	e := NewDBElector(db, DBConfig{NodeID: "adv-test"})
	const key int64 = 9988776655
	unlock1, ok, err := e.TryAdvisoryLock(context.Background(), key)
	if err != nil || !ok || unlock1 == nil {
		t.Fatalf("TryAdvisoryLock 1: ok=%v err=%v", ok, err)
	}
	// Run extra queries across the pool while lock is held to force pool churn.
	for i := 0; i < 10; i++ {
		var one int
		if err := db.QueryRowContext(context.Background(), `SELECT 1`).Scan(&one); err != nil {
			t.Fatalf("pool churn query: %v", err)
		}
	}
	// Contender on another connection must observe lock held (acquired=false).
	unlockContend, ok2, err := e.TryAdvisoryLock(context.Background(), key)
	if err != nil || ok2 || unlockContend != nil {
		t.Fatalf("contender TryAdvisoryLock should fail while held: ok=%v err=%v", ok2, err)
	}
	// Release on exact pinned conn -> second contender must acquire immediately!
	if err := unlock1(context.Background()); err != nil {
		t.Fatalf("unlock1: %v", err)
	}
	unlock2, ok3, err := e.TryAdvisoryLock(context.Background(), key)
	if err != nil || !ok3 || unlock2 == nil {
		t.Fatalf("TryAdvisoryLock after release failed (pool lock leak!): ok=%v err=%v", ok3, err)
	}
	if err := unlock2(context.Background()); err != nil {
		t.Fatalf("unlock2: %v", err)
	}

	// Verify ha_agent_routes ownership & PG LISTEN/NOTIFY ClusterBus live + auto-reconnect!
	ctx := context.Background()
	if err := e.UpsertAgentRoute(ctx, AgentRoute{
		AgentID:          "agent-pg-1",
		OwnerNodeID:      "replica-a",
		PeerAddr:         "10.0.0.1:8443",
		LeaseExpiresAtMs: time.Now().UTC().Add(30 * time.Second).UnixMilli(),
	}); err != nil {
		t.Fatalf("UpsertAgentRoute: %v", err)
	}
	route, err := e.GetAgentRoute(ctx, "agent-pg-1")
	if err != nil || route.OwnerNodeID != "replica-a" {
		t.Fatalf("GetAgentRoute: route=%+v err=%v", route, err)
	}

	bus := NewPostgresClusterBus(db, scopedDSN, 5*time.Second, nil)
	gotMsg := make(chan string, 10)
	unsub, err := bus.Subscribe(ctx, "opshub_ha_test_ch", func(_ context.Context, _, payload string) {
		select {
		case gotMsg <- payload:
		default:
		}
	})
	if err != nil {
		t.Fatalf("PostgresClusterBus.Subscribe: %v", err)
	}
	defer unsub()
	if err := bus.Publish(ctx, "opshub_ha_test_ch", "crl_updated:v2"); err != nil {
		t.Fatalf("PostgresClusterBus.Publish: %v", err)
	}
	select {
	case msg := <-gotMsg:
		if msg != "crl_updated:v2" {
			t.Fatalf("PG NOTIFY payload=%q want crl_updated:v2", msg)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for PostgreSQL LISTEN/NOTIFY event")
	}

	// Force-terminate the LISTEN backend in PostgreSQL and verify Subscribe
	// auto-reconnects, dispatches synthetic "reconcile", and resumes NOTIFY delivery!
	_, _ = adminDB.Exec(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE query LIKE 'LISTEN opshub_ha_test_ch%' AND pid <> pg_backend_pid()`)
	reconciled := false
	deadline := time.After(6 * time.Second)
	for !reconciled {
		select {
		case msg := <-gotMsg:
			if msg == "reconcile" {
				reconciled = true
			}
		case <-deadline:
			t.Fatal("timed out waiting for synthetic reconcile after PG LISTEN disconnect")
		}
	}
	if err := bus.Publish(ctx, "opshub_ha_test_ch", "after_reconnect:v3"); err != nil {
		t.Fatalf("Publish after reconnect: %v", err)
	}
	gotAfter := false
	deadline2 := time.After(4 * time.Second)
	for !gotAfter {
		select {
		case msg := <-gotMsg:
			if msg == "after_reconnect:v3" {
				gotAfter = true
			}
		case <-deadline2:
			t.Fatal("timed out waiting for NOTIFY delivery after reconnect")
		}
	}
}
