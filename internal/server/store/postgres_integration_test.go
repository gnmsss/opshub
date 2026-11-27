package store_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	alertingapp "opshub/internal/modules/alerting/app"
	alertingdomain "opshub/internal/modules/alerting/domain"
	alertinginfra "opshub/internal/modules/alerting/infra"
	auditapp "opshub/internal/modules/audit/app"
	auditdomain "opshub/internal/modules/audit/domain"
	auditinfra "opshub/internal/modules/audit/infra"
	automationdomain "opshub/internal/modules/automation/domain"
	automationinfra "opshub/internal/modules/automation/infra"
	containerdomain "opshub/internal/modules/container/domain"
	containerinfra "opshub/internal/modules/container/infra"
	entitlementapp "opshub/internal/modules/entitlement/app"
	entitlementdomain "opshub/internal/modules/entitlement/domain"
	entitlementinfra "opshub/internal/modules/entitlement/infra"
	hostopsdomain "opshub/internal/modules/hostops/domain"
	hostopsinfra "opshub/internal/modules/hostops/infra"
	identityapp "opshub/internal/modules/identity/app"
	identitydomain "opshub/internal/modules/identity/domain"
	identityinfra "opshub/internal/modules/identity/infra"
	nodeapp "opshub/internal/modules/node/app"
	nodedomain "opshub/internal/modules/node/domain"
	nodeinfra "opshub/internal/modules/node/infra"
	runtimedomain "opshub/internal/modules/runtime/domain"
	runtimeinfra "opshub/internal/modules/runtime/infra"
	sitedomain "opshub/internal/modules/site/domain"
	siteinfra "opshub/internal/modules/site/infra"
	platformdb "opshub/internal/platform/db"
	platformsecret "opshub/internal/platform/secret"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

func openTestPostgres(t *testing.T) *store.Store {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("OPSHUB_TEST_PG_DSN"))
	if dsn == "" {
		t.Skip("OPSHUB_TEST_PG_DSN not set; skipping live PostgreSQL 16 integration test")
	}

	// Reset the public schema cleanly so every test run exercises fresh migrations from scratch.
	rawDB, err := platformdb.OpenPostgres(platformdb.PostgresConfig{DSN: dsn})
	if err != nil {
		t.Fatalf("OpenPostgres reset connect: %v", err)
	}
	if _, err := rawDB.Exec(`DROP SCHEMA public CASCADE; CREATE SCHEMA public;`); err != nil {
		rawDB.Close()
		t.Fatalf("reset public schema: %v", err)
	}
	_ = rawDB.Close()

	st, err := store.OpenPostgres(dsn)
	if err != nil {
		t.Fatalf("store.OpenPostgres: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if st.Dialect() != platformdb.DialectPostgres {
		t.Fatalf("Dialect() = %q, want postgres", st.Dialect())
	}
	return st
}

// TestPostgresFullDualEngineSuite exercises fresh migrations and all major
// OpsHub store & bounded-context repositories live against PostgreSQL 16.
func TestPostgresFullDualEngineSuite(t *testing.T) {
	st := openTestPostgres(t)
	ctx := context.Background()

	box, err := secret.Open(t.TempDir())
	if err != nil {
		t.Fatalf("secret.Open: %v", err)
	}
	st.SetSecretBox(box)

	rawKey := make([]byte, 32)
	_, _ = rand.Read(rawKey)
	pBox, err := platformsecret.New(rawKey)
	if err != nil {
		t.Fatalf("platformsecret.New: %v", err)
	}

	pdb := st.PlatformDB()

	// 1. Concurrent re-opens against PostgreSQL (MaxOpenConns=25) must serialize
	// cleanly with zero pg_advisory_lock pool leaks.
	{
		var openWG sync.WaitGroup
		openErrs := make(chan error, 6)
		for i := 0; i < 6; i++ {
			openWG.Add(1)
			go func() {
				defer openWG.Done()
				stN, oerr := store.OpenPostgres(os.Getenv("OPSHUB_TEST_PG_DSN"))
				if oerr != nil {
					openErrs <- oerr
					return
				}
				_ = stN.Close()
			}()
		}
		openWG.Wait()
		close(openErrs)
		for oerr := range openErrs {
			t.Fatalf("concurrent store.OpenPostgres failed: %v", oerr)
		}
		var held int
		if err := pdb.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM pg_locks WHERE locktype = 'advisory' AND (classid::bigint << 32 | objid::bigint) = ?`,
			int64(746192837461),
		).Scan(&held); err != nil {
			t.Fatalf("check pg_locks after migrations: %v", err)
		}
		if held != 0 {
			t.Fatalf("migration pg_advisory_lock leaked in pg_locks: held=%d", held)
		}
	}

	// 2. Users, Sessions, 2FA/TOTP, RBAC
	owner, err := st.CreateUser(ctx, "admin", "bcrypt-hash-owner")
	if err != nil || owner.ID <= 0 {
		t.Fatalf("CreateUser: user=%+v err=%v", owner, err)
	}
	if n, err := st.CountUsers(ctx); err != nil || n != 1 {
		t.Fatalf("CountUsers: n=%d err=%v", n, err)
	}
	sessToken, err := st.CreateSession(ctx, owner.ID, time.Hour)
	if err != nil || sessToken == "" {
		t.Fatalf("CreateSession: err=%v", err)
	}
	gotUser, err := st.UserBySession(ctx, sessToken)
	if err != nil || gotUser.Username != "admin" {
		t.Fatalf("UserBySession: u=%+v err=%v", gotUser, err)
	}

	idRepo := identityinfra.NewRepository(pdb)
	idSvc := identityapp.NewService(identityapp.Config{
		Issuer:     "OpsHubPGTest",
		Authorizer: identitydomain.NewCEAuthorizer(),
		SecretBox:  pBox,
	}, idRepo, idRepo, idRepo, idRepo)

	ownerActor := identitydomain.Actor{UserID: owner.ID, OrgID: "default", Username: "admin", Role: identitydomain.RoleOwner}
	opUser, err := idSvc.CreateUser(ctx, ownerActor, identitydomain.CreateUserInput{
		OrgID:       "default",
		Username:    "ops1",
		DisplayName: "Ops One",
		Email:       "ops1@example.com",
		Password:    "StrongPass!2026",
		Role:        identitydomain.RoleOperator,
		Status:      identitydomain.StatusActive,
	})
	if err != nil || opUser.ID <= 0 {
		t.Fatalf("identity CreateUser: u=%+v err=%v", opUser, err)
	}
	mfaSetup, err := idSvc.BeginMFASetup(ctx, owner.ID)
	if err != nil || mfaSetup.Secret == "" {
		t.Fatalf("BeginMFASetup: %v", err)
	}
	totpCode, err := identitydomain.GenerateTOTPCode(mfaSetup.Secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateTOTPCode: %v", err)
	}
	mfaVerify, err := idSvc.VerifyMFASetup(ctx, owner.ID, totpCode)
	if err != nil || len(mfaVerify.RecoveryCodes) == 0 {
		t.Fatalf("VerifyMFASetup: res=%+v err=%v", mfaVerify, err)
	}

	// 3. Servers, Groups, Tags, PKI
	enrollTok, _, err := st.CreateEnrollToken(ctx, owner.ID, time.Hour)
	if err != nil {
		t.Fatalf("CreateEnrollToken: %v", err)
	}
	srv, _, err := st.RegisterServer(ctx, enrollTok, store.HostInfo{
		Hostname: "pg-node-1",
		OS:       "linux",
		Arch:     "amd64",
		CPUCores: 8,
		MemTotal: 16 << 30, // > int32 max to verify 64-bit PG column types
	})
	if err != nil || srv.ID == "" {
		t.Fatalf("RegisterServer: srv=%+v err=%v", srv, err)
	}
	grp, err := st.CreateServerGroup(ctx, &store.ServerGroup{
		OrgID:       "default",
		Name:        "prod-pg",
		Color:       "#10b981",
		Description: "Production",
		SortOrder:   1,
	})
	if err != nil || grp.ID == "" {
		t.Fatalf("CreateServerGroup: grp=%+v err=%v", grp, err)
	}
	tags := []string{"prod", "db"}
	if err := st.UpdateServerMetadata(ctx, srv.ID, store.ServerMetadataPatch{
		GroupID: &grp.ID,
		Tags:    &tags,
	}); err != nil {
		t.Fatalf("UpdateServerMetadata: %v", err)
	}
	tagsMap, err := st.ListServerTagsMap(ctx)
	if err != nil || len(tagsMap[srv.ID]) != 2 {
		t.Fatalf("ListServerTagsMap: %v err=%v", tagsMap, err)
	}
	caMgr, err := nodeapp.InitCAManager(ctx, nodeinfra.NewStoreAdapter(st, box), "default")
	if err != nil || caMgr.CertPool() == nil {
		t.Fatalf("InitCAManager on PG: %v", err)
	}

	// 4. Metrics write (with 64-bit byte values), query, and prune
	now := time.Now().UTC().Truncate(time.Second)
	if err := st.InsertMetric(ctx, srv.ID, store.MetricPoint{
		TS:            now.Add(-2 * time.Hour).Unix(),
		CPU:           42.5,
		MemUsed:       12 << 30,
		MemTotal:      32 << 30,
		DiskUsed:      200 << 30,
		DiskTotal:     500 << 30,
		Load1:         1.5,
		NetRxRate:     1024.5,
		NetTxRate:     2048.5,
		CPUStatus:     "valid",
		MemoryStatus:  "valid",
		DiskStatus:    "valid",
		NetworkStatus: "valid",
	}); err != nil {
		t.Fatalf("InsertMetric old: %v", err)
	}
	if err := st.InsertMetric(ctx, srv.ID, store.MetricPoint{
		TS:            now.Unix(),
		CPU:           55.0,
		MemUsed:       16 << 30,
		MemTotal:      32 << 30,
		DiskUsed:      210 << 30,
		DiskTotal:     500 << 30,
		CPUStatus:     "valid",
		MemoryStatus:  "valid",
		DiskStatus:    "valid",
		NetworkStatus: "valid",
	}); err != nil {
		t.Fatalf("InsertMetric recent: %v", err)
	}
	pts, err := st.QueryMetrics(ctx, srv.ID, now.Add(-3*time.Hour), 60)
	if err != nil || len(pts) != 2 {
		t.Fatalf("QueryMetrics: len=%d err=%v", len(pts), err)
	}
	if err := st.PurgeMetrics(ctx, now.Add(-time.Hour)); err != nil {
		t.Fatalf("PurgeMetrics: %v", err)
	}
	ptsAfter, err := st.QueryMetrics(ctx, srv.ID, now.Add(-3*time.Hour), 60)
	if err != nil || len(ptsAfter) != 1 {
		t.Fatalf("QueryMetrics after prune: len=%d err=%v", len(ptsAfter), err)
	}

	// 4b. Multi-mountpoint disk_metrics_1m write, query, and prune
	if err := st.InsertDiskMetrics(ctx, srv.ID, []store.DiskMetricPoint{
		{OrgID: "default", TS: now.Unix(), MountPoint: "/", Device: "/dev/vda1", FSType: "ext4", UsedBytes: 50 << 30, TotalBytes: 200 << 30, InodesUsed: 120000, InodesTotal: 1000000},
		{OrgID: "default", TS: now.Unix(), MountPoint: "/data", Device: "/dev/vdb1", FSType: "xfs", UsedBytes: 120 << 30, TotalBytes: 500 << 30},
	}); err != nil {
		t.Fatalf("InsertDiskMetrics: %v", err)
	}
	disks, err := st.QueryDiskMetrics(ctx, srv.ID, "", now.Add(-time.Hour))
	if err != nil || len(disks) != 2 {
		t.Fatalf("QueryDiskMetrics: len=%d err=%v", len(disks), err)
	}
	if err := st.PurgeDiskMetrics(ctx, now.Add(time.Minute)); err != nil {
		t.Fatalf("PurgeDiskMetrics: %v", err)
	}

	// 5. Sites, site_domains, ACME accounts, DNS credentials, site revisions
	site := &store.Site{
		ServerID:      srv.ID,
		Name:          "pg-example-com",
		Domains:       []string{"pg.example.com", "www.pg.example.com"},
		Type:          "static",
		Config:        store.SiteConfig{Root: "/var/www/pg"},
		CertAutoRenew: true,
	}
	if err := st.SaveSite(ctx, site); err != nil || site.ID <= 0 {
		t.Fatalf("SaveSite: site=%+v err=%v", site, err)
	}
	loadedSite, err := st.GetSite(ctx, site.ID)
	if err != nil || !loadedSite.CertAutoRenew || len(loadedSite.Domains) != 2 {
		t.Fatalf("GetSite: site=%+v err=%v", loadedSite, err)
	}
	if err := st.SetSiteCertAutoRenew(ctx, site.ID, false); err != nil {
		t.Fatalf("SetSiteCertAutoRenew: %v", err)
	}
	if err := st.SaveACMEAccount(ctx, &store.ACMEAccount{
		OrgID:         "default",
		DirectoryURL:  "https://acme-v02.api.letsencrypt.org/directory",
		Email:         "ops@example.com",
		AccountURI:    "https://acme-v02.api.letsencrypt.org/acme/acct/1",
		AccountKeyEnc: "enc:test",
	}); err != nil {
		t.Fatalf("SaveACMEAccount: %v", err)
	}
	siteRepo := siteinfra.NewRepository(pdb, pBox)
	dnsCred := &sitedomain.DNSCredential{
		ID:        "dns_pg_1",
		OrgID:     "default",
		Name:      "CF Prod",
		Provider:  sitedomain.DNSProviderCloudflare,
		Revision:  1,
		CreatedAt: now.Unix(),
		UpdatedAt: now.Unix(),
	}
	if err := siteRepo.CreateDNSCredential(ctx, dnsCred, sitedomain.DNSCredentialSecret{APIToken: "cf-secret-token"}); err != nil {
		t.Fatalf("CreateDNSCredential: %v", err)
	}
	if err := siteRepo.CreateSiteRevision(ctx, &sitedomain.SiteConfigRevision{
		ID:         "rev_pg_1",
		OrgID:      "default",
		SiteID:     site.ID,
		ConfigText: "server { listen 80; }",
		Comment:    "initial",
		Actor:      "admin",
		CreatedAt:  now.Unix(),
	}); err != nil {
		t.Fatalf("CreateSiteRevision: %v", err)
	}
	if got, err := st.MatchesSiteConfigRevision(ctx, site, site.Name, "server { listen 80; }"); err != nil || !got {
		t.Fatalf("persisted revision ownership not found: %v (%v)", got, err)
	}
	if got, err := st.MatchesSiteConfigRevision(ctx, site, site.Name, "server { listen 81; }"); err != nil || got {
		t.Fatalf("unrecorded config accepted: %v (%v)", got, err)
	}

	// 6. Runtimes & App Instances & HostOps notes/trash
	rtRepo := runtimeinfra.NewRepository(pdb, pBox)
	if err := rtRepo.UpsertInstallation(ctx, &runtimedomain.RuntimeInstallation{
		ID:          "rt_pg_1",
		OrgID:       "default",
		ServerID:    srv.ID,
		Language:    runtimedomain.LangNode,
		Version:     "22.11",
		Mode:        runtimedomain.ModeDocker,
		InstallPath: "/opt/node",
		Status:      "installed",
		CreatedAt:   now.Unix(),
		UpdatedAt:   now.Unix(),
	}); err != nil {
		t.Fatalf("UpsertInstallation: %v", err)
	}
	if err := rtRepo.CreateInstance(ctx, &runtimedomain.AppInstance{
		ID:             "app_pg_1",
		OrgID:          "default",
		ServerID:       srv.ID,
		Name:           "api-svc",
		Language:       runtimedomain.LangNode,
		RuntimeVersion: "22.11",
		Mode:           runtimedomain.ModeDocker,
		RootDir:        "/srv/api",
		StartArgv:      []string{"node", "server.js"},
		Port:           3000,
		AutoRestart:    true,
		Status:         "stopped",
		Env:            map[string]string{"NODE_ENV": "production"},
		Revision:       1,
		CreatedAt:      now.Unix(),
		UpdatedAt:      now.Unix(),
	}); err != nil {
		t.Fatalf("CreateInstance: %v", err)
	}
	hostRepo := hostopsinfra.NewRepository(pdb)
	if err := hostRepo.UpsertFirewallNote(ctx, "default", srv.ID, hostopsdomain.FirewallBackendUFW, "in:tcp:443", "HTTPS", now.Unix()); err != nil {
		t.Fatalf("UpsertFirewallNote: %v", err)
	}
	// Multi-replica DB-backed LockoutTokenManager against PostgreSQL lockout_token_jtis!
	{
		derived := box.DeriveSubkey("hostops.lockout_token")
		mgrA := hostopsdomain.NewLockoutTokenManagerWithStore(derived, 2*time.Minute, hostRepo)
		mgrB := hostopsdomain.NewLockoutTokenManagerWithStore(derived, 2*time.Minute, hostRepo)
		bind := hostopsdomain.LockoutTokenBinding{
			OrgID:       "default",
			ActorID:     "1",
			ServerID:    srv.ID,
			RulesetHash: "rh_pg_1",
			ActionHash:  "ah_pg_1",
		}
		tok, _, err := mgrA.Mint(bind)
		if err != nil {
			t.Fatalf("mgrA.Mint: %v", err)
		}
		if err := mgrB.ConsumeContext(ctx, tok, bind); err != nil {
			t.Fatalf("mgrB cross-replica PG consume failed: %v", err)
		}
		if err := mgrA.ConsumeContext(ctx, tok, bind); err == nil {
			t.Fatal("expected PG lockout_token_jtis replay rejection on mgrA")
		}
	}

	// 7. Cron, Backups, DB Instances (including PG backup revision trigger!), Compose
	cronRepo := automationinfra.NewSQLCronRepository(pdb)
	if err := cronRepo.CreateJob(ctx, &automationdomain.CronJob{
		ID:             "cron_pg_1",
		OrgID:          "default",
		ServerID:       srv.ID,
		Name:           "nightly-check",
		TaskType:       automationdomain.TaskTypeShell,
		CronExpr:       "0 2 * * *",
		Timezone:       "UTC",
		PayloadJSON:    json.RawMessage(`{"command":"echo ok"}`),
		Enabled:        true,
		TimeoutSeconds: 60,
		NextRunAt:      now.Add(time.Hour).Unix(),
		CreatedAt:      now.Unix(),
		UpdatedAt:      now.Unix(),
	}); err != nil {
		t.Fatalf("CreateCronJob: %v", err)
	}
	dbi := &store.DBInstance{
		ServerID: srv.ID,
		Name:     "pg-main",
		Type:     "postgres",
		Mode:     "docker",
		Host:     "127.0.0.1",
		Port:     5432,
		Username: "postgres",
	}
	if err := st.SaveDBInstance(ctx, dbi); err != nil || dbi.ID <= 0 {
		t.Fatalf("SaveDBInstance: dbi=%+v err=%v", dbi, err)
	}
	// Updating host should fire the translated PL/pgSQL trigger incrementing postgres_backup_revision!
	dbi.Host = "10.0.0.5"
	if err := st.SaveDBInstance(ctx, dbi); err != nil {
		t.Fatalf("SaveDBInstance update: %v", err)
	}
	dbiAfter, err := st.GetDBInstance(ctx, dbi.ID)
	if err != nil || dbiAfter.PostgresBackupRevision != 2 {
		t.Fatalf("expected PG trigger to bump postgres_backup_revision to 2, got %+v err=%v", dbiAfter, err)
	}
	storages, err := st.ListStorages(ctx)
	if err != nil || len(storages) == 0 {
		t.Fatalf("ListStorages: len=%d err=%v", len(storages), err)
	}
	bJob := &store.BackupJob{
		Name:      "daily-pg",
		ServerID:  srv.ID,
		Kind:      "postgres",
		Source:    store.BackupSource{InstanceID: dbi.ID},
		StorageID: storages[0].ID,
		Schedule:  store.Schedule{Kind: "daily", Hour: 3, Minute: 0},
		Keep:      7,
		Enabled:   true,
	}
	if err := st.SaveJob(ctx, bJob); err != nil || bJob.ID <= 0 {
		t.Fatalf("SaveJob: job=%+v err=%v", bJob, err)
	}
	gotJob, err := st.GetJob(ctx, bJob.ID)
	if err != nil || !gotJob.Enabled {
		t.Fatalf("GetJob: job=%+v err=%v", gotJob, err)
	}
	bRec := &store.BackupRecord{
		JobID:     &bJob.ID,
		ServerID:  srv.ID,
		Kind:      "postgres",
		Source:    bJob.Source,
		Label:     "pg-main",
		StorageID: storages[0].ID,
		Status:    "running",
		StartedAt: now.Unix(),
	}
	if err := st.SaveRecord(ctx, bRec); err != nil || bRec.ID <= 0 {
		t.Fatalf("SaveRecord: rec=%+v err=%v", bRec, err)
	}
	composeRepo := containerinfra.NewSQLComposeRepository(pdb)
	if err := composeRepo.Create(ctx, &containerdomain.ComposeProject{
		ID:          "cmp_pg_1",
		OrgID:       "default",
		ServerID:    srv.ID,
		Name:        "webstack",
		WorkDir:     "/opt/webstack",
		ComposeFile: "docker-compose.yml",
		Revision:    1,
		KeyVersion:  1,
		CreatedAt:   now.Unix(),
		UpdatedAt:   now.Unix(),
	}); err != nil {
		t.Fatalf("CreateComposeProject: %v", err)
	}

	// 8. Alerts & Notifications
	alertRepo := alertinginfra.NewRepository(pdb)
	alertSvc := alertingapp.NewService(alertRepo, alertRepo)
	rules, err := alertSvc.ListRules(ctx, "default")
	if err != nil || len(rules) < 8 {
		t.Fatalf("ListAlertRules: len=%d err=%v", len(rules), err)
	}
	if _, err := alertRepo.CreateEvent(ctx, &alertingdomain.AlertEvent{
		ID:             "ev_pg_1",
		OrgID:          "default",
		RuleID:         rules[0].ID,
		RuleName:       rules[0].Name,
		ServerID:       srv.ID,
		ServerName:     srv.Name,
		Severity:       alertingdomain.SeverityWarning,
		State:          alertingdomain.StateFiring,
		CurrentValue:   92.3,
		ThresholdValue: 85.0,
		Message:        "CPU high on PG test",
		FiredAt:        now.Unix(),
		DeliveryStatus: "no_channel",
	}); err != nil {
		t.Fatalf("CreateEvent: %v", err)
	}
	ch, err := st.CreateNotificationChannel(ctx, owner.ID, sessToken, store.NotificationChannel{
		ID:              "0123456789abcdef",
		Name:            "PG Ops Alert",
		Provider:        "wecom",
		SchemaVersion:   1,
		Enabled:         false,
		EncryptedConfig: "enc-config-payload",
	})
	if err != nil || ch.Revision != 1 {
		t.Fatalf("CreateNotificationChannel: ch=%+v err=%v", ch, err)
	}

	// 9. Audit start/complete, filter & export
	aid, err := st.StartAuditEntry(ctx, owner, "POST /api/sites", "pg.example.com")
	if err != nil || aid <= 0 {
		t.Fatalf("StartAuditEntry: id=%d err=%v", aid, err)
	}
	if err := st.CompleteAuditEntry(ctx, aid, 200, "response_recorded"); err != nil {
		t.Fatalf("CompleteAuditEntry: %v", err)
	}
	audRepo := auditinfra.NewRepository(pdb)
	audSvc := auditapp.NewService(audRepo, audRepo)
	page, err := audSvc.Query(ctx, auditdomain.AuditFilter{OrgID: "default", Module: "site", Limit: 20})
	if err != nil || len(page.Entries) == 0 {
		t.Fatalf("Audit Query: len=%d err=%v", len(page.Entries), err)
	}
	exported, err := audRepo.Export(ctx, auditdomain.AuditFilter{OrgID: "default"}, 100)
	if err != nil || len(exported) == 0 {
		t.Fatalf("Audit Export: len=%d err=%v", len(exported), err)
	}

	// 10. Capabilities & License
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	verifier := entitlementdomain.NewEd25519LicenseVerifier(pub)
	entAdapter := entitlementinfra.NewStoreAdapter(st)
	entSvc := entitlementapp.NewService(entitlementapp.Config{Version: "2.0.0-test"}, verifier, entAdapter, entAdapter)
	ceSnap, err := entSvc.Capabilities(ctx, entitlementdomain.ActorSnapshot{Role: "owner", Permissions: []string{"*"}})
	if err != nil || ceSnap.Edition != entitlementdomain.EditionCE || ceSnap.Quotas.ManagedHosts.Used != 1 {
		t.Fatalf("CE Capabilities: %+v err=%v", ceSnap, err)
	}
	licTok, err := entitlementdomain.SignLicense(entitlementdomain.LicensePayload{
		Version:    1,
		Edition:    entitlementdomain.EditionEE,
		LicensedTo: "OpsHub PG Test Corp",
		MaxHosts:   100,
		MaxSeats:   20,
		Features:   []string{"*"},
		IssuedAt:   now.Add(-time.Hour).Format(time.RFC3339),
		ExpiresAt:  now.Add(365 * 24 * time.Hour).Format(time.RFC3339),
	}, priv)
	if err != nil {
		t.Fatalf("SignLicense: %v", err)
	}
	eeSnap, err := entSvc.InstallLicense(ctx, licTok, entitlementdomain.ActorSnapshot{Role: "owner", Permissions: []string{"*"}})
	if err != nil || eeSnap.Edition != entitlementdomain.EditionEE || !eeSnap.Features.HACluster {
		t.Fatalf("EE InstallLicense: %+v err=%v", eeSnap, err)
	}

	// Confirm NodeDomain compilation sanity check.
	_ = nodedomain.ValidServerID(srv.ID)
}
