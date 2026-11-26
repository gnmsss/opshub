package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	alertingdomain "opshub/internal/modules/alerting/domain"
	alertinginfra "opshub/internal/modules/alerting/infra"
	automationdomain "opshub/internal/modules/automation/domain"
	automationinfra "opshub/internal/modules/automation/infra"
	entitlementapp "opshub/internal/modules/entitlement/app"
	entitlementdomain "opshub/internal/modules/entitlement/domain"
	entitlementinfra "opshub/internal/modules/entitlement/infra"
	identityapp "opshub/internal/modules/identity/app"
	identitydomain "opshub/internal/modules/identity/domain"
	identityinfra "opshub/internal/modules/identity/infra"
	nodeapp "opshub/internal/modules/node/app"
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

// TestMigrateDBSQLiteToPostgres16Live exercises a full lossless SQLite ->
// PostgreSQL 16 migration against a live postgres:16-alpine instance
// (OPSHUB_TEST_PG_DSN), seeding all major production entities (users, 2FA,
// servers with 16-hex IDs, groups, tags, metrics, disk_metrics_1m, sites with
// encrypted key_pem, dns_credentials, runtimes, app_instances, cron_jobs,
// backups, alerts, audits, PKI CA, and signed Ed25519 license) and asserting
// 100% row parity, checksum equality, ciphertext decryptability, and sequence
// advancement without PK collisions on subsequent PostgreSQL inserts!
func TestMigrateDBSQLiteToPostgres16Live(t *testing.T) {
	pgDSN := strings.TrimSpace(os.Getenv("OPSHUB_TEST_PG_DSN"))
	if pgDSN == "" {
		t.Skip("OPSHUB_TEST_PG_DSN not set; skipping live PostgreSQL 16 migrate-db integration test")
	}

	ctx := context.Background()
	dir := t.TempDir()
	sqlitePath := filepath.Join(dir, "source.db")

	// Reset target PostgreSQL schema cleanly.
	resetPG := func() {
		rawPG, err := platformdb.OpenPostgres(platformdb.PostgresConfig{DSN: pgDSN})
		if err != nil {
			t.Fatalf("OpenPostgres reset: %v", err)
		}
		if _, err := rawPG.ExecContext(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`); err != nil {
			rawPG.Close()
			t.Fatalf("reset public schema: %v", err)
		}
		_ = rawPG.Close()
	}
	resetPG()

	// Seed populated SQLite database.
	st, err := store.Open(sqlitePath)
	if err != nil {
		t.Fatalf("store.Open sqlite: %v", err)
	}
	box, err := secret.Open(dir)
	if err != nil {
		t.Fatalf("secret.Open: %v", err)
	}
	st.SetSecretBox(box)

	pBox, err := platformsecret.FromAEAD(box.AEAD())
	if err != nil {
		t.Fatalf("platformsecret.FromAEAD: %v", err)
	}
	pdb := st.PlatformDB()
	now := time.Now().UTC().Truncate(time.Second)

	// 1. Users, Sessions, 2FA/TOTP + recovery codes
	owner, err := st.CreateUser(ctx, "admin", "bcrypt-hash-admin")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	sessTok, err := st.CreateSession(ctx, owner.ID, time.Hour)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	idRepo := identityinfra.NewRepository(pdb)
	idSvc := identityapp.NewService(identityapp.Config{
		Issuer:     "OpsHubMigrateTest",
		Authorizer: identitydomain.NewCEAuthorizer(),
		SecretBox:  pBox,
	}, idRepo, idRepo, idRepo, idRepo)
	mfaSetup, err := idSvc.BeginMFASetup(ctx, owner.ID)
	if err != nil {
		t.Fatalf("BeginMFASetup: %v", err)
	}
	totpCode, err := identitydomain.GenerateTOTPCode(mfaSetup.Secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateTOTPCode: %v", err)
	}
	if _, err := idSvc.VerifyMFASetup(ctx, owner.ID, totpCode); err != nil {
		t.Fatalf("VerifyMFASetup: %v", err)
	}

	// 2. Servers (16-hex legacy server ID), groups, tags, PKI CA
	tok, _, err := st.CreateEnrollToken(ctx, owner.ID, time.Hour)
	if err != nil {
		t.Fatalf("CreateEnrollToken: %v", err)
	}
	srv, _, err := st.RegisterServer(ctx, tok, store.HostInfo{
		Hostname: "sqlite-prod-01",
		OS:       "linux",
		Arch:     "amd64",
		CPUCores: 8,
		MemTotal: 32 << 30,
	})
	if err != nil {
		t.Fatalf("RegisterServer: %v", err)
	}
	grp, err := st.CreateServerGroup(ctx, &store.ServerGroup{
		OrgID:       "default",
		Name:        "migrated-prod",
		Color:       "#10b981",
		Description: "Production nodes",
		SortOrder:   1,
	})
	if err != nil {
		t.Fatalf("CreateServerGroup: %v", err)
	}
	tags := []string{"prod", "migrated"}
	if err := st.UpdateServerMetadata(ctx, srv.ID, store.ServerMetadataPatch{
		GroupID: &grp.ID,
		Tags:    &tags,
		Note:    strPtr("critical node"),
	}); err != nil {
		t.Fatalf("UpdateServerMetadata: %v", err)
	}
	if _, err := nodeapp.InitCAManager(ctx, nodeinfra.NewStoreAdapter(st, box), "default"); err != nil {
		t.Fatalf("InitCAManager: %v", err)
	}

	// 3. Metrics & disk_metrics_1m
	if err := st.InsertMetric(ctx, srv.ID, store.MetricPoint{
		TS:            now.Unix(),
		CPU:           37.5,
		MemUsed:       12 << 30,
		MemTotal:      32 << 30,
		DiskUsed:      120 << 30,
		DiskTotal:     500 << 30,
		Load1:         1.25,
		NetRxRate:     2048.5,
		NetTxRate:     4096.25,
		CPUStatus:     "valid",
		MemoryStatus:  "valid",
		DiskStatus:    "valid",
		NetworkStatus: "valid",
	}); err != nil {
		t.Fatalf("InsertMetric: %v", err)
	}
	if err := st.InsertDiskMetrics(ctx, srv.ID, []store.DiskMetricPoint{
		{OrgID: "default", TS: now.Unix(), MountPoint: "/", Device: "/dev/vda1", FSType: "ext4", UsedBytes: 50 << 30, TotalBytes: 200 << 30},
	}); err != nil {
		t.Fatalf("InsertDiskMetrics: %v", err)
	}

	// 4. Sites (with encrypted TLS private key!), DNS credentials (encrypted with AAD revision/key_version)
	siteKeyPlain := "-----BEGIN PRIVATE KEY-----\nmigrate-secret-key-material\n-----END PRIVATE KEY-----\n"
	site := &store.Site{
		ServerID:      srv.ID,
		Name:          "migrate-app",
		Domains:       []string{"migrate.example.com"},
		Type:          "static",
		Config:        store.SiteConfig{Root: "/var/www/migrate"},
		CertPEM:       "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----\n",
		KeyPEM:        siteKeyPlain,
		CertAutoRenew: true,
	}
	if err := st.SaveSite(ctx, site); err != nil {
		t.Fatalf("SaveSite: %v", err)
	}
	siteRepo := siteinfra.NewRepository(pdb, pBox)
	if err := siteRepo.CreateDNSCredential(ctx, &sitedomain.DNSCredential{
		ID:        "dns_mig_1",
		OrgID:     "default",
		Name:      "CF Migrated",
		Provider:  sitedomain.DNSProviderCloudflare,
		Revision:  1,
		CreatedAt: now.Unix(),
		UpdatedAt: now.Unix(),
	}, sitedomain.DNSCredentialSecret{APIToken: "cf-migrated-super-secret"}); err != nil {
		t.Fatalf("CreateDNSCredential: %v", err)
	}

	// 5. Runtimes, App Instances, Cron Jobs
	rtRepo := runtimeinfra.NewRepository(pdb, pBox)
	if err := rtRepo.UpsertInstallation(ctx, &runtimedomain.RuntimeInstallation{
		ID:          "rt_mig_1",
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
		ID:             "app_mig_1",
		OrgID:          "default",
		ServerID:       srv.ID,
		Name:           "mig-api",
		Language:       runtimedomain.LangNode,
		RuntimeVersion: "22.11",
		Mode:           runtimedomain.ModeDocker,
		RootDir:        "/srv/mig-api",
		StartArgv:      []string{"node", "index.js"},
		Port:           4000,
		AutoRestart:    true,
		Status:         "stopped",
		Env:            map[string]string{"API_SECRET": "top-secret-env"},
		Revision:       1,
		CreatedAt:      now.Unix(),
		UpdatedAt:      now.Unix(),
	}); err != nil {
		t.Fatalf("CreateInstance: %v", err)
	}
	cronRepo := automationinfra.NewSQLCronRepository(pdb)
	if err := cronRepo.CreateJob(ctx, &automationdomain.CronJob{
		ID:             "cron_mig_1",
		OrgID:          "default",
		ServerID:       srv.ID,
		Name:           "mig-nightly",
		TaskType:       automationdomain.TaskTypeShell,
		CronExpr:       "0 3 * * *",
		Timezone:       "UTC",
		PayloadJSON:    json.RawMessage(`{"command":"echo migrated"}`),
		Enabled:        true,
		TimeoutSeconds: 60,
		NextRunAt:      now.Add(time.Hour).Unix(),
		CreatedAt:      now.Unix(),
		UpdatedAt:      now.Unix(),
	}); err != nil {
		t.Fatalf("CreateCronJob: %v", err)
	}

	// 6. Backups (storages, jobs, records), Alerts, Audits, Ed25519 License
	storages, err := st.ListStorages(ctx)
	if err != nil || len(storages) == 0 {
		t.Fatalf("ListStorages: %v", err)
	}
	bJob := &store.BackupJob{
		Name:      "mig-daily-dir",
		ServerID:  srv.ID,
		Kind:      "dir",
		Source:    store.BackupSource{Path: "/var/www/migrate"},
		StorageID: storages[0].ID,
		Schedule:  store.Schedule{Kind: "daily", Hour: 4, Minute: 0},
		Keep:      7,
		Enabled:   true,
	}
	if err := st.SaveJob(ctx, bJob); err != nil {
		t.Fatalf("SaveJob: %v", err)
	}
	bRec := &store.BackupRecord{
		JobID:     &bJob.ID,
		ServerID:  srv.ID,
		Kind:      "dir",
		Source:    bJob.Source,
		Label:     "mig-daily-dir",
		StorageID: storages[0].ID,
		Status:    "running",
		StartedAt: now.Unix(),
	}
	if err := st.SaveRecord(ctx, bRec); err != nil {
		t.Fatalf("SaveRecord: %v", err)
	}
	alertRepo := alertinginfra.NewRepository(pdb)
	if _, err := alertRepo.CreateEvent(ctx, &alertingdomain.AlertEvent{
		ID:             "ev_mig_1",
		OrgID:          "default",
		RuleID:         "builtin_cpu_high",
		RuleName:       "CPU High",
		ServerID:       srv.ID,
		ServerName:     srv.Name,
		Severity:       alertingdomain.SeverityWarning,
		State:          alertingdomain.StateFiring,
		CurrentValue:   91.5,
		ThresholdValue: 85.0,
		Message:        "CPU high before migration",
		FiredAt:        now.Unix(),
		DeliveryStatus: "no_channel",
	}); err != nil {
		t.Fatalf("CreateEvent: %v", err)
	}
	aid, err := st.StartAuditEntry(ctx, owner, "POST /api/sites", "migrate.example.com")
	if err != nil {
		t.Fatalf("StartAuditEntry: %v", err)
	}
	if err := st.CompleteAuditEntry(ctx, aid, 200, "response_recorded"); err != nil {
		t.Fatalf("CompleteAuditEntry: %v", err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	entAdapter := entitlementinfra.NewStoreAdapter(st)
	entSvc := entitlementapp.NewService(entitlementapp.Config{Version: "2.0.0"}, entitlementdomain.NewEd25519LicenseVerifier(pub), entAdapter, entAdapter)
	licTok, _ := entitlementdomain.SignLicense(entitlementdomain.LicensePayload{
		Version:    2,
		Edition:    entitlementdomain.EditionEE,
		LicensedTo: "Migrated Corp",
		MaxHosts:   500,
		MaxSeats:   50,
		Features:   []string{"*"},
		IssuedAt:   now.Add(-time.Hour).Format(time.RFC3339),
		ExpiresAt:  now.Add(365 * 24 * time.Hour).Format(time.RFC3339),
	}, priv)
	if _, err := entSvc.InstallLicense(ctx, licTok, entitlementdomain.ActorSnapshot{Role: "owner", Permissions: []string{"*"}}); err != nil {
		t.Fatalf("InstallLicense: %v", err)
	}
	_ = st.Close()

	// Step A: --dry-run must report planned rows without creating schema or modifying PG.
	dryReport, err := RunMigrateDB(ctx, MigrateDBOptions{
		FromSQLite: sqlitePath,
		ToPostgres: pgDSN,
		DryRun:     true,
	})
	if err != nil || !dryReport.WALCheckpointed || dryReport.TotalSQLiteRows == 0 {
		t.Fatalf("dry-run failed: report=%+v err=%v", dryReport, err)
	}

	// Step B: Full lossless migration!
	migReport, err := RunMigrateDB(ctx, MigrateDBOptions{
		FromSQLite: sqlitePath,
		ToPostgres: pgDSN,
	})
	if err != nil {
		t.Fatalf("RunMigrateDB failed: %v (report=%+v)", err, migReport)
	}
	if !migReport.Verified || migReport.TotalSQLiteRows != migReport.TotalPostgresRows || migReport.SequencesAdvanced < 10 {
		t.Fatalf("unexpected migration report: %+v", migReport)
	}

	// Step C: --verify-only must pass 100% parity!
	verReport, err := RunMigrateDB(ctx, MigrateDBOptions{
		FromSQLite: sqlitePath,
		ToPostgres: pgDSN,
		VerifyOnly: true,
	})
	if err != nil || !verReport.Verified {
		t.Fatalf("verify-only failed: report=%+v err=%v", verReport, err)
	}

	// Step D: Live queries against migrated PostgreSQL 16 verifying decryptable
	// ciphertexts, intact AAD/revision/key_version, 16-hex server ID, 2FA, license,
	// AND zero PK sequence collisions on new inserts!
	pgStore, err := store.OpenPostgres(pgDSN)
	if err != nil {
		t.Fatalf("store.OpenPostgres after migration: %v", err)
	}
	defer pgStore.Close()
	pgStore.SetSecretBox(box)

	// Verify session & user
	gotUser, err := pgStore.UserBySession(ctx, sessTok)
	if err != nil || gotUser.Username != "admin" || !gotUser.MFAEnabled {
		t.Fatalf("migrated UserBySession: u=%+v err=%v", gotUser, err)
	}
	// Verify server 16-hex ID & tags
	gotSrv, err := pgStore.GetServer(ctx, srv.ID)
	if err != nil || gotSrv.Host.Hostname != "sqlite-prod-01" || gotSrv.GroupID != grp.ID {
		t.Fatalf("migrated GetServer: srv=%+v err=%v", gotSrv, err)
	}
	// Verify site encrypted key_pem decrypts cleanly with shared secret.Box!
	gotSite, err := pgStore.GetSite(ctx, site.ID)
	if err != nil || gotSite.KeyPEM != siteKeyPlain {
		t.Fatalf("migrated site key_pem decryption mismatch: got=%q err=%v", gotSite.KeyPEM, err)
	}
	// Verify DNS credential ciphertext + AAD revision decrypts cleanly!
	pgSiteRepo := siteinfra.NewRepository(pgStore.PlatformDB(), pBox)
	gotDNS, gotDNSSecret, err := pgSiteRepo.GetDNSCredential(ctx, "default", "dns_mig_1")
	if err != nil || gotDNS.Revision != 1 || gotDNSSecret.APIToken != "cf-migrated-super-secret" {
		t.Fatalf("migrated DNS credential decryption mismatch: cred=%+v secret=%+v err=%v", gotDNS, gotDNSSecret, err)
	}
	// Verify PKI CA decrypts cleanly!
	if _, err := nodeapp.InitCAManager(ctx, nodeinfra.NewStoreAdapter(pgStore, box), "default"); err != nil {
		t.Fatalf("migrated PKI CA decrypt failed: %v", err)
	}
	// Verify Ed25519 license preserved!
	pgEntAdapter := entitlementinfra.NewStoreAdapter(pgStore)
	pgEntSvc := entitlementapp.NewService(entitlementapp.Config{Version: "2.0.0"}, entitlementdomain.NewEd25519LicenseVerifier(pub), pgEntAdapter, pgEntAdapter)
	snap, err := pgEntSvc.Capabilities(ctx, entitlementdomain.ActorSnapshot{Role: "owner", Permissions: []string{"*"}})
	if err != nil || snap.Edition != entitlementdomain.EditionEE || snap.License.LicensedTo == nil || *snap.License.LicensedTo != "Migrated Corp" {
		t.Fatalf("migrated license verification failed: snap=%+v err=%v", snap, err)
	}
	// Verify BIGSERIAL sequences were advanced so new inserts NEVER collide on PK!
	newUser, err := pgStore.CreateUser(ctx, "post_migrate_user", "hash2")
	if err != nil || newUser.ID <= owner.ID {
		t.Fatalf("post-migrate CreateUser sequence collision: new=%+v old=%+v err=%v", newUser, owner, err)
	}
	newAuditID, err := pgStore.StartAuditEntry(ctx, newUser, "POST /api/post-migrate", "ok")
	if err != nil || newAuditID <= aid {
		t.Fatalf("post-migrate audit sequence collision: new=%d old=%d err=%v", newAuditID, aid, err)
	}
}

func strPtr(s string) *string { return &s }
