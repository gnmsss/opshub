// Package api implements the HTTP JSON API used by the web UI, plus the
// public endpoints used to install agents.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"opshub/deploy"
	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/common/version"
	auditdomain "opshub/internal/modules/audit/domain"
	containerdomain "opshub/internal/modules/container/domain"
	entitlementapp "opshub/internal/modules/entitlement/app"
	entitlementdomain "opshub/internal/modules/entitlement/domain"
	entitlementhttp "opshub/internal/modules/entitlement/http"
	entitlementinfra "opshub/internal/modules/entitlement/infra"
	nodedomain "opshub/internal/modules/node/domain"
	nodeinfra "opshub/internal/modules/node/infra"
	upgradeapp "opshub/internal/modules/sysupgrade/app"
	upgradehttp "opshub/internal/modules/sysupgrade/http"
	"opshub/internal/platform/eventbus"
	"opshub/internal/platform/extension"
	"opshub/internal/platform/httpkit"
	platformsecret "opshub/internal/platform/secret"
	"opshub/internal/server/backup"
	"opshub/internal/server/hub"
	"opshub/internal/server/notifications"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
	"opshub/internal/server/web"
)

const (
	sessionCookie  = "opshub_session"
	sessionTTL     = 7 * 24 * time.Hour
	enrollTokenTTL = 24 * time.Hour
)

type Config struct {
	// PublicURL is the externally reachable base URL (e.g.
	// https://ops.example.com). If empty it is derived from each request.
	PublicURL string
	// AgentDir holds prebuilt agent binaries named opshub-agent-<os>-<arch>.
	AgentDir string
	// WebFS is the built frontend (index.html at its root). May be nil.
	WebFS fs.FS
	// AppsDir is where app-store deployments are placed on managed servers.
	AppsDir string
	// NotificationTests is trusted deployment policy, not mutable by HTTP.
	NotificationTests store.NotificationTestPolicy
	// ComposeTicketPreview is opt-in and never changes the existing Compose routes.
	ComposeTicketPreview      bool
	ComposeHealth             ComposeHealthPolicy
	SSHLoopbackCheck          SSHLoopbackCheckPolicy
	Entitlement               *entitlementapp.Service
	Extensions                *extension.Registry
	ChangeGate                auditdomain.ChangeGate
	SecretBox                 *platformsecret.Box
	EventBus                  *eventbus.Bus
	AgentRouter               nodedomain.AgentRouter
	NodeExecutor              nodedomain.NodeExecutor
	ComposeRunner             containerdomain.ComposeRunner
	TrustedProxies            []netip.Prefix
	MaxUploadBytes            int64
	AllowDockerInspectSecrets bool
	DirectNotificationSender  *notifications.DirectSender
	SysUpgrade                *upgradeapp.Service
	MaintenanceBarrier        *upgradeapp.MaintenanceBarrier
}

type API struct {
	cfg              Config
	store            *store.Store
	hub              *hub.Hub
	web              *web.Manager
	bk               *backup.Manager
	box              *secret.Box
	log              *slog.Logger
	limiter          *loginLimiter
	audit            auditSink
	auditHealth      auditHealthState
	notificationTest notificationTestState
	sshLoopback      sshLoopbackState
	entitlement      *entitlementapp.Service
	entitlementHTTP  *entitlementhttp.Handler
	wave1Mu          sync.Mutex
	wave1            *wave1Modules
	wave2HostOpsMu   sync.Mutex
	wave2HostOps     *wave2HostOpsModules
	wave2cMu         sync.Mutex
	wave2c           *wave2cModules
	wave2dMu         sync.Mutex
	wave2d           *wave2dModules
	sshExecMu        sync.Mutex
	sshExec          *nodeinfra.SSHNodeExecutor
}

func New(cfg Config, st *store.Store, h *hub.Hub, wm *web.Manager, bk *backup.Manager, box *secret.Box, log *slog.Logger) *API {
	if st != nil && box != nil && st.SecretBox() == nil {
		st.SetSecretBox(box)
	}
	entSvc := cfg.Entitlement
	if entSvc == nil && st != nil {
		adapter := entitlementinfra.NewStoreAdapter(st)
		entSvc = entitlementapp.NewService(entitlementapp.Config{Version: version.Version, Extensions: cfg.Extensions}, nil, adapter, adapter)
	} else if entSvc != nil && cfg.Extensions != nil {
		entSvc.SetExtensions(cfg.Extensions)
	}
	var entHandler *entitlementhttp.Handler
	if entSvc != nil {
		entHandler = entitlementhttp.NewHandler(entSvc)
	}
	a := &API{
		cfg:             cfg,
		store:           st,
		hub:             h,
		web:             wm,
		bk:              bk,
		box:             box,
		log:             log,
		limiter:         newLoginLimiter(),
		audit:           st,
		entitlement:     entSvc,
		entitlementHTTP: entHandler,
	}
	if cfg.Extensions != nil {
		cfg.Extensions.SetHTTPGovernance(a)
	}
	if wm != nil {
		wm.SetAgentDialer(a.agentRouter())
	}
	if bk != nil {
		bk.SetAgentDialer(a.agentRouter())
	}
	return a
}

func (a *API) Handler() http.Handler {
	a.initNotificationTests()
	mux := http.NewServeMux()

	// Public
	mux.HandleFunc("GET /api/public/bootstrap", a.publicBootstrap)
	mux.HandleFunc("/api/public/setup/", func(w http.ResponseWriter, r *http.Request) {
		httpkit.WriteError(w, r, httpkit.SetupAlreadyCompleted("server setup has already been completed"))
	})
	mux.HandleFunc("POST /api/auth/login", a.login)
	mux.HandleFunc("POST /api/auth/logout", a.logout)
	mux.HandleFunc("GET /api/version", a.version)
	mux.HandleFunc("GET /install.sh", a.installScript)
	mux.HandleFunc("GET /download/{file}", a.downloadAgentArtifact)

	// Authenticated
	mux.Handle("GET /api/system/capabilities", a.authed(a.systemCapabilities))
	mux.Handle("POST /api/system/license", a.authed(a.installLicense))
	mux.Handle("DELETE /api/system/license", a.authed(a.deleteLicense))
	if a.cfg.SysUpgrade != nil {
		uh := upgradehttp.NewHandler(a.cfg.SysUpgrade)
		mux.Handle("GET /api/system/upgrade/status", a.authedPerm("system", "read", uh.Status))
		mux.Handle("GET /api/system/upgrade/history", a.authedPerm("system", "read", uh.History))
		mux.Handle("POST /api/system/upgrade/check", a.authedPerm("system", "write", uh.Check))
		mux.Handle("POST /api/system/upgrade/preflight", a.authedPerm("system", "write", uh.Preflight))
		mux.Handle("POST /api/system/upgrade/upload", a.authedPerm("system", "write", uh.Upload))
		mux.Handle("POST /api/system/upgrade/start", a.authedPerm("system", "write", func(w http.ResponseWriter, r *http.Request) {
			actor := ""
			if u := userFrom(r.Context()); u != nil {
				actor = u.Username
			}
			if !a.EvaluateChangeGate(w, r, auditdomain.ChangeProposal{
				Action:       "system.upgrade.start",
				ResourceType: "system_upgrade",
				ResourceID:   "control-plane",
				Summary:      "Start control-plane version upgrade",
			}) {
				return
			}
			uh.Start(w, r, actor)
		}))
		mux.Handle("POST /api/system/upgrade/reset-halted", a.authedPerm("system", "write", func(w http.ResponseWriter, r *http.Request) {
			actor := ""
			if u := userFrom(r.Context()); u != nil {
				actor = u.Username
			}
			if !a.EvaluateChangeGate(w, r, auditdomain.ChangeProposal{
				Action:       "system.upgrade.reset_halted",
				ResourceType: "system_upgrade",
				ResourceID:   "control-plane",
				Summary:      "Reset ROLLBACK_FAILED_HALTED state after manual recovery",
			}) {
				return
			}
			uh.ResetHalted(w, r, actor)
		}))
	}
	mux.Handle("GET /api/auth/me", a.authed(a.me))
	mux.Handle("POST /api/auth/password", a.authed(a.changePassword))
	mux.Handle("GET /api/audit-logs", a.authedPerm("audit", "read", a.listAuditEntries))
	a.registerWave1IdentityAuditRoutes(mux)
	mux.Handle("GET /api/notification-providers", a.authedPerm("alerts", "read", a.notificationProviders))
	mux.Handle("GET /api/notification-tests/capability", a.authedPerm("alerts", "read", a.notificationTestCapability))
	mux.Handle("POST /api/notification-tests/preview", a.authedPerm("alerts", "write", a.previewNotificationTest))
	mux.Handle("POST /api/notification-tests/{id}/execute", a.authedPerm("alerts", "write", a.executeNotificationTest))
	if notificationSMSReceiptEnabled(a.cfg.NotificationTests) {
		mux.Handle("POST /api/notification-tests/{id}/receipt", a.authedPerm("alerts", "write", a.querySMSNotificationReceipt))
	}
	mux.Handle("GET /api/notification-tests", a.authedPerm("alerts", "read", a.listNotificationTests))
	mux.Handle("GET /api/notification-tests/{id}", a.authedPerm("alerts", "read", a.getNotificationTest))
	mux.Handle("GET /api/notification-channels", a.authedPerm("alerts", "read", a.listNotificationChannels))
	mux.Handle("POST /api/notification-channels", a.authedPerm("alerts", "write", a.createNotificationChannel))
	mux.Handle("GET /api/notification-channels/{id}", a.authedPerm("alerts", "read", a.getNotificationChannel))
	mux.Handle("PUT /api/notification-channels/{id}", a.authedPerm("alerts", "write", a.updateNotificationChannel))
	mux.Handle("DELETE /api/notification-channels/{id}", a.authedPerm("alerts", "write", a.deleteNotificationChannel))
	mux.Handle("GET /api/servers", a.authed(a.listServersWave1))
	mux.Handle("GET /api/servers/{id}", a.authed(a.getServerWave1))
	mux.Handle("GET /api/ssh-servers", a.authedPerm("hosts", "read", a.listSSHServers))
	mux.Handle("POST /api/ssh-servers", a.authedPerm("hosts", "write", a.createSSHServer))
	mux.Handle("GET /api/ssh-servers/{id}", a.authedPerm("hosts", "read", a.getSSHServer))
	if a.cfg.SSHLoopbackCheck.Enabled() {
		mux.Handle(store.SSHLoopbackCheckAction, a.authedPerm("hosts", "write", a.verifySSHLoopback))
	}
	mux.Handle("PUT /api/ssh-servers/{id}", a.authedPerm("hosts", "write", a.updateSSHServer))
	mux.Handle("DELETE /api/ssh-servers/{id}", a.authedPerm("hosts", "write", a.deleteSSHServer))
	mux.Handle("PATCH /api/servers/{id}", a.authed(a.updateServerWave1))
	mux.Handle("DELETE /api/servers/{id}", a.authedPerm("hosts", "write", a.deleteServer))
	mux.Handle("POST /api/enroll-tokens", a.authedPerm("hosts", "write", a.createEnrollToken))
	mux.Handle("GET /api/servers/{id}/metrics", a.authedPerm("hosts", "read", a.serverMetrics))

	// Terminal & files (proxied to the agent over its reverse tunnel)
	mux.Handle("GET /api/servers/{id}/terminal", a.authedPerm("hosts", "write", a.terminal))
	mux.Handle("GET /api/servers/{id}/files", a.authedPerm("hosts", "read", a.listFiles))
	mux.Handle("GET /api/servers/{id}/files/content", a.authedPerm("hosts", "read", a.readFileContent))
	mux.Handle("PUT /api/servers/{id}/files/content", a.authedPerm("hosts", "write", a.writeFileContent))
	mux.Handle("GET /api/servers/{id}/files/download", a.authedPerm("hosts", "read", a.downloadFile))
	mux.Handle("POST /api/servers/{id}/files/upload", a.authedPerm("hosts", "write", a.uploadFile))
	mux.Handle("POST /api/servers/{id}/files/mkdir", a.authedPerm("hosts", "write", a.makeDir))
	mux.Handle("POST /api/servers/{id}/files/rename", a.authedPerm("hosts", "write", a.renameFile))
	mux.Handle("POST /api/servers/{id}/files/delete", a.authedPerm("hosts", "write", a.deleteFiles))
	mux.Handle("POST /api/servers/{id}/files/chmod", a.authedPerm("hosts", "write", a.chmodFile))

	// Docker
	mux.Handle("GET /api/docker/containers", a.authedPerm("docker", "read", a.dockerOverview))
	mux.Handle("GET /api/docker/overview", a.authedPerm("docker", "read", a.dockerOverview))
	if a.hub != nil || a.cfg.AgentRouter != nil {
		a.registerComposeHealth(mux, a.agentRouter().DialVerifiedControl)
	}
	mux.Handle("POST /api/docker/containers/batch", a.authedPerm("docker", "write", a.dockerBatch))
	mux.Handle("POST /api/docker/images/pull", a.authedPerm("docker", "write", a.dockerPull))
	mux.Handle("GET /api/servers/{id}/docker/info", a.authedPerm("docker", "read", a.dockerInfo))
	mux.Handle("POST /api/servers/{id}/docker/install", a.authedPerm("docker", "write", a.installDocker))
	mux.Handle("GET /api/servers/{id}/docker/stats", a.authedPerm("docker", "read", a.dockerStats))
	mux.Handle("GET /api/servers/{id}/docker/containers/{cid}", a.authedPerm("docker", "read", a.dockerInspect))
	mux.Handle("GET /api/servers/{id}/docker/containers/{cid}/logs", a.authedPerm("docker", "read", a.dockerLogs))
	mux.Handle("POST /api/servers/{id}/docker/containers/{cid}/{action}", a.authedPerm("docker", "write", a.dockerContainerAction))
	mux.Handle("DELETE /api/servers/{id}/docker/containers/{cid}", a.authedPerm("docker", "write", a.dockerRemoveContainer))
	mux.Handle("GET /api/servers/{id}/docker/images", a.authedPerm("docker", "read", a.dockerImages))
	mux.Handle("DELETE /api/servers/{id}/docker/images/{iid}", a.authedPerm("docker", "write", a.dockerRemoveImage))
	mux.Handle("POST /api/servers/{id}/docker/images/prune", a.authedPerm("docker", "write", a.dockerPruneImages))
	mux.Handle(store.ComposeActionAuditPattern, a.authedPerm("docker", "write", a.composeAction))
	mux.Handle("GET /api/docker/compose/ticket-capability", a.authedPerm("docker", "read", a.composeTicketCapability))
	a.registerComposeTicketRoutes(mux, a.prepareComposeTicketRunner)
	mux.Handle("GET /api/servers/{id}/docker/compose/receipts", a.authedPerm("docker", "read", a.composeReceiptStatus))
	mux.Handle("GET /api/servers/{id}/docker/compose/receipts/{audit}", a.authedPerm("docker", "read", a.composeExactReceipt))

	// App store
	mux.Handle("GET /api/apps", a.authedPerm("docker", "read", a.listApps))
	mux.Handle("POST /api/apps/deploy", a.authedPerm("docker", "write", a.deployApp))

	// Websites & certificates
	mux.Handle("GET /api/web/envs", a.authedPerm("sites", "read", a.listWebEnvs))
	mux.Handle("GET /api/sites/discovered", a.authed(a.listWebDiscovery))
	mux.Handle("GET /api/servers/{id}/web/env", a.authedPerm("sites", "read", a.getWebEnv))
	mux.Handle("POST /api/servers/{id}/web/env", a.authedPerm("sites", "write", a.setupWebEnv))
	mux.Handle("GET /api/servers/{id}/web/native-setup", a.authedPerm("sites", "read", a.nativeSetupStatus))
	mux.Handle("POST /api/servers/{id}/web/native-setup/prepare", a.authedPerm("sites", "write", a.prepareNativeSetup))
	mux.Handle("GET /api/sites", a.authedPerm("sites", "read", a.listSites))
	mux.Handle("POST /api/sites", a.authedPerm("sites", "write", a.createSite))
	mux.Handle("PUT /api/sites/{sid}", a.authedPerm("sites", "write", a.updateSite))
	mux.Handle("DELETE /api/sites/{sid}", a.authedPerm("sites", "write", a.deleteSite))
	mux.Handle("GET /api/sites/{sid}/config", a.authedPerm("sites", "read", a.siteConfig))
	mux.Handle("GET /api/sites/{sid}/config/live", a.authedPerm("sites", "read", a.siteLiveConfig))
	mux.Handle("GET /api/sites/{sid}/logs", a.authedPerm("sites", "read", a.siteLogs))
	mux.Handle("POST /api/sites/{sid}/cert/issue", a.authedPerm("sites", "write", a.issueCert))
	mux.Handle("POST /api/sites/{sid}/cert/upload", a.authedPerm("sites", "write", a.uploadCert))
	mux.Handle("PATCH /api/sites/{sid}/cert", a.authedPerm("sites", "write", a.patchCert))
	mux.Handle("DELETE /api/sites/{sid}/cert", a.authedPerm("sites", "write", a.deleteCert))
	mux.Handle("GET /api/settings/acme", a.authedPerm("sites", "read", a.acmeSettings))

	// Databases
	mux.Handle("GET /api/db/instances", a.authedPerm("databases", "read", a.listDBInstances))
	mux.Handle("GET /api/db/discover", a.authedPerm("databases", "read", a.discoverDB))
	mux.Handle("POST /api/db/instances", a.authedPerm("databases", "write", a.createDBInstance))
	mux.Handle("PUT /api/db/instances/{iid}", a.authedPerm("databases", "write", a.updateDBInstance))
	mux.Handle("DELETE /api/db/instances/{iid}", a.authedPerm("databases", "write", a.deleteDBInstance))
	mux.Handle("GET /api/db/instances/{iid}/info", a.authedPerm("databases", "read", a.dbInfo))
	mux.Handle("GET /api/db/instances/{iid}/databases", a.authedPerm("databases", "read", a.listDatabases))
	mux.Handle("POST /api/db/instances/{iid}/databases", a.authedPerm("databases", "write", a.createDatabase))
	mux.Handle("DELETE /api/db/instances/{iid}/databases/{name}", a.authedPerm("databases", "write", a.dropDatabase))
	mux.Handle("POST /api/db/instances/{iid}/databases/{name}/import", a.authedPerm("databases", "write", a.importDatabase))
	mux.Handle("POST /api/db/instances/{iid}/backup", a.authedPerm("databases", "write", a.backupDatabase))
	mux.Handle("GET /api/db/instances/{iid}/users", a.authedPerm("databases", "read", a.listDBUsers))
	mux.Handle("POST /api/db/instances/{iid}/users/password", a.authedPerm("databases", "write", a.setDBPassword))
	mux.Handle("DELETE /api/db/instances/{iid}/users/{user}", a.authedPerm("databases", "write", a.dropDBUser))

	// Backups
	mux.Handle("GET /api/backup/storages", a.authedPerm("backups", "read", a.listStorages))
	mux.Handle("POST /api/backup/storages", a.authedPerm("backups", "write", a.createStorage))
	mux.Handle("PUT /api/backup/storages/{sid}", a.authedPerm("backups", "write", a.updateStorage))
	mux.Handle("DELETE /api/backup/storages/{sid}", a.authedPerm("backups", "write", a.deleteStorage))
	mux.Handle("GET /api/backup/jobs", a.authedPerm("backups", "read", a.listJobs))
	mux.Handle("POST /api/backup/jobs", a.authedPerm("backups", "write", a.createJob))
	mux.Handle("PUT /api/backup/jobs/{jid}", a.authedPerm("backups", "write", a.updateJob))
	mux.Handle("DELETE /api/backup/jobs/{jid}", a.authedPerm("backups", "write", a.deleteJob))
	mux.Handle("POST /api/backup/jobs/{jid}/run", a.authedPerm("backups", "write", a.runJob))
	mux.Handle("POST /api/backup/run", a.authedPerm("backups", "write", a.runOnce))
	mux.Handle("GET /api/backup/records", a.authedPerm("backups", "read", a.listRecords))
	mux.Handle("GET /api/backup/records/{rid}/download", a.authedPerm("backups", "write", a.downloadRecord))
	mux.Handle("POST /api/backup/records/{rid}/restore", a.authedPerm("backups", "write", a.restoreRecord))
	mux.Handle("DELETE /api/backup/records/{rid}", a.authedPerm("backups", "write", a.deleteRecord))

	a.registerWave1NodeTelemetryRoutes(mux)
	a.registerWave2RuntimeSiteRoutes(mux)
	a.registerWave2HostOpsRoutes(mux)
	a.registerWave2AutomationContainerRoutes(mux)
	a.registerWave2AlertingSettingsRoutes(mux)
	a.registerWave5ACEWorkloadsRoutes(mux)
	a.registerWave5BCEHostOpsRoutes(mux)
	a.mountExtensionRoutes(mux)

	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, http.StatusNotFound, "not found")
	})
	mux.Handle("/", a.spa())
	var h http.Handler = mux
	if ext := a.extensions(); ext != nil {
		mws := ext.Middlewares()
		for i := len(mws) - 1; i >= 0; i-- {
			if mws[i] != nil {
				h = mws[i](h)
			}
		}
	}
	if a.cfg.MaintenanceBarrier != nil {
		h = a.cfg.MaintenanceBarrier.HTTPMiddleware(h)
	}
	return httpkit.RequestIDMiddleware(securityHeaders(a.wrapWave1Security(h)))
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func readJSON(r *http.Request, v any) error {
	// Requiring a JSON content type blocks simple cross-site form posts (CSRF).
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		return errors.New("content-type must be application/json")
	}
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func isHTTPS(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func (a *API) baseURL(r *http.Request) string {
	if a.cfg.PublicURL != "" {
		return strings.TrimRight(a.cfg.PublicURL, "/")
	}
	scheme := "http"
	if isHTTPS(r) {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

// ---- auth ----

type ctxKey struct{}

func userFrom(ctx context.Context) *store.User {
	u, _ := ctx.Value(ctxKey{}).(*store.User)
	return u
}

func normOrgID(orgID string) string {
	orgID = strings.TrimSpace(orgID)
	if orgID == "" {
		return "default"
	}
	return orgID
}

// serverBelongsToActor reports whether serverID exists and belongs to actor's active org.
func (a *API) serverBelongsToActor(r *http.Request, serverID string) bool {
	if strings.TrimSpace(serverID) == "" || a.store == nil {
		return false
	}
	srv, err := a.store.GetServer(r.Context(), strings.TrimSpace(serverID))
	if err != nil || srv == nil {
		return false
	}
	return normOrgID(srv.OrgID) == normOrgID(a.actorFromRequest(r).OrgID)
}

// resolveRequestedOrg enforces [P1-2] strict X-OpsHub-Org-Id authorization.
// Platform default-org owners or users with an explicit role binding in the
// target non-archived organization may switch context; any forged header by an
// unauthorized user is strictly rejected with 403 FORBIDDEN.
func (a *API) resolveRequestedOrg(r *http.Request, u *store.User) (string, bool) {
	baseOrg := normOrgID(u.OrgID)
	reqOrg := strings.TrimSpace(r.Header.Get("X-OpsHub-Org-Id"))
	if reqOrg == "" || reqOrg == baseOrg {
		return baseOrg, true
	}
	if a.store == nil || a.store.PlatformDB() == nil {
		return "", false
	}
	var existsID string
	if err := a.store.PlatformDB().QueryRowContext(r.Context(),
		`SELECT id FROM organizations WHERE id = ?`, reqOrg,
	).Scan(&existsID); err != nil {
		return "", false
	}
	var status string
	if err := a.store.PlatformDB().QueryRowContext(r.Context(),
		`SELECT status FROM organizations WHERE id = ?`, reqOrg,
	).Scan(&status); err == nil && status == "archived" {
		return "", false
	}
	// Platform default-org owner may switch across active/suspended orgs.
	if baseOrg == "default" && u.Role == "owner" {
		return reqOrg, true
	}
	// Otherwise require an explicit user_role_bindings membership in reqOrg.
	var bindingCount int
	if err := a.store.PlatformDB().QueryRowContext(r.Context(),
		`SELECT COUNT(*) FROM user_role_bindings WHERE user_id = ? AND org_id = ?`, u.ID, reqOrg,
	).Scan(&bindingCount); err == nil && bindingCount > 0 {
		return reqOrg, true
	}
	return "", false
}

func (a *API) authed(fn http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "not logged in")
			return
		}
		u, err := a.store.UserBySession(r.Context(), c.Value)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "session expired")
			return
		}
		effectiveOrg, ok := a.resolveRequestedOrg(r, u)
		if !ok {
			httpkit.WriteError(w, r, httpkit.Forbidden("cannot switch to unauthorized organization"))
			return
		}
		uEffective := *u
		uEffective.OrgID = effectiveOrg
		ctx := context.WithValue(r.Context(), ctxKey{}, &uEffective)
		ctx = extension.WithActor(ctx, extension.ActorContext{
			UserID:   uEffective.ID,
			OrgID:    uEffective.OrgID,
			Username: uEffective.Username,
			Role:     uEffective.Role,
		})
		if ticket := strings.TrimSpace(r.Header.Get("X-Approval-Ticket")); ticket != "" {
			ctx = auditdomain.WithApprovalTicket(ctx, ticket)
		}
		r = r.WithContext(ctx)
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			a.auditMutation(w, r, &uEffective, fn)
		default:
			fn(w, r)
		}
	})
}

func (a *API) authedPerm(resource, action string, fn http.HandlerFunc) http.Handler {
	return a.authed(func(w http.ResponseWriter, r *http.Request) {
		if !a.authorizeRequest(w, r, resource, action) {
			return
		}
		fn(w, r)
	})
}

// Exported middleware & governance wrappers for extension handlers.

func (a *API) Authed(fn http.HandlerFunc) http.Handler { return a.authed(fn) }

func (a *API) AuthedPerm(resource, action string, fn http.HandlerFunc) http.Handler {
	return a.authedPerm(resource, action, fn)
}

func (a *API) AuthorizeRequest(w http.ResponseWriter, r *http.Request, resource, action string) bool {
	return a.authorizeRequest(w, r, resource, action)
}

func (a *API) AuditMutation(w http.ResponseWriter, r *http.Request, user *store.User, fn http.HandlerFunc) {
	a.auditMutation(w, r, user, fn)
}

// RecordSystemAudit records a structured high-risk control-plane audit event
// routed through Wave 1 AuditService (including EE hash-chain & SIEM sinks).
func (a *API) RecordSystemAudit(ctx context.Context, actor, action, target string, meta map[string]any) {
	if a == nil {
		return
	}
	if w1 := a.ensureWave1(); w1 != nil && w1.auditSvc != nil {
		_ = w1.auditSvc.Record(ctx, auditdomain.AuditEvent{
			OrgID:      "default",
			Username:   actor,
			Action:     action,
			Target:     target,
			Module:     "system_upgrade",
			HTTPStatus: 200,
			Outcome:    "response_recorded",
			Metadata:   meta,
		})
	}
}

// EvaluateChangeGate evaluates a high-risk operation against the active ChangeGate.
// Returns true if allowed to proceed; writes 202 APPROVAL_REQUIRED or 403 FORBIDDEN
// and returns false if intercepted or denied.
func (a *API) EvaluateChangeGate(w http.ResponseWriter, r *http.Request, proposal auditdomain.ChangeProposal) bool {
	gate := a.changeGate()
	if gate == nil {
		return true
	}
	actor := a.actorFromRequest(r)
	if proposal.OrgID == "" {
		proposal.OrgID = actor.OrgID
	}
	if proposal.ActorID == "" && actor.UserID > 0 {
		proposal.ActorID = fmt.Sprintf("%d", actor.UserID)
	}
	if proposal.ActorName == "" {
		proposal.ActorName = actor.Username
	}
	if ticket := strings.TrimSpace(r.Header.Get("X-Approval-Ticket")); ticket != "" {
		if proposal.Metadata == nil {
			proposal.Metadata = map[string]any{}
		}
		if _, exists := proposal.Metadata["approval_ticket"]; !exists {
			proposal.Metadata["approval_ticket"] = ticket
		}
	}
	dec, err := gate.Evaluate(r.Context(), proposal)
	if err != nil {
		if errors.Is(err, auditdomain.ErrMaintenanceWindowPending) {
			httpkit.WriteError(w, r, httpkit.Conflict(err.Error(), map[string]any{"reason": "maintenance_window_pending"}))
			return false
		}
		httpkit.WriteError(w, r, httpkit.InternalError("change gate evaluation failed"))
		return false
	}
	switch dec.Action {
	case auditdomain.GateAllow, "":
		return true
	case auditdomain.GateRequireApproval:
		msg := dec.Reason
		if msg == "" {
			msg = "operation requires change approval"
		}
		httpkit.WriteError(w, r, httpkit.ApprovalRequired(dec.ProposalID, msg, map[string]any{
			"approvers_required": dec.ApproversRequired,
			"action":             proposal.Action,
			"resource_type":      proposal.ResourceType,
			"resource_id":        proposal.ResourceID,
		}))
		return false
	case auditdomain.GateDeny:
		msg := dec.Reason
		if msg == "" {
			msg = "operation denied by change governance policy"
		}
		httpkit.WriteError(w, r, httpkit.Forbidden(msg))
		return false
	default:
		httpkit.WriteError(w, r, httpkit.Forbidden("operation blocked by change governance"))
		return false
	}
}

// dummyHash is compared against when the user doesn't exist so that login
// timing doesn't reveal which usernames are valid.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("opshub-dummy"), bcrypt.DefaultCost)

func (a *API) login(w http.ResponseWriter, r *http.Request) {
	a.wave1Login(w, r)
}

func (a *API) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		_ = a.store.DeleteSession(r.Context(), c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) me(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, userFrom(r.Context()))
}

func (a *API) changePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	u := userFrom(r.Context())
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.OldPassword)) != nil {
		writeErr(w, http.StatusBadRequest, "当前密码不正确")
		return
	}
	if len(req.NewPassword) < 8 || len(req.NewPassword) > 72 {
		writeErr(w, http.StatusBadRequest, "新密码长度需为 8-72 位")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	c, _ := r.Cookie(sessionCookie)
	if err := a.store.ChangePassword(r.Context(), u.ID, string(hash), c.Value); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	a.log.Info("password changed", "username", u.Username, "ip", a.requestClientIP(r))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) version(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"version": version.Version, "commit": version.Commit})
}

// ---- servers ----

type serverView struct {
	*store.Server
	hub.Status
	AgentControlTunnelAttached *bool `json:"agent_control_tunnel_attached,omitempty"`
}

func (a *API) listServers(w http.ResponseWriter, r *http.Request) {
	servers, err := a.store.ListServersByOrg(r.Context(), a.actorFromRequest(r).OrgID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	out := make([]serverView, 0, len(servers))
	for _, s := range servers {
		view := serverView{Server: s}
		if s.Mode == "agent" {
			view.Status = a.agentRouter().HostStatus(s.ID)
			view.AgentControlTunnelAttached = &view.Status.ControlTunnelAttached
		}
		out = append(out, view)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

func (a *API) updateServer(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Name) > 64 {
		writeErr(w, http.StatusBadRequest, "名称长度需为 1-64")
		return
	}
	err := a.store.RenameServer(r.Context(), r.PathValue("id"), req.Name)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "server not found")
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) deleteServer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	payload, _ := json.Marshal(map[string]any{"server_id": id})
	if !a.EvaluateChangeGate(w, r, auditdomain.ChangeProposal{
		Action:       "servers.delete",
		ResourceType: "host",
		ResourceID:   id,
		Summary:      "Delete managed server " + id,
		Payload:      payload,
	}) {
		return
	}
	err := a.store.DeleteServer(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "server not found")
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	a.agentRouter().Disconnect(id)
	a.log.Info("server deleted", "id", id, "by", userFrom(r.Context()).Username)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) ensureEntitlement() (*entitlementapp.Service, *entitlementhttp.Handler) {
	if a.entitlement != nil && a.entitlementHTTP != nil {
		return a.entitlement, a.entitlementHTTP
	}
	if a.store == nil {
		return nil, nil
	}
	adapter := entitlementinfra.NewStoreAdapter(a.store)
	svc := entitlementapp.NewService(entitlementapp.Config{Version: version.Version, Extensions: a.cfg.Extensions}, nil, adapter, adapter)
	return svc, entitlementhttp.NewHandler(svc)
}

func (a *API) extensions() *extension.Registry {
	if a == nil {
		return nil
	}
	return a.cfg.Extensions
}

func (a *API) changeGate() auditdomain.ChangeGate {
	base := a.cfg.ChangeGate
	if ext := a.extensions(); ext != nil {
		return ext.DecorateChangeGate(base)
	}
	if base != nil {
		return base
	}
	return auditdomain.NoopChangeGate{}
}

type decoratedAgentRouter struct {
	dialer extension.AgentControlDialer
	base   nodedomain.AgentRouter
}

func (d decoratedAgentRouter) DialControl(ctx context.Context, hostID string) (agentv1.AgentControlServiceClient, error) {
	return d.dialer.DialControl(ctx, hostID)
}

func (d decoratedAgentRouter) DialVerifiedControl(ctx context.Context, hostID string) (agentv1.AgentControlServiceClient, context.Context, error) {
	return d.dialer.DialVerifiedControl(ctx, hostID)
}

func (d decoratedAgentRouter) HostStatus(hostID string) hub.Status {
	return d.base.HostStatus(hostID)
}

func (d decoratedAgentRouter) Disconnect(hostID string) {
	d.base.Disconnect(hostID)
}

func (a *API) agentRouter() nodedomain.AgentRouter {
	base := a.cfg.AgentRouter
	if base == nil {
		base = nodeinfra.NewHubRouter(a.hub)
	}
	if a.store != nil && a.box != nil {
		base = nodeinfra.NewModeAwareAgentRouter(base, a.store, a.sshNodeExecutor())
	}
	if ext := a.extensions(); ext != nil {
		dialer := ext.DecorateAgentRouter(base)
		if dialer != nil {
			return decoratedAgentRouter{dialer: dialer, base: base}
		}
	}
	return base
}

func (a *API) requireFeature(feature string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entSvc, _ := a.ensureEntitlement()
		if entSvc == nil {
			httpkit.WriteError(w, r, httpkit.InternalError("entitlement service unavailable"))
			return
		}
		ok, err := entSvc.HasFeature(r.Context(), feature)
		if err != nil {
			httpkit.WriteError(w, r, httpkit.InternalError("failed to evaluate license entitlement"))
			return
		}
		if !ok {
			httpkit.WriteError(w, r, httpkit.FeatureRequiresEE(
				feature,
				string(entitlementdomain.EditionCE),
				"This feature requires an OpsHub Enterprise Edition license with "+feature,
			))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RequireFeature wraps next with an EE license feature gate, returning HTTP 403
// FEATURE_REQUIRES_EE when feature is not licensed.
func (a *API) RequireFeature(feature string, next http.Handler) http.Handler {
	return a.requireFeature(feature, next)
}

func (a *API) mountExtensionRoutes(mux *http.ServeMux) {
	ext := a.extensions()
	if ext == nil {
		return
	}
	ext.MountRoutes(mux)
	for _, route := range ext.EERoutes() {
		h := route.Handler
		if route.RequiredFeature != "" {
			h = a.requireFeature(route.RequiredFeature, h)
		}
		if route.RequiredResource != "" && route.RequiredAction != "" {
			h = a.authedPerm(route.RequiredResource, route.RequiredAction, h.ServeHTTP)
		} else if route.RequireAuth {
			h = a.authed(h.ServeHTTP)
		}
		mux.Handle(route.Pattern, h)
	}
}

func (a *API) publicBootstrap(w http.ResponseWriter, r *http.Request) {
	_, h := a.ensureEntitlement()
	if h == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("entitlement unavailable"))
		return
	}
	h.Bootstrap(w, r)
}

func (a *API) systemCapabilities(w http.ResponseWriter, r *http.Request) {
	_, h := a.ensureEntitlement()
	if h == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("entitlement unavailable"))
		return
	}
	h.Capabilities(w, r, a.actorSnapshot(r))
}

func (a *API) installLicense(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "license", "write") {
		return
	}
	_, h := a.ensureEntitlement()
	if h == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("entitlement unavailable"))
		return
	}
	h.InstallLicense(w, r, a.actorSnapshot(r))
}

func (a *API) deleteLicense(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeRequest(w, r, "license", "write") {
		return
	}
	_, h := a.ensureEntitlement()
	if h == nil {
		httpkit.WriteError(w, r, httpkit.InternalError("entitlement unavailable"))
		return
	}
	h.DeleteLicense(w, r, a.actorSnapshot(r))
}

func (a *API) createEnrollToken(w http.ResponseWriter, r *http.Request) {
	if svc, _ := a.ensureEntitlement(); svc != nil {
		if err := svc.CheckCanAdd(r.Context(), entitlementdomain.ResourceManagedHosts); err != nil {
			if entitlementhttp.WriteQuotaError(w, r, err) {
				return
			}
			httpkit.WriteError(w, r, httpkit.InternalError("internal error"))
			return
		}
	}
	token, exp, err := a.store.CreateEnrollToken(r.Context(), userFrom(r.Context()).ID, enrollTokenTTL)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	base := a.baseURL(r)
	cmd := fmt.Sprintf("curl -fsSL %s/install.sh | sudo bash -s -- --server %s --token %s", base, base, token)
	writeJSON(w, http.StatusOK, map[string]any{
		"token":      token,
		"expires_at": exp.Unix(),
		"command":    cmd,
	})
}

// ---- agent install ----

func (a *API) installScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(deploy.InstallScript)
}

var agentFileRe = regexp.MustCompile(`^opshub-agent-(linux|darwin)-(amd64|arm64|arm|386)$`)

func (a *API) downloadAgent(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	if !agentFileRe.MatchString(name) {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	p := filepath.Join(a.cfg.AgentDir, name)
	if _, err := os.Stat(p); err != nil {
		writeErr(w, http.StatusNotFound, "agent binary not available for this platform: "+name)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeFile(w, r, p)
}

// ---- frontend ----

func (a *API) spa() http.Handler {
	if a.cfg.WebFS == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "web UI not built; run `make web`", http.StatusNotFound)
		})
	}
	files := http.FileServerFS(a.cfg.WebFS)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if p == "" {
			p = "index.html"
		}
		if _, err := fs.Stat(a.cfg.WebFS, p); err != nil {
			// Client-side route: serve index.html.
			r = r.Clone(r.Context())
			r.URL.Path = "/"
			p = "index.html"
		}
		if strings.HasPrefix(p, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		files.ServeHTTP(w, r)
	})
}

// ---- login rate limiting ----

type loginLimiter struct {
	mu    sync.Mutex
	fails map[string][]time.Time
}

const (
	loginWindow   = 10 * time.Minute
	loginMaxFails = 5
)

func newLoginLimiter() *loginLimiter { return &loginLimiter{fails: map[string][]time.Time{}} }

func (l *loginLimiter) prune(ip string) []time.Time {
	cut := time.Now().Add(-loginWindow)
	kept := l.fails[ip][:0]
	for _, t := range l.fails[ip] {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(l.fails, ip)
		return nil
	}
	l.fails[ip] = kept
	return kept
}

func (l *loginLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.prune(ip)) < loginMaxFails
}

func (l *loginLimiter) fail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.fails[ip] = append(l.prune(ip), time.Now())
}

func (l *loginLimiter) reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.fails, ip)
}
