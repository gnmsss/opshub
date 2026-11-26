package extension

import (
	"context"
	"io"
	"net/http"
	"time"

	agentv1 "opshub/gen/opshub/agent/v1"
	auditdomain "opshub/internal/modules/audit/domain"
	identitydomain "opshub/internal/modules/identity/domain"
	"opshub/internal/platform/ha"
)

// EERoute describes an HTTP route contributed by an EE extension.
// When RequireAuth is true (or RequiredResource/RequiredAction are set), the
// server wraps Handler behind OpsHub's session authentication, RBAC permission
// check, & mutation audit middleware. When RequiredFeature is non-empty,
// requests are gated by EntitlementChecker.HasFeature(ctx, RequiredFeature),
// returning HTTP 403 FEATURE_REQUIRES_EE if unlicensed.
type EERoute struct {
	Pattern          string
	RequiredFeature  string
	RequiredResource string
	RequiredAction   string
	RequireAuth      bool
	Handler          http.Handler
}

// HTTPGovernance exposes core RBAC authorization, feature gating, and ChangeGate
// evaluation to EE route handlers without coupling extension registration to
// internal/server/api construction order.
type HTTPGovernance interface {
	AuthorizeRequest(w http.ResponseWriter, r *http.Request, resource, action string) bool
	EvaluateChangeGate(w http.ResponseWriter, r *http.Request, proposal auditdomain.ChangeProposal) bool
	RequireFeature(feature string, next http.Handler) http.Handler
}

// ActorContext exposes authenticated request identity to extension HTTP handlers
// without coupling extensions to internal/server/api internals.
type ActorContext struct {
	UserID   int64
	OrgID    string
	Username string
	Role     string
}

type actorCtxKey struct{}

// WithActor attaches ActorContext to ctx.
func WithActor(ctx context.Context, actor ActorContext) context.Context {
	return context.WithValue(ctx, actorCtxKey{}, actor)
}

// ActorFromContext retrieves ActorContext from ctx if present.
func ActorFromContext(ctx context.Context) (ActorContext, bool) {
	if ctx == nil {
		return ActorContext{}, false
	}
	a, ok := ctx.Value(actorCtxKey{}).(ActorContext)
	return a, ok
}

// Middleware wraps an http.Handler in the server HTTP middleware chain.
type Middleware func(next http.Handler) http.Handler

// ChangeGateDecorator wraps or replaces the active ChangeGate (e.g. EE Approval Workflow).
type ChangeGateDecorator func(next auditdomain.ChangeGate) auditdomain.ChangeGate

// ProposalExecutor executes an approved domain ChangeProposal after atomic CAS
// (approved -> executing -> succeeded|failed) and expected_revision verification.
// Raw HTTP byte replay is forbidden by CTO architecture guardrails.
type ProposalExecutor interface {
	ActionPattern() string
	ExecuteProposal(ctx context.Context, proposal auditdomain.ChangeProposal, decryptedPayload []byte) error
}

// AuthorizerDecorator wraps or replaces the active RBAC Authorizer (e.g. EE Org/ResourceGroup + Custom RBAC + SoD).
type AuthorizerDecorator func(next identitydomain.Authorizer) identitydomain.Authorizer

// AuditSinkDecorator wraps the core AuditSink (e.g. EE SIEM real-time forwarder & tamper-evident hash chain).
type AuditSinkDecorator func(next auditdomain.AuditSink) auditdomain.AuditSink

// AgentControlDialer abstracts agent reverse-tunnel control dialing so EE
// multi-node HA extensions can transparently forward RPCs to peer replicas
// without coupling platform/extension to internal/server/hub.
type AgentControlDialer interface {
	DialControl(ctx context.Context, hostID string) (agentv1.AgentControlServiceClient, error)
	DialVerifiedControl(ctx context.Context, hostID string) (agentv1.AgentControlServiceClient, context.Context, error)
}

// AgentRouterDecorator wraps the core AgentControlDialer (e.g. EE multi-node HA tunnel forwarding).
type AgentRouterDecorator func(next AgentControlDialer) AgentControlDialer

// TerminalSessionMeta identifies an interactive browser-to-agent WebSocket PTY session.
type TerminalSessionMeta struct {
	SessionID string
	OrgID     string
	ServerID  string
	Container string
	UserID    int64
	Username  string
	ClientIP  string
	Cols      uint32
	Rows      uint32
}

// TerminalRecordingSink receives server-side teed PTY input/output/resize frames
// (for example, writing chunked encrypted asciicast v2 recordings without modifying the Agent proto).
type TerminalRecordingSink interface {
	OnOutput(at time.Time, data []byte)
	OnInput(at time.Time, data []byte)
	OnResize(at time.Time, cols, rows uint32)
	Close(exitCode int32) error
}

// TerminalRecorder starts a per-session PTY recording sink.
type TerminalRecorder interface {
	StartSession(ctx context.Context, meta TerminalSessionMeta) (TerminalRecordingSink, error)
}

// CommandDecision is the evaluation result of inspecting terminal input bytes.
type CommandDecision struct {
	Blocked     bool
	Action      string // "" | "block" | "approve" | "alert"
	Reason      string
	MatchedRule string
	ProposalID  string
}

// CommandSessionInterceptor maintains per-session command-line buffering and policy matching.
type CommandSessionInterceptor interface {
	InspectInput(ctx context.Context, data []byte) CommandDecision
	Close() error
}

// CommandInterceptor creates per-session high-risk terminal command interceptors.
type CommandInterceptor interface {
	NewSession(ctx context.Context, meta TerminalSessionMeta) CommandSessionInterceptor
}

// TerminalInterceptor is the unified Registry v2 hook combining session
// lifecycle auditing, asciicast v2 chunked recording, WS->PTY line-buffered
// command interception, and JIT-expiry ForceTerminate signaling.
type TerminalInterceptor interface {
	OnOpen(ctx context.Context, meta TerminalSessionMeta, terminate func(reason string)) (TerminalSessionHandle, error)
}

// TerminalSessionHandle receives streaming PTY frames for one active session.
type TerminalSessionHandle interface {
	OnInput(ctx context.Context, at time.Time, data []byte) CommandDecision
	OnOutput(at time.Time, data []byte)
	OnResize(at time.Time, cols, rows uint32)
	OnClose(exitCode int32, reason string) error
}

// WhiteLabelConfig carries enterprise white-label UI branding overrides.
type WhiteLabelConfig struct {
	BrandName   string `json:"brand_name,omitempty"`
	LogoSVG     string `json:"logo_svg,omitempty"`
	LoginTitle  string `json:"login_title,omitempty"`
	LoginFooter string `json:"login_footer,omitempty"`
	FaviconURL  string `json:"favicon_url,omitempty"`
	CustomCSS   string `json:"custom_css,omitempty"`
	HideBadge   bool   `json:"hide_badge,omitempty"`
}

// WhiteLabelProvider supplies enterprise branding overrides when white_label is licensed.
type WhiteLabelProvider interface {
	GetWhiteLabel(ctx context.Context) (*WhiteLabelConfig, error)
}

// BrandProvider is an alias for WhiteLabelProvider (CTO Registry v2 naming).
type BrandProvider = WhiteLabelProvider

// MetricSample is a portable telemetry sample forwarded to optional EE MetricStore backends.
type MetricSample struct {
	OrgID     string
	ServerID  string
	TS        int64
	CPU       float64
	MemUsed   float64
	MemTotal  float64
	DiskUsed  float64
	DiskTotal float64
	Load1     float64
	NetRxRate float64
	NetTxRate float64
}

// MetricStore abstracts pluggable long-term observability storage (Registry v2 slot).
type MetricStore interface {
	WriteSample(ctx context.Context, sample MetricSample) error
	PruneBefore(ctx context.Context, cutoff time.Time) error
}

// BackupCrypto provides streaming envelope encryption/decryption for EE Backup DR (Registry v2 slot).
type BackupCrypto interface {
	WrapEncrypt(dst io.Writer, keyID string, aad []byte) (io.WriteCloser, error)
	WrapDecrypt(src io.Reader, keyID string, aad []byte) (io.Reader, error)
}

// AppTemplateSummary describes an application template contributed by an external/private AppCatalog.
type AppTemplateSummary struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Category    string `json:"category"`
	Version     string `json:"version"`
	Description string `json:"description"`
	Source      string `json:"source"`
}

// AppCatalog supplies enterprise private or air-gapped app templates (Registry v2 slot).
type AppCatalog interface {
	CatalogName() string
	ListTemplates(ctx context.Context, orgID string) ([]AppTemplateSummary, error)
}

// Migration defines a single versioned EE schema migration executed against
// the independent ee_schema_migrations table (never polluting CE schema_version).
// Module is mandatory and forms the compound primary key (module, version).
//
// DownSQL and Reversible are optional metadata reserved for controlled future
// minor-version downgrades; automatic rollback on upgrade failure ALWAYS
// restores the verified pre-upgrade consistent snapshot rather than running DownSQL.
type Migration struct {
	Module     string
	Version    int
	Name       string
	SQL        string
	DownSQL    string
	Reversible bool
}

// SchemaReadyHook executes after all EE modules have registered and all collected
// ee_schema_migrations have been applied.
type SchemaReadyHook func(ctx context.Context) error

// AuthProviderInfo describes an external SSO provider exposed on the login page.
type AuthProviderInfo struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Protocol string `json:"protocol"` // oidc | saml | ldap
	LoginURL string `json:"login_url"`
	Icon     string `json:"icon,omitempty"`
}

// AuthProvider supplies dynamic SSO login providers (Registry v2 slot).
type AuthProvider interface {
	ListPublicProviders(ctx context.Context, orgID string) ([]AuthProviderInfo, error)
}

// DistributedLocker aliases ha.Locker for Registry v2 composition.
type DistributedLocker = ha.Locker

// ClusterEventHandler handles a cluster-wide event received over ClusterEventBus.
type ClusterEventHandler func(ctx context.Context, channel, payload string)

// ClusterEventBus broadcasts invalidation & control messages across HA replicas
// (e.g., PG LISTEN/NOTIFY + 30s reconciliation, zero Redis/NATS required).
type ClusterEventBus interface {
	Publish(ctx context.Context, channel, payload string) error
	Subscribe(ctx context.Context, channel string, handler ClusterEventHandler) (func(), error)
}

// LoginRateLimiter tracks failed authentication attempts across single-node or HA replicas.
type LoginRateLimiter interface {
	Allow(ctx context.Context, clientIP, username string) (bool, error)
	RecordFailure(ctx context.Context, clientIP, username string) error
	Reset(ctx context.Context, clientIP, username string) error
}

// UpgradeSourceConfig describes an optional edition-specific control-plane update channel.
type UpgradeSourceConfig struct {
	ManifestURL   string            `json:"manifest_url"`
	Headers       map[string]string `json:"-"`
	TLSCACertPath string            `json:"-"`
}

// UpgradePolicyProvider supplies edition-specific control-plane upgrade policy
// (e.g., EE private release channel, EE Release Ed25519 public key, and mandatory
// production license public-key fingerprint locking).
type UpgradePolicyProvider interface {
	SourceConfig(ctx context.Context) UpgradeSourceConfig
	ReleasePublicKey() []byte
	EnforceLicensePubkeyMatch() bool
	RequirePubkeyRotationPhrase() string
}

// ClusterUpgradeReplica describes an HA replica's quiesce & version convergence status.
type ClusterUpgradeReplica struct {
	NodeID        string `json:"node_id"`
	Hostname      string `json:"hostname"`
	AdvertiseAddr string `json:"advertise_addr"`
	Version       string `json:"version"`
	Quiesced      bool   `json:"quiesced"`
}

// ClusterUpgradeCoordinator enforces cluster-wide maintenance-window exclusivity
// across EE PostgreSQL HA replicas during control-plane upgrades.
type ClusterUpgradeCoordinator interface {
	IsHAMode() bool
	AcquireClusterUpgrade(ctx context.Context, upgradeID, targetVersion string, timeout time.Duration) ([]ClusterUpgradeReplica, error)
	VerifyClusterVersionConverged(ctx context.Context, targetVersion string) ([]ClusterUpgradeReplica, bool, error)
	// ReleaseClusterUpgradeLease marks cluster.maintenance db_migrated=true while
	// keeping the cluster-wide write barrier active until all replicas converge to
	// targetVersion, and immediately releases LeaseClusterUpgrade so peer replicas
	// can start upgrading with zero delay ([BUG-V21-12]).
	ReleaseClusterUpgradeLease(ctx context.Context, upgradeID, targetVersion string) error
	ReleaseClusterUpgrade(ctx context.Context, upgradeID string) error
}
