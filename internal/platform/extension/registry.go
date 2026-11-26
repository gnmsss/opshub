// Package extension defines the clean Registry v2 composition hooks allowing CE Core
// to run standalone while enabling optional external extensions to
// register routes, governance gates, decorator hooks, migrations, and HA providers.
package extension

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"

	auditdomain "opshub/internal/modules/audit/domain"
	identitydomain "opshub/internal/modules/identity/domain"
)

var (
	ErrDuplicateExtension = errors.New("extension: duplicate extension name")
	ErrInvalidExtension   = errors.New("extension: invalid extension")
)

// NavItem describes an optional extra navigation entry contributed by an extension
// and surfaced via GET /api/system/capabilities ui.extra_nav_items.
type NavItem struct {
	ID              string `json:"id"`
	Label           string `json:"label"`
	Path            string `json:"path"`
	Icon            string `json:"icon,omitempty"`
	Group           string `json:"group,omitempty"`
	Badge           string `json:"badge,omitempty"`
	RequiredFeature string `json:"required_feature,omitempty"`
}

// RouteRegistrar registers extension HTTP routes on the application mux.
type RouteRegistrar func(mux *http.ServeMux)

// ShutdownHook releases extension resources on server shutdown.
type ShutdownHook func(ctx context.Context) error

// Extension is implemented by optional private EE modules or plug-ins.
type Extension interface {
	Name() string
	Register(ctx context.Context, reg *Registry) error
}

// Registry aggregates all v2 extension hooks contributed by registered extensions.
type Registry struct {
	regMu                   sync.Mutex
	mu                      sync.RWMutex
	names                   map[string]struct{}
	order                   []string
	changeGate              auditdomain.ChangeGate
	hasChangeGate           bool
	changeGateDecorators    []ChangeGateDecorator
	proposalExecutors       map[string]ProposalExecutor
	authorizer              identitydomain.Authorizer
	hasAuthorizer           bool
	authorizerDecorators    []AuthorizerDecorator
	auditSinks              []auditdomain.AuditSink
	auditSinkDecorators     []AuditSinkDecorator
	agentRouterDecorators   []AgentRouterDecorator
	terminalRecorder        TerminalRecorder
	hasTerminalRecorder     bool
	commandInterceptor      CommandInterceptor
	hasCommandInterceptor   bool
	terminalInterceptor     TerminalInterceptor
	hasTerminalInterceptor  bool
	whiteLabelProvider      WhiteLabelProvider
	hasWhiteLabelProvider   bool
	metricStore             MetricStore
	hasMetricStore          bool
	backupCrypto            BackupCrypto
	hasBackupCrypto         bool
	appCatalogs             []AppCatalog
	middlewares             []Middleware
	migrations              []Migration
	authProviders           []AuthProvider
	distributedLocker       DistributedLocker
	hasDistributedLocker    bool
	clusterEventBus         ClusterEventBus
	hasClusterEventBus      bool
	loginRateLimiter        LoginRateLimiter
	hasLoginRateLimiter     bool
	upgradePolicy           UpgradePolicyProvider
	hasUpgradePolicy        bool
	clusterUpgradeCoord     ClusterUpgradeCoordinator
	hasClusterUpgradeCoord  bool
	maintenanceDrainers     []NamedMaintenanceDrainer
	extraNavItems           []NavItem
	routes                  []RouteRegistrar
	eeRoutes                []EERoute
	schemaReadyHooks        []SchemaReadyHook
	shutdownHooks           []ShutdownHook
	httpGovernance          HTTPGovernance
}

// NewRegistry creates a Registry initialized with CE Core defaults.
func NewRegistry() *Registry {
	return &Registry{
		names:             make(map[string]struct{}),
		changeGate:        auditdomain.NoopChangeGate{},
		proposalExecutors: make(map[string]ProposalExecutor),
	}
}

// Register invokes ext.Register against a staged registrar and commits all
// contributed hooks atomically on success. If ext.Register returns an error,
// zero partial state is applied to r.
func (r *Registry) Register(ctx context.Context, ext Extension) error {
	if r == nil || ext == nil || ext.Name() == "" {
		return ErrInvalidExtension
	}
	r.regMu.Lock()
	defer r.regMu.Unlock()

	r.mu.RLock()
	_, exists := r.names[ext.Name()]
	r.mu.RUnlock()
	if exists {
		return fmt.Errorf("%w: %s", ErrDuplicateExtension, ext.Name())
	}

	staging := &Registry{
		names:             make(map[string]struct{}),
		proposalExecutors: make(map[string]ProposalExecutor),
	}
	if err := ext.Register(ctx, staging); err != nil {
		return err
	}

	r.mu.Lock()
	r.names[ext.Name()] = struct{}{}
	r.order = append(r.order, ext.Name())
	if staging.hasChangeGate {
		r.changeGate = staging.changeGate
		r.hasChangeGate = true
	}
	r.changeGateDecorators = append(r.changeGateDecorators, staging.changeGateDecorators...)
	for k, v := range staging.proposalExecutors {
		if r.proposalExecutors == nil {
			r.proposalExecutors = make(map[string]ProposalExecutor)
		}
		r.proposalExecutors[k] = v
	}
	if staging.hasAuthorizer {
		r.authorizer = staging.authorizer
		r.hasAuthorizer = true
	}
	r.authorizerDecorators = append(r.authorizerDecorators, staging.authorizerDecorators...)
	r.auditSinks = append(r.auditSinks, staging.auditSinks...)
	r.auditSinkDecorators = append(r.auditSinkDecorators, staging.auditSinkDecorators...)
	r.agentRouterDecorators = append(r.agentRouterDecorators, staging.agentRouterDecorators...)
	if staging.hasTerminalRecorder {
		r.terminalRecorder = staging.terminalRecorder
		r.hasTerminalRecorder = true
	}
	if staging.hasCommandInterceptor {
		r.commandInterceptor = staging.commandInterceptor
		r.hasCommandInterceptor = true
	}
	if staging.hasTerminalInterceptor {
		r.terminalInterceptor = staging.terminalInterceptor
		r.hasTerminalInterceptor = true
	}
	if staging.hasWhiteLabelProvider {
		r.whiteLabelProvider = staging.whiteLabelProvider
		r.hasWhiteLabelProvider = true
	}
	if staging.hasMetricStore {
		r.metricStore = staging.metricStore
		r.hasMetricStore = true
	}
	if staging.hasBackupCrypto {
		r.backupCrypto = staging.backupCrypto
		r.hasBackupCrypto = true
	}
	r.appCatalogs = append(r.appCatalogs, staging.appCatalogs...)
	r.middlewares = append(r.middlewares, staging.middlewares...)
	r.migrations = append(r.migrations, staging.migrations...)
	r.authProviders = append(r.authProviders, staging.authProviders...)
	if staging.hasDistributedLocker {
		r.distributedLocker = staging.distributedLocker
		r.hasDistributedLocker = true
	}
	if staging.hasClusterEventBus {
		r.clusterEventBus = staging.clusterEventBus
		r.hasClusterEventBus = true
	}
	if staging.hasLoginRateLimiter {
		r.loginRateLimiter = staging.loginRateLimiter
		r.hasLoginRateLimiter = true
	}
	if staging.hasUpgradePolicy {
		r.upgradePolicy = staging.upgradePolicy
		r.hasUpgradePolicy = true
	}
	if staging.hasClusterUpgradeCoord {
		r.clusterUpgradeCoord = staging.clusterUpgradeCoord
		r.hasClusterUpgradeCoord = true
	}
	r.maintenanceDrainers = append(r.maintenanceDrainers, staging.maintenanceDrainers...)
	r.extraNavItems = append(r.extraNavItems, staging.extraNavItems...)
	r.routes = append(r.routes, staging.routes...)
	for _, route := range staging.eeRoutes {
		r.upsertEERouteLocked(route)
	}
	r.schemaReadyHooks = append(r.schemaReadyHooks, staging.schemaReadyHooks...)
	r.shutdownHooks = append(r.shutdownHooks, staging.shutdownHooks...)
	r.mu.Unlock()
	return nil
}

// ---- 1. ChangeGate & ProposalExecutor ----

func (r *Registry) SetChangeGate(gate auditdomain.ChangeGate) {
	if r == nil || gate == nil {
		return
	}
	r.mu.Lock()
	r.changeGate = gate
	r.hasChangeGate = true
	r.mu.Unlock()
}

func (r *Registry) WrapChangeGate(dec ChangeGateDecorator) {
	if r == nil || dec == nil {
		return
	}
	r.mu.Lock()
	r.changeGateDecorators = append(r.changeGateDecorators, dec)
	r.mu.Unlock()
}

func (r *Registry) ChangeGate() auditdomain.ChangeGate {
	return r.DecorateChangeGate(nil)
}

func (r *Registry) DecorateChangeGate(base auditdomain.ChangeGate) auditdomain.ChangeGate {
	if r == nil {
		if base != nil {
			return base
		}
		return auditdomain.NoopChangeGate{}
	}
	r.mu.RLock()
	gate := base
	if gate == nil || (r.hasChangeGate && r.changeGate != nil) {
		gate = r.changeGate
	}
	if gate == nil {
		gate = auditdomain.NoopChangeGate{}
	}
	decs := append([]ChangeGateDecorator(nil), r.changeGateDecorators...)
	r.mu.RUnlock()
	for _, d := range decs {
		if wrapped := d(gate); wrapped != nil {
			gate = wrapped
		}
	}
	return gate
}

func (r *Registry) RegisterProposalExecutor(exec ProposalExecutor) {
	if r == nil || exec == nil || exec.ActionPattern() == "" {
		return
	}
	r.mu.Lock()
	if r.proposalExecutors == nil {
		r.proposalExecutors = make(map[string]ProposalExecutor)
	}
	r.proposalExecutors[exec.ActionPattern()] = exec
	r.mu.Unlock()
}

func (r *Registry) ProposalExecutor(action string) (ProposalExecutor, bool) {
	if r == nil {
		return nil, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.proposalExecutors[action]
	return e, ok
}

// ---- 2. Authorizer ----

func (r *Registry) SetAuthorizer(auth identitydomain.Authorizer) {
	if r == nil || auth == nil {
		return
	}
	r.mu.Lock()
	r.authorizer = auth
	r.hasAuthorizer = true
	r.mu.Unlock()
}

func (r *Registry) AddAuthorizerDecorator(dec AuthorizerDecorator) {
	if r == nil || dec == nil {
		return
	}
	r.mu.Lock()
	r.authorizerDecorators = append(r.authorizerDecorators, dec)
	r.mu.Unlock()
}

func (r *Registry) DecorateAuthorizer(base identitydomain.Authorizer) identitydomain.Authorizer {
	if r == nil {
		return base
	}
	r.mu.RLock()
	auth := base
	if r.hasAuthorizer && r.authorizer != nil {
		auth = r.authorizer
	}
	decs := append([]AuthorizerDecorator(nil), r.authorizerDecorators...)
	r.mu.RUnlock()
	for _, d := range decs {
		if wrapped := d(auth); wrapped != nil {
			auth = wrapped
		}
	}
	return auth
}

// ---- 3. AuditSinks (MultiAuditSink + Decorators) ----

// AddAuditSink registers an additional AuditSink (e.g. SIEM / WORM sink) fanned out alongside the primary sink.
func (r *Registry) AddAuditSink(sink auditdomain.AuditSink) {
	if r == nil || sink == nil {
		return
	}
	r.mu.Lock()
	r.auditSinks = append(r.auditSinks, sink)
	r.mu.Unlock()
}

func (r *Registry) AddAuditSinkDecorator(dec AuditSinkDecorator) {
	if r == nil || dec == nil {
		return
	}
	r.mu.Lock()
	r.auditSinkDecorators = append(r.auditSinkDecorators, dec)
	r.mu.Unlock()
}

type multiAuditSink struct {
	primary auditdomain.AuditSink
	extras  []auditdomain.AuditSink
}

func (m multiAuditSink) Start(ctx context.Context, ev auditdomain.AuditEvent) (string, error) {
	id, err := m.primary.Start(ctx, ev)
	if err != nil {
		return "", err
	}
	ev.ID = id
	for _, ex := range m.extras {
		_, _ = ex.Start(ctx, ev)
	}
	return id, nil
}

func (m multiAuditSink) Complete(ctx context.Context, id string, httpStatus int, outcome string) error {
	err := m.primary.Complete(ctx, id, httpStatus, outcome)
	for _, ex := range m.extras {
		_ = ex.Complete(ctx, id, httpStatus, outcome)
	}
	return err
}

func (m multiAuditSink) Record(ctx context.Context, ev auditdomain.AuditEvent) error {
	err := m.primary.Record(ctx, ev)
	for _, ex := range m.extras {
		_ = ex.Record(ctx, ev)
	}
	return err
}

func (r *Registry) DecorateAuditSink(base auditdomain.AuditSink) auditdomain.AuditSink {
	if r == nil {
		return base
	}
	r.mu.RLock()
	extras := append([]auditdomain.AuditSink(nil), r.auditSinks...)
	decs := append([]AuditSinkDecorator(nil), r.auditSinkDecorators...)
	r.mu.RUnlock()

	sink := base
	if len(extras) > 0 && sink != nil {
		sink = multiAuditSink{primary: sink, extras: extras}
	}
	for _, d := range decs {
		if wrapped := d(sink); wrapped != nil {
			sink = wrapped
		}
	}
	return sink
}

// ---- 4. AgentRouter ----

func (r *Registry) AddAgentRouterDecorator(dec AgentRouterDecorator) {
	if r == nil || dec == nil {
		return
	}
	r.mu.Lock()
	r.agentRouterDecorators = append(r.agentRouterDecorators, dec)
	r.mu.Unlock()
}

func (r *Registry) DecorateAgentRouter(base AgentControlDialer) AgentControlDialer {
	if r == nil {
		return base
	}
	r.mu.RLock()
	decs := append([]AgentRouterDecorator(nil), r.agentRouterDecorators...)
	r.mu.RUnlock()
	router := base
	for _, d := range decs {
		if wrapped := d(router); wrapped != nil {
			router = wrapped
		}
	}
	return router
}

// ---- 5. TerminalRecorder, CommandInterceptor & TerminalInterceptor ----

func (r *Registry) SetTerminalRecorder(rec TerminalRecorder) {
	if r == nil || rec == nil {
		return
	}
	r.mu.Lock()
	r.terminalRecorder = rec
	r.hasTerminalRecorder = true
	r.mu.Unlock()
}

func (r *Registry) TerminalRecorder() TerminalRecorder {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.terminalRecorder
}

func (r *Registry) SetCommandInterceptor(ci CommandInterceptor) {
	if r == nil || ci == nil {
		return
	}
	r.mu.Lock()
	r.commandInterceptor = ci
	r.hasCommandInterceptor = true
	r.mu.Unlock()
}

func (r *Registry) CommandInterceptor() CommandInterceptor {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.commandInterceptor
}

func (r *Registry) SetTerminalInterceptor(ti TerminalInterceptor) {
	if r == nil || ti == nil {
		return
	}
	r.mu.Lock()
	r.terminalInterceptor = ti
	r.hasTerminalInterceptor = true
	r.mu.Unlock()
}

func (r *Registry) TerminalInterceptor() TerminalInterceptor {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.terminalInterceptor
}

// ---- 6. WhiteLabelProvider / BrandProvider ----

func (r *Registry) SetWhiteLabelProvider(p WhiteLabelProvider) {
	if r == nil || p == nil {
		return
	}
	r.mu.Lock()
	r.whiteLabelProvider = p
	r.hasWhiteLabelProvider = true
	r.mu.Unlock()
}

func (r *Registry) SetBrandProvider(p BrandProvider) { r.SetWhiteLabelProvider(p) }

func (r *Registry) WhiteLabelProvider() WhiteLabelProvider {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.whiteLabelProvider
}

func (r *Registry) BrandProvider() BrandProvider { return r.WhiteLabelProvider() }

// ---- 7. MetricStore, BackupCrypto, AppCatalog ----

func (r *Registry) SetMetricStore(ms MetricStore) {
	if r == nil || ms == nil {
		return
	}
	r.mu.Lock()
	r.metricStore = ms
	r.hasMetricStore = true
	r.mu.Unlock()
}

func (r *Registry) MetricStore() MetricStore {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.metricStore
}

func (r *Registry) SetBackupCrypto(bc BackupCrypto) {
	if r == nil || bc == nil {
		return
	}
	r.mu.Lock()
	r.backupCrypto = bc
	r.hasBackupCrypto = true
	r.mu.Unlock()
}

func (r *Registry) BackupCrypto() BackupCrypto {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.backupCrypto
}

func (r *Registry) AddAppCatalog(cat AppCatalog) {
	if r == nil || cat == nil {
		return
	}
	r.mu.Lock()
	r.appCatalogs = append(r.appCatalogs, cat)
	r.mu.Unlock()
}

func (r *Registry) AppCatalogs() []AppCatalog {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]AppCatalog(nil), r.appCatalogs...)
}

// ---- 8. HTTP Middlewares, EE Migrations, AuthProviders ----

func (r *Registry) AddMiddleware(mw Middleware) {
	if r == nil || mw == nil {
		return
	}
	r.mu.Lock()
	r.middlewares = append(r.middlewares, mw)
	r.mu.Unlock()
}

func (r *Registry) Middlewares() []Middleware {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]Middleware(nil), r.middlewares...)
}

func (r *Registry) AddMigrations(migs ...Migration) {
	if r == nil || len(migs) == 0 {
		return
	}
	r.mu.Lock()
	r.migrations = append(r.migrations, migs...)
	r.mu.Unlock()
}

func (r *Registry) Migrations() []Migration {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]Migration(nil), r.migrations...)
}

func (r *Registry) AddAuthProvider(p AuthProvider) {
	if r == nil || p == nil {
		return
	}
	r.mu.Lock()
	r.authProviders = append(r.authProviders, p)
	r.mu.Unlock()
}

func (r *Registry) AuthProviders() []AuthProvider {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]AuthProvider(nil), r.authProviders...)
}

// ---- 9. DistributedLocker & ClusterEventBus ----

func (r *Registry) SetDistributedLocker(l DistributedLocker) {
	if r == nil || l == nil {
		return
	}
	r.mu.Lock()
	r.distributedLocker = l
	r.hasDistributedLocker = true
	r.mu.Unlock()
}

func (r *Registry) DistributedLocker() DistributedLocker {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.distributedLocker
}

func (r *Registry) SetClusterEventBus(bus ClusterEventBus) {
	if r == nil || bus == nil {
		return
	}
	r.mu.Lock()
	r.clusterEventBus = bus
	r.hasClusterEventBus = true
	r.mu.Unlock()
}

func (r *Registry) ClusterEventBus() ClusterEventBus {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.clusterEventBus
}

func (r *Registry) SetLoginRateLimiter(l LoginRateLimiter) {
	if r == nil || l == nil {
		return
	}
	r.mu.Lock()
	r.loginRateLimiter = l
	r.hasLoginRateLimiter = true
	r.mu.Unlock()
}

func (r *Registry) LoginRateLimiter() LoginRateLimiter {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.loginRateLimiter
}

// SetUpgradePolicy registers an edition-specific control-plane UpgradePolicyProvider.
func (r *Registry) SetUpgradePolicy(p UpgradePolicyProvider) {
	if r == nil || p == nil {
		return
	}
	r.mu.Lock()
	r.upgradePolicy = p
	r.hasUpgradePolicy = true
	r.mu.Unlock()
}

// UpgradePolicy returns the registered UpgradePolicyProvider, or nil in pure CE.
func (r *Registry) UpgradePolicy() UpgradePolicyProvider {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.upgradePolicy
}

// SetClusterUpgradeCoordinator registers an EE HA cluster upgrade mutex coordinator.
func (r *Registry) SetClusterUpgradeCoordinator(c ClusterUpgradeCoordinator) {
	if r == nil || c == nil {
		return
	}
	r.mu.Lock()
	r.clusterUpgradeCoord = c
	r.hasClusterUpgradeCoord = true
	r.mu.Unlock()
}

// ClusterUpgradeCoordinator returns the registered HA ClusterUpgradeCoordinator, or nil in standalone/CE.
func (r *Registry) ClusterUpgradeCoordinator() ClusterUpgradeCoordinator {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.clusterUpgradeCoord
}

// ---- 10. UI Navigation, Routes & Lifecycle ----

func (r *Registry) AddNavItem(item NavItem) {
	if r == nil || item.ID == "" || item.Path == "" {
		return
	}
	r.mu.Lock()
	r.extraNavItems = append(r.extraNavItems, item)
	r.mu.Unlock()
}

func (r *Registry) ExtraNavItems() []NavItem {
	if r == nil {
		return []NavItem{}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]NavItem, len(r.extraNavItems))
	copy(out, r.extraNavItems)
	return out
}

func (r *Registry) NavItems(hasFeature func(string) bool) []NavItem {
	if r == nil {
		return []NavItem{}
	}
	r.mu.RLock()
	items := append([]NavItem(nil), r.extraNavItems...)
	r.mu.RUnlock()
	out := make([]NavItem, 0, len(items))
	for _, item := range items {
		if item.RequiredFeature == "" || (hasFeature != nil && hasFeature(item.RequiredFeature)) {
			out = append(out, item)
		}
	}
	return out
}

func (r *Registry) AddRouteRegistrar(fn RouteRegistrar) {
	if r == nil || fn == nil {
		return
	}
	r.mu.Lock()
	r.routes = append(r.routes, fn)
	r.mu.Unlock()
}

func (r *Registry) MountRoutes(mux *http.ServeMux) {
	if r == nil || mux == nil {
		return
	}
	r.mu.RLock()
	registrars := append([]RouteRegistrar(nil), r.routes...)
	r.mu.RUnlock()
	for _, fn := range registrars {
		fn(mux)
	}
}

func (r *Registry) upsertEERouteLocked(route EERoute) {
	for i := range r.eeRoutes {
		if r.eeRoutes[i].Pattern == route.Pattern {
			r.eeRoutes[i] = route
			return
		}
	}
	r.eeRoutes = append(r.eeRoutes, route)
}

func (r *Registry) AddEERoute(route EERoute) {
	if r == nil || route.Pattern == "" || route.Handler == nil {
		return
	}
	r.mu.Lock()
	r.upsertEERouteLocked(route)
	r.mu.Unlock()
}

func (r *Registry) EERoutes() []EERoute {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]EERoute, len(r.eeRoutes))
	copy(out, r.eeRoutes)
	return out
}

func (r *Registry) AddSchemaReadyHook(fn SchemaReadyHook) {
	if r == nil || fn == nil {
		return
	}
	r.mu.Lock()
	r.schemaReadyHooks = append(r.schemaReadyHooks, fn)
	r.mu.Unlock()
}

func (r *Registry) RunSchemaReadyHooks(ctx context.Context) error {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	hooks := append([]SchemaReadyHook(nil), r.schemaReadyHooks...)
	r.mu.RUnlock()
	for _, fn := range hooks {
		if err := fn(ctx); err != nil {
			return err
		}
	}
	return nil
}

func (r *Registry) SetHTTPGovernance(g HTTPGovernance) {
	if r == nil || g == nil {
		return
	}
	r.mu.Lock()
	r.httpGovernance = g
	r.mu.Unlock()
}

func (r *Registry) HTTPGovernance() HTTPGovernance {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.httpGovernance
}

func (r *Registry) AddMaintenanceDrainer(name string, drainer MaintenanceDrainer) {
	if r == nil || drainer == nil || name == "" {
		return
	}
	r.mu.Lock()
	r.maintenanceDrainers = append(r.maintenanceDrainers, NamedMaintenanceDrainer{Name: name, Drainer: drainer})
	r.mu.Unlock()
}

func (r *Registry) MaintenanceDrainers() []NamedMaintenanceDrainer {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]NamedMaintenanceDrainer(nil), r.maintenanceDrainers...)
}

func (r *Registry) AddShutdownHook(fn ShutdownHook) {
	if r == nil || fn == nil {
		return
	}
	r.mu.Lock()
	r.shutdownHooks = append(r.shutdownHooks, fn)
	r.mu.Unlock()
}

func (r *Registry) Shutdown(ctx context.Context) error {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	hooks := append([]ShutdownHook(nil), r.shutdownHooks...)
	r.mu.RUnlock()
	var firstErr error
	for i := len(hooks) - 1; i >= 0; i-- {
		if err := hooks[i](ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (r *Registry) Names() []string {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]string(nil), r.order...)
}
