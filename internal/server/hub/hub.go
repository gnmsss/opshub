// Package hub tracks connected agents and implements the gRPC AgentService.
package hub

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	alertingdomain "opshub/internal/modules/alerting/domain"
	entitlementdomain "opshub/internal/modules/entitlement/domain"
	"opshub/internal/platform/clientip"
	"opshub/internal/platform/eventbus"
	"opshub/internal/platform/ha"
	"opshub/internal/platform/mtls"
	"opshub/internal/server/store"
)

const HeartbeatInterval = 5 * time.Second

// DiskMount represents one physical mounted partition's live utilization and IO.
type DiskMount struct {
	MountPoint     string  `json:"mount_point"`
	Device         string  `json:"device"`
	FSType         string  `json:"fs_type"`
	TotalBytes     uint64  `json:"total_bytes"`
	UsedBytes      uint64  `json:"used_bytes"`
	InodesTotal    uint64  `json:"inodes_total"`
	InodesUsed     uint64  `json:"inodes_used"`
	ReadBytesRate  float64 `json:"read_bytes_rate"`
	WriteBytesRate float64 `json:"write_bytes_rate"`
	ReadIOPS       float64 `json:"read_iops"`
	WriteIOPS      float64 `json:"write_iops"`
}

// Metrics is the latest metrics snapshot reported by an agent.
type Metrics struct {
	NetworkStatus string      `json:"network_status"`
	CPUStatus     string      `json:"cpu_status"`
	MemoryStatus  string      `json:"memory_status"`
	DiskStatus    string      `json:"disk_status"`
	CPUPercent    float64     `json:"cpu_percent"`
	MemUsed       uint64      `json:"mem_used"`
	MemTotal      uint64      `json:"mem_total"`
	DiskUsed      uint64      `json:"disk_used"`
	DiskTotal     uint64      `json:"disk_total"`
	Load1         float64     `json:"load1"`
	Load5         float64     `json:"load5"`
	Load15        float64     `json:"load15"`
	Uptime        uint64      `json:"uptime"`
	NetRxBytes    uint64      `json:"net_rx_bytes"`
	NetTxBytes    uint64      `json:"net_tx_bytes"`
	NetRxRate     float64     `json:"net_rx_rate"` // bytes/s over Agent monotonic sample interval
	NetTxRate     float64     `json:"net_tx_rate"`
	DiskMounts    []DiskMount `json:"disk_mounts,omitempty"`
	At            int64       `json:"at"` // unix ms
}

// Status is the live view of one server.
type Status struct {
	Online                bool     `json:"online"`
	ConnectedAt           int64    `json:"connected_at,omitempty"`
	RemoteAddr            string   `json:"remote_addr,omitempty"`
	TransportPeer         string   `json:"transport_peer,omitempty"`
	Metrics               *Metrics `json:"metrics,omitempty"`
	ControlTunnelAttached bool     `json:"-"`
}

type conn struct {
	ctx           context.Context
	cancel        context.CancelFunc
	orgID         string
	connectedAt   time.Time
	remoteAddr    string
	transportPeer string
	metrics       *Metrics
	agg           minuteAgg
	diskAgg       diskMinuteAgg
	hostInventory hostInventoryStream
	// stream + sendMu serialize all outbound ConnectResponse frames (Welcome, RotateCertNotice).
	stream agentv1.AgentService_ConnectServer
	sendMu sync.Mutex
	// control is set while the agent's reverse tunnel is up.
	control         agentv1.AgentControlServiceClient
	controlTLS      bool
	connectTLS      bool
	controlLife     context.Context
	stopControlLife context.CancelFunc
}

func (c *conn) send(msg *agentv1.ConnectResponse) error {
	if c == nil || c.stream == nil {
		return ErrOffline
	}
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	return c.stream.Send(msg)
}

type Hub struct {
	agentv1.UnimplementedAgentServiceServer

	store         *store.Store
	log           *slog.Logger
	quotaMu       sync.RWMutex
	quota         entitlementdomain.QuotaGuard
	busMu         sync.RWMutex
	bus           *eventbus.Bus
	mtlsMu        sync.RWMutex
	mtlsCfg       MTLSConfig
	routeMu       sync.RWMutex
	routeReg      ha.AgentRouteRegistry
	nodeID        string
	peerAddr      string
	quiesceWrites atomic.Bool

	mu             sync.RWMutex
	conns          map[string]*conn
	trustedProxies []netip.Prefix
}

// SetQuiesceWrites pauses or resumes control-plane database writes from agent
// heartbeats and metric flushes while keeping live gRPC streams connected.
func (h *Hub) SetQuiesceWrites(quiesce bool) {
	if h == nil {
		return
	}
	h.quiesceWrites.Store(quiesce)
}

// QuiesceWrites reports whether agent-side DB writes are currently paused for
// a control-plane maintenance/upgrade barrier.
func (h *Hub) QuiesceWrites() bool {
	if h == nil {
		return false
	}
	return h.quiesceWrites.Load()
}

func New(st *store.Store, log *slog.Logger) *Hub {
	return &Hub{store: st, log: log, conns: map[string]*conn{}}
}

// SetRouteRegistry configures an optional HA AgentRouteRegistry updated whenever
// agent control tunnels attach or disconnect on this replica.
func (h *Hub) SetRouteRegistry(reg ha.AgentRouteRegistry, nodeID, peerAddr string) {
	h.routeMu.Lock()
	h.routeReg = reg
	h.nodeID = nodeID
	h.peerAddr = peerAddr
	h.routeMu.Unlock()
}

func (h *Hub) routeConfig() (ha.AgentRouteRegistry, string, string) {
	h.routeMu.RLock()
	reg, nid, addr := h.routeReg, h.nodeID, h.peerAddr
	h.routeMu.RUnlock()
	return reg, nid, addr
}

// ConnectedAgentsCount returns the number of agents currently connected to this replica.
func (h *Hub) ConnectedAgentsCount() int {
	if h == nil {
		return 0
	}
	h.mu.RLock()
	n := len(h.conns)
	h.mu.RUnlock()
	return n
}

// SetQuotaGuard configures an incremental-only QuotaGuard checked during AgentService.Register.
func (h *Hub) SetQuotaGuard(guard entitlementdomain.QuotaGuard) {
	h.quotaMu.Lock()
	h.quota = guard
	h.quotaMu.Unlock()
}

func (h *Hub) quotaGuard() entitlementdomain.QuotaGuard {
	h.quotaMu.RLock()
	q := h.quota
	h.quotaMu.RUnlock()
	return q
}

// SetEventBus attaches an optional in-process eventbus for host online/offline notifications.
func (h *Hub) SetEventBus(bus *eventbus.Bus) {
	h.busMu.Lock()
	h.bus = bus
	h.busMu.Unlock()
}

func (h *Hub) eventBus() *eventbus.Bus {
	h.busMu.RLock()
	b := h.bus
	h.busMu.RUnlock()
	return b
}

// Status returns the live status of a server.
func (h *Hub) Status(id string) Status {
	h.mu.RLock()
	defer h.mu.RUnlock()
	c, ok := h.conns[id]
	if !ok {
		return Status{}
	}
	return Status{
		Online: true, ConnectedAt: c.connectedAt.Unix(), RemoteAddr: c.remoteAddr, TransportPeer: c.transportPeer, Metrics: c.metrics,
		// Observe the current connection and tunnel liveness only. An
		// attached tunnel does not prove that any specific RPC succeeds.
		ControlTunnelAttached: c.ctx != nil && c.ctx.Err() == nil && c.control != nil &&
			c.controlLife != nil && c.controlLife.Err() == nil,
	}
}

// Disconnect forcibly closes an agent's connection (e.g. after deletion).
func (h *Hub) Disconnect(id string) {
	h.mu.Lock()
	c, ok := h.conns[id]
	delete(h.conns, id)
	var stopControl context.CancelFunc
	if ok {
		stopControl = c.stopControlLife
	}
	h.mu.Unlock()
	if ok {
		if stopControl != nil {
			stopControl()
		}
		c.cancel()
	}
}

// DisconnectAll forcibly closes all connected agent streams and reverse tunnels
// so graceful server shutdown completes promptly without hanging on open streams.
func (h *Hub) DisconnectAll() {
	h.mu.Lock()
	conns := make([]struct {
		cancel      context.CancelFunc
		stopControl context.CancelFunc
	}, 0, len(h.conns))
	for id, c := range h.conns {
		conns = append(conns, struct {
			cancel      context.CancelFunc
			stopControl context.CancelFunc
		}{cancel: c.cancel, stopControl: c.stopControlLife})
		delete(h.conns, id)
	}
	h.mu.Unlock()
	for _, c := range conns {
		if c.stopControl != nil {
			c.stopControl()
		}
		if c.cancel != nil {
			c.cancel()
		}
	}
}

func hostFromProto(p *agentv1.HostInfo) store.HostInfo {
	if p == nil {
		return store.HostInfo{}
	}
	var addresses store.HostAddresses
	if slices.Contains(p.GetCapabilities(), clientip.HostAddressCapability) {
		addresses = sanitizeHostAddresses(p)
	}
	return store.HostInfo{
		Addresses:       addresses,
		Hostname:        p.GetHostname(),
		OS:              p.GetOs(),
		Platform:        p.GetPlatform(),
		PlatformVersion: p.GetPlatformVersion(),
		KernelVersion:   p.GetKernelVersion(),
		Arch:            p.GetArch(),
		CPUCores:        p.GetCpuCores(),
		MemTotal:        p.GetMemTotal(),
		IPAddrs:         p.GetIpAddrs(),
		AgentVersion:    p.GetAgentVersion(),
		BootTime:        p.GetBootTime(),
		Capabilities:    append([]string(nil), p.GetCapabilities()...),
	}
}

func (h *Hub) Register(ctx context.Context, req *agentv1.RegisterRequest) (*agentv1.RegisterResponse, error) {
	if req.GetToken() == "" {
		return nil, status.Error(codes.InvalidArgument, "token required")
	}
	// Authenticate the enrollment token FIRST (read-only, without taking the
	// admission lock or probing QuotaGuard) so unauthenticated callers cannot
	// probe edition/quota status or contend on the host-admission lock.
	valid, err := h.store.ValidateEnrollToken(ctx, req.GetToken())
	if err != nil {
		h.log.Error("validate enroll token", "err", err)
		return nil, status.Error(codes.Internal, "internal error")
	}
	if !valid {
		return nil, status.Error(codes.Unauthenticated, "invalid, expired or already used enrollment token")
	}

	var prepareGuard func(context.Context) (func(used int) error, error)
	if q := h.quotaGuard(); q != nil {
		prepareGuard = func(pctx context.Context) (func(used int) error, error) {
			return q.PrepareAdmission(pctx, entitlementdomain.ResourceManagedHosts, 1)
		}
	}

	mc := h.mtlsSnapshot()
	useMTLS := mc.CA != nil && (len(req.GetCsrPem()) > 0 || mc.DisableLegacyAgentAuth || (mc.requireMTLSOnTLS() && isDirectTLS(ctx)))
	if useMTLS {
		if len(req.GetCsrPem()) == 0 {
			return nil, status.Error(codes.InvalidArgument, "mTLS CSR required for new host enrollment")
		}
		var issued *mtls.IssuedCert
		srv, _, err := h.store.RegisterServerWithMTLS(ctx, req.GetToken(), hostFromProto(req.GetHost()), prepareGuard, func(serverID string) (*store.AgentCertificate, error) {
			ic, signErr := mc.CA.SignAgentCSR(req.GetCsrPem(), serverID, mc.certValidity())
			if signErr != nil {
				return nil, signErr
			}
			issued = ic
			return &store.AgentCertificate{
				ServerID:          serverID,
				AuthorityID:       mc.AuthorityID,
				Serial:            ic.Serial,
				FingerprintSHA256: ic.FingerprintHex,
				CertPEM:           string(ic.CertPEM),
				NotBefore:         ic.NotBefore.Unix(),
				NotAfter:          ic.NotAfter.Unix(),
			}, nil
		})
		if errors.Is(err, store.ErrNotFound) {
			return nil, status.Error(codes.Unauthenticated, "invalid, expired or already used enrollment token")
		}
		if errors.Is(err, entitlementdomain.ErrQuotaExceeded) {
			return nil, status.Error(codes.ResourceExhausted, err.Error())
		}
		if errors.Is(err, mtls.ErrCSRTooLarge) {
			return nil, status.Error(codes.InvalidArgument, "CSR exceeds maximum allowed size")
		}
		if errors.Is(err, mtls.ErrInvalidConfig) {
			return nil, status.Error(codes.InvalidArgument, "invalid CSR")
		}
		if err != nil {
			h.log.Error("register server (mTLS)", "err", err)
			return nil, status.Error(codes.Internal, "internal error")
		}
		if mc.Pins != nil && issued != nil {
			_ = mc.Pins.Bind(srv.ID, issued.LeafSHA256)
			if mc.OnCertStateChanged != nil {
				mc.OnCertStateChanged(ctx, "mtls.crl.updated")
			}
		}
		caCertPEM, _, err := mc.CA.MarshalPEM()
		if err != nil {
			h.log.Error("marshal ca cert", "err", err)
			return nil, status.Error(codes.Internal, "internal error")
		}
		h.log.Info("server registered (mTLS)", "id", srv.ID, "name", srv.Name, "fingerprint", issued.FingerprintHex)
		return &agentv1.RegisterResponse{
			AgentId:         srv.ID,
			CaCertPem:       caCertPEM,
			ClientCertPem:   issued.CertPEM,
			CertNotAfter:    issued.NotAfter.Unix(),
			CertFingerprint: issued.FingerprintHex,
		}, nil
	}

	if mc.DisableLegacyAgentAuth {
		return nil, status.Error(codes.FailedPrecondition, "legacy static secret enrollment is disabled and mTLS CA is unavailable")
	}

	srv, secret, err := h.store.RegisterServerWithGuard(ctx, req.GetToken(), hostFromProto(req.GetHost()), prepareGuard)
	if errors.Is(err, store.ErrNotFound) {
		return nil, status.Error(codes.Unauthenticated, "invalid, expired or already used enrollment token")
	}
	if errors.Is(err, entitlementdomain.ErrQuotaExceeded) {
		return nil, status.Error(codes.ResourceExhausted, err.Error())
	}
	if err != nil {
		h.log.Error("register server", "err", err)
		return nil, status.Error(codes.Internal, "internal error")
	}
	h.log.Info("server registered", "id", srv.ID, "name", srv.Name)
	return &agentv1.RegisterResponse{AgentId: srv.ID, Secret: secret}, nil
}

func (h *Hub) authenticate(ctx context.Context) (*store.Server, error) {
	res, err := h.authenticateWithResult(ctx)
	if err != nil {
		return nil, err
	}
	return res.Server, nil
}

func (h *Hub) Connect(stream agentv1.AgentService_ConnectServer) error {
	srv, err := h.authenticate(stream.Context())
	if err != nil {
		return err
	}

	first, err := stream.Recv()
	if err != nil {
		return err
	}
	hello := first.GetHello()
	if hello == nil {
		return status.Error(codes.InvalidArgument, "first message must be hello")
	}
	ctx, cancel := context.WithCancel(stream.Context())
	defer cancel()
	c := &conn{ctx: ctx, cancel: cancel, orgID: srv.OrgID, connectedAt: time.Now(), remoteAddr: h.connectionAddress(stream.Context()), transportPeer: socketPeer(stream.Context()), connectTLS: isDirectTLS(stream.Context()), stream: stream}
	c.hostInventory = newHostInventoryStream(srv, hello.GetHost())

	h.mu.Lock()
	if old, ok := h.conns[srv.ID]; ok {
		old.cancel() // a newer connection from the same agent wins
	}
	h.conns[srv.ID] = c
	h.mu.Unlock()
	h.syncHostInventory(srv.ID, c, nil, true)

	h.log.Info("agent connected", "id", srv.ID, "name", srv.Name, "remote", c.remoteAddr)
	if bus := h.eventBus(); bus != nil {
		bus.Publish(context.Background(), alertingdomain.HostOnlineEvent{
			OrgID:      "default",
			ServerID:   srv.ID,
			ServerName: srv.Name,
			At:         time.Now().UTC(),
		})
	}
	defer func() {
		removed := false
		h.mu.Lock()
		if h.conns[srv.ID] == c {
			delete(h.conns, srv.ID)
			removed = true
		}
		h.mu.Unlock()
		h.mu.Lock()
		partial, n := c.agg.result(), c.agg.n
		diskPoints := c.diskAgg.result(c.orgID, srv.ID)
		h.mu.Unlock()
		if !h.QuiesceWrites() {
			if n > 0 {
				_ = h.store.InsertMetric(context.Background(), srv.ID, partial)
			}
			if len(diskPoints) > 0 {
				_ = h.store.InsertDiskMetrics(context.Background(), srv.ID, diskPoints)
			}
			_ = h.store.TouchServer(context.Background(), srv.ID)
		}
		h.log.Info("agent disconnected", "id", srv.ID, "name", srv.Name)
		if removed {
			if bus := h.eventBus(); bus != nil {
				bus.Publish(context.Background(), alertingdomain.HostOfflineEvent{
					OrgID:      "default",
					ServerID:   srv.ID,
					ServerName: srv.Name,
					Reason:     "agent disconnected",
					At:         time.Now().UTC(),
				})
			}
		}
	}()

	if err := c.send(&agentv1.ConnectResponse{Payload: &agentv1.ConnectResponse_Welcome{Welcome: &agentv1.Welcome{
		ServerId:                 srv.ID,
		HeartbeatIntervalSeconds: uint32(HeartbeatInterval / time.Second),
	}}}); err != nil {
		return err
	}

	recvErr := make(chan error, 1)
	go func() {
		for {
			msg, err := stream.Recv()
			if err != nil {
				recvErr <- err
				return
			}
			h.handle(srv.ID, c, msg)
		}
	}()

	// Consider the agent dead if no heartbeat arrives for 3 intervals.
	watchdog := time.NewTicker(HeartbeatInterval)
	defer watchdog.Stop()
	for {
		select {
		case <-ctx.Done():
			return status.Error(codes.Aborted, "connection replaced or server removed")
		case err := <-recvErr:
			return err
		case <-watchdog.C:
			h.mu.RLock()
			last := c.connectedAt
			if c.metrics != nil {
				last = time.UnixMilli(c.metrics.At)
			}
			h.mu.RUnlock()
			if time.Since(last) > 3*HeartbeatInterval {
				return status.Error(codes.DeadlineExceeded, "heartbeat timeout")
			}
		}
	}
}

func (h *Hub) handle(id string, c *conn, msg *agentv1.ConnectRequest) {
	switch p := msg.GetPayload().(type) {
	case *agentv1.ConnectRequest_Heartbeat:
		h.syncHostInventory(id, c, p.Heartbeat.GetHost(), false)
		m := p.Heartbeat.GetMetrics()
		now := time.Now()
		snap := &Metrics{
			CPUPercent: m.GetCpuPercent(),
			MemUsed:    m.GetMemUsed(),
			MemTotal:   m.GetMemTotal(),
			DiskUsed:   m.GetDiskUsed(),
			DiskTotal:  m.GetDiskTotal(),
			Load1:      m.GetLoad1(),
			Load5:      m.GetLoad5(),
			Load15:     m.GetLoad15(),
			Uptime:     m.GetUptime(),
			NetRxBytes: m.GetNetRxBytes(),
			NetTxBytes: m.GetNetTxBytes(),
			// Use server receive time so clock skew on the agent can't
			// confuse the watchdog.
			At: now.UnixMilli(),
		}
		snap.CPUStatus, snap.CPUPercent = store.NormalizeCPU(m.GetCpuStatus(), snap.CPUPercent)
		snap.MemoryStatus, snap.MemUsed, snap.MemTotal = normalizeWireUsage(m.GetMemoryStatus(), snap.MemUsed, snap.MemTotal)
		snap.DiskStatus, snap.DiskUsed, snap.DiskTotal = normalizeWireUsage(m.GetDiskStatus(), snap.DiskUsed, snap.DiskTotal)

		// Rates are calculated by the Agent using monotonic sampling intervals,
		// never from potentially delayed heartbeat arrival times.
		snap.NetworkStatus, snap.NetRxRate, snap.NetTxRate = store.NormalizeNetwork(m.GetNetworkStatus(), m.GetNetRxRate(), m.GetNetTxRate())
		if snap.NetworkStatus == "valid" && !networkTimestampUsable(now, p.Heartbeat.GetTimestamp()) {
			snap.NetworkStatus = "unavailable"
			snap.NetRxRate = 0
			snap.NetTxRate = 0
		}
		if rawMounts := m.GetDiskMounts(); len(rawMounts) > 0 {
			mounts := make([]DiskMount, 0, len(rawMounts))
			for _, dm := range rawMounts {
				if dm == nil || dm.GetMountPoint() == "" {
					continue
				}
				mounts = append(mounts, DiskMount{
					MountPoint:     dm.GetMountPoint(),
					Device:         dm.GetDevice(),
					FSType:         dm.GetFsType(),
					TotalBytes:     dm.GetTotalBytes(),
					UsedBytes:      dm.GetUsedBytes(),
					InodesTotal:    dm.GetInodesTotal(),
					InodesUsed:     dm.GetInodesUsed(),
					ReadBytesRate:  clampNonNegFinite(dm.GetReadBytesRate()),
					WriteBytesRate: clampNonNegFinite(dm.GetWriteBytesRate()),
					ReadIOPS:       clampNonNegFinite(dm.GetReadIops()),
					WriteIOPS:      clampNonNegFinite(dm.GetWriteIops()),
				})
			}
			snap.DiskMounts = mounts
		}

		h.mu.Lock()
		c.metrics = snap
		flush, point := c.agg.add(now, snap)
		diskFlush, diskPoints := c.diskAgg.add(now, c.orgID, id, snap.DiskMounts)
		h.mu.Unlock()

		if h.QuiesceWrites() {
			return
		}
		if flush {
			if err := h.store.InsertMetric(context.Background(), id, point); err != nil {
				h.log.Error("store metrics", "id", id, "err", err)
			}
		}
		if diskFlush && len(diskPoints) > 0 {
			if err := h.store.InsertDiskMetrics(context.Background(), id, diskPoints); err != nil {
				h.log.Error("store disk metrics", "id", id, "err", err)
			}
		}
	default:
		h.log.Warn("unexpected message from agent", "id", id)
	}
}

// This is only a conservative wall-clock plausibility check. Agent clocks
// are not trusted time authorities, and receive time is not sampling time.
func networkTimestampUsable(received time.Time, sampleMS int64) bool {
	return sampleMS > 0 && sampleMS >= received.Add(-15*time.Second).UnixMilli() && sampleMS <= received.Add(5*time.Second).UnixMilli()
}

// Validate integer wire evidence before any lossy float64 conversion.
func normalizeWireUsage(status string, used, total uint64) (string, uint64, uint64) {
	status = store.MetricStatus(status)
	if total == 0 || used > total || total > math.MaxInt64 {
		if status == "valid" {
			status = "unavailable"
		}
		return status, 0, 0
	}
	if status == "unavailable" {
		return status, 0, 0
	}
	return status, used, total
}

// minuteAgg averages heartbeats into one stored point per minute.
type minuteAgg struct {
	minute int64 // unix seconds, minute-aligned; 0 = empty
	n      int
	sum    store.MetricPoint
}

// add records a sample. When the sample starts a new minute, it returns the
// completed previous minute for storage.
func (a *minuteAgg) add(now time.Time, m *Metrics) (bool, store.MetricPoint) {
	minute := now.Unix() / 60 * 60
	var out store.MetricPoint
	flush := false
	if a.n > 0 && minute != a.minute {
		out, flush = a.result(), true
		*a = minuteAgg{}
	}
	a.minute = minute
	ns, nrx, ntx := store.NormalizeNetwork(m.NetworkStatus, m.NetRxRate, m.NetTxRate)
	cs, cv := store.NormalizeCPU(m.CPUStatus, m.CPUPercent)
	ms, mu, mt := store.NormalizeUsage(m.MemoryStatus, float64(m.MemUsed), float64(m.MemTotal))
	ds, du, dt := store.NormalizeUsage(m.DiskStatus, float64(m.DiskUsed), float64(m.DiskTotal))
	if a.n == 0 {
		a.sum.NetworkStatus = ns
		a.sum.CPUStatus = cs
		a.sum.MemoryStatus = ms
		a.sum.DiskStatus = ds
	} else {
		a.sum.NetworkStatus = store.MergeMetricStatus(a.sum.NetworkStatus, ns)
		a.sum.CPUStatus = store.MergeMetricStatus(a.sum.CPUStatus, cs)
		a.sum.MemoryStatus = store.MergeMetricStatus(a.sum.MemoryStatus, ms)
		a.sum.DiskStatus = store.MergeMetricStatus(a.sum.DiskStatus, ds)
	}
	a.n++
	a.sum.CPU += cv
	a.sum.MemUsed += mu
	a.sum.MemTotal += mt
	a.sum.DiskUsed += du
	a.sum.DiskTotal += dt
	a.sum.Load1 += m.Load1
	a.sum.Load5 += m.Load5
	a.sum.Load15 += m.Load15
	a.sum.NetRxRate += nrx
	a.sum.NetTxRate += ntx
	return flush, out
}

func (a *minuteAgg) result() store.MetricPoint {
	if a.n == 0 {
		return store.MetricPoint{NetworkStatus: "unknown", CPUStatus: "unknown", MemoryStatus: "unknown", DiskStatus: "unknown"}
	}
	n := float64(a.n)
	ns, nrx, ntx := store.NormalizeNetwork(a.sum.NetworkStatus, a.sum.NetRxRate/n, a.sum.NetTxRate/n)
	cs, cv := store.NormalizeCPU(a.sum.CPUStatus, a.sum.CPU/n)
	ms, mu, mt := store.NormalizeUsage(a.sum.MemoryStatus, a.sum.MemUsed/n, a.sum.MemTotal/n)
	ds, du, dt := store.NormalizeUsage(a.sum.DiskStatus, a.sum.DiskUsed/n, a.sum.DiskTotal/n)
	return store.MetricPoint{NetworkStatus: ns, CPUStatus: cs, MemoryStatus: ms, DiskStatus: ds,
		TS:        a.minute,
		CPU:       cv,
		MemUsed:   mu,
		MemTotal:  mt,
		DiskUsed:  du,
		DiskTotal: dt,
		Load1:     a.sum.Load1 / n,
		Load5:     a.sum.Load5 / n,
		Load15:    a.sum.Load15 / n,
		NetRxRate: nrx,
		NetTxRate: ntx,
	}
}

func clampNonNegFinite(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return v
}

type diskMountAccum struct {
	n              int
	device         string
	fsType         string
	usedBytes      uint64
	totalBytes     uint64
	inodesUsed     uint64
	inodesTotal    uint64
	readBytesRate  float64
	writeBytesRate float64
	readIOPS       float64
	writeIOPS      float64
}

// diskMinuteAgg averages per-mountpoint disk samples into 1-minute buckets for disk_metrics_1m.
type diskMinuteAgg struct {
	minute int64
	mounts map[string]*diskMountAccum
}

func (a *diskMinuteAgg) add(now time.Time, orgID, serverID string, mounts []DiskMount) (bool, []store.DiskMetricPoint) {
	if len(mounts) == 0 {
		return false, nil
	}
	minute := now.Unix() / 60 * 60
	var out []store.DiskMetricPoint
	flush := false
	if len(a.mounts) > 0 && minute != a.minute {
		out = a.result(orgID, serverID)
		flush = len(out) > 0
		a.mounts = nil
	}
	a.minute = minute
	if a.mounts == nil {
		a.mounts = make(map[string]*diskMountAccum, len(mounts))
	}
	for _, dm := range mounts {
		acc, ok := a.mounts[dm.MountPoint]
		if !ok {
			acc = &diskMountAccum{}
			a.mounts[dm.MountPoint] = acc
		}
		acc.n++
		acc.device = dm.Device
		acc.fsType = dm.FSType
		acc.usedBytes = dm.UsedBytes
		acc.totalBytes = dm.TotalBytes
		acc.inodesUsed = dm.InodesUsed
		acc.inodesTotal = dm.InodesTotal
		acc.readBytesRate += dm.ReadBytesRate
		acc.writeBytesRate += dm.WriteBytesRate
		acc.readIOPS += dm.ReadIOPS
		acc.writeIOPS += dm.WriteIOPS
	}
	return flush, out
}

func (a *diskMinuteAgg) result(orgID, serverID string) []store.DiskMetricPoint {
	if len(a.mounts) == 0 || a.minute == 0 {
		return nil
	}
	if orgID == "" {
		orgID = "default"
	}
	out := make([]store.DiskMetricPoint, 0, len(a.mounts))
	for mp, acc := range a.mounts {
		if acc.n == 0 {
			continue
		}
		n := float64(acc.n)
		out = append(out, store.DiskMetricPoint{
			OrgID:          orgID,
			ServerID:       serverID,
			TS:             a.minute,
			MountPoint:     mp,
			Device:         acc.device,
			FSType:         acc.fsType,
			UsedBytes:      int64(min(acc.usedBytes, uint64(math.MaxInt64))),
			TotalBytes:     int64(min(acc.totalBytes, uint64(math.MaxInt64))),
			InodesUsed:     int64(min(acc.inodesUsed, uint64(math.MaxInt64))),
			InodesTotal:    int64(min(acc.inodesTotal, uint64(math.MaxInt64))),
			ReadBytesRate:  clampNonNegFinite(acc.readBytesRate / n),
			WriteBytesRate: clampNonNegFinite(acc.writeBytesRate / n),
			ReadIOPS:       clampNonNegFinite(acc.readIOPS / n),
			WriteIOPS:      clampNonNegFinite(acc.writeIOPS / n),
		})
	}
	return out
}
