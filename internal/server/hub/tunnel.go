package hub

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/common/tunnel"
	"opshub/internal/platform/ha"
)

// ErrOffline is returned by Control when the agent is not connected.
var ErrOffline = errors.New("服务器不在线")

// ErrNoControl means the agent is connected but its control tunnel isn't up:
// it is still starting, or it is an old agent version without the tunnel.
var ErrNoControl = errors.New("Agent 远程控制通道未就绪：请稍后重试；若持续出现，请升级该服务器上的 Agent")

// Control returns a client for calling into the agent of server id.
func (h *Hub) Control(id string) (agentv1.AgentControlServiceClient, error) {
	client, _, err := h.control(id, false)
	return client, err
}

// VerifiedPublicationControl accepts the regular enrollment authentication
// only over TLS connections terminating in this controller. No proxy headers
// can satisfy the transport check.
func (h *Hub) VerifiedPublicationControl(id string) (agentv1.AgentControlServiceClient, context.Context, error) {
	return h.control(id, true)
}

// VerifiedDirectControl supplies the currently authenticated direct-TLS
// control generation and a lifetime that ends on replacement or disconnect.
func (h *Hub) VerifiedDirectControl(ctx context.Context, id string) (agentv1.AgentControlServiceClient, context.Context, error) {
	return h.controlContext(ctx, id, true)
}

func isDirectTLS(ctx context.Context) bool {
	p, ok := peer.FromContext(ctx)
	if !ok || p == nil {
		return false
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	return ok && tlsInfo.State.HandshakeComplete && tlsInfo.GetCommonAuthInfo().SecurityLevel == credentials.PrivacyAndIntegrity
}

func (h *Hub) control(id string, requireTLS bool) (agentv1.AgentControlServiceClient, context.Context, error) {
	return h.controlContext(context.Background(), id, requireTLS)
}

func (h *Hub) controlContext(ctx context.Context, id string, requireTLS bool) (agentv1.AgentControlServiceClient, context.Context, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	srv, err := h.store.GetServer(ctx, id)
	if err != nil || srv.Mode != "agent" {
		return nil, nil, ErrOffline
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	c, ok := h.conns[id]
	if !ok {
		return nil, nil, ErrOffline
	}
	if c.control == nil {
		return nil, nil, ErrNoControl
	}
	if requireTLS && (!c.connectTLS || !c.controlTLS || c.controlLife == nil || c.controlLife.Err() != nil) {
		return nil, nil, errors.New("备份摘要发布要求已认证的直连 TLS Agent")
	}
	return c.control, c.controlLife, nil
}

// Tunnel is opened by the agent after Connect. We run a gRPC client over it.
func (h *Hub) Tunnel(stream agentv1.AgentService_TunnelServer) error {
	srv, err := h.authenticate(stream.Context())
	if err != nil {
		return err
	}
	h.mu.RLock()
	c, ok := h.conns[srv.ID]
	h.mu.RUnlock()
	if !ok {
		return status.Error(codes.FailedPrecondition, "connect before opening a tunnel")
	}

	tc := tunnel.New(tunnel.FromServer(stream), nil)
	var once sync.Once
	cc, err := grpc.NewClient("passthrough:///agent-"+srv.ID,
		grpc.WithTransportCredentials(insecure.NewCredentials()), // outer connection is already authenticated (and TLS in production)
		grpc.WithIdleTimeout(0),                                  // never drop the transport: it can't be re-dialed from this side
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
			var conn net.Conn
			once.Do(func() { conn = tc })
			if conn == nil {
				return nil, errors.New("tunnel closed")
			}
			return conn, nil
		}),
	)
	if err != nil {
		return status.Error(codes.Internal, err.Error())
	}
	defer cc.Close()
	cc.Connect()

	client := agentv1.NewAgentControlServiceClient(cc)
	h.mu.Lock()
	if h.conns[srv.ID] != c {
		h.mu.Unlock()
		return status.Error(codes.Aborted, "connection replaced")
	}
	if c.stopControlLife != nil {
		c.stopControlLife()
	}
	controlLife, stopControlLife := context.WithCancel(c.ctx)
	defer stopControlLife()
	stopTLSWatch := context.AfterFunc(stream.Context(), stopControlLife)
	defer stopTLSWatch()
	c.control = client
	c.controlTLS = isDirectTLS(stream.Context()) && stream.Context().Err() == nil
	c.controlLife, c.stopControlLife = controlLife, stopControlLife
	h.mu.Unlock()
	h.log.Debug("tunnel up", "id", srv.ID)

	routeReg, nodeID, peerAddr := h.routeConfig()
	var routeEpoch atomic.Int64
	if routeReg != nil && nodeID != "" {
		const routeLeaseTTL = 45 * time.Second
		upsertRoute := func(rctx context.Context) {
			now := time.Now().UTC()
			if err := routeReg.UpsertAgentRoute(rctx, ha.AgentRoute{
				AgentID:          srv.ID,
				OwnerNodeID:      nodeID,
				PeerAddr:         peerAddr,
				LeaseExpiresAtMs: now.Add(routeLeaseTTL).UnixMilli(),
				UpdatedAtMs:      now.UnixMilli(),
			}); err != nil {
				h.log.Warn("upsert ha agent route", "id", srv.ID, "err", err)
				return
			}
			if r, err := routeReg.GetAgentRoute(rctx, srv.ID); err == nil && r != nil && r.OwnerNodeID == nodeID {
				routeEpoch.Store(r.Epoch)
			}
		}
		rctx, rcancel := context.WithTimeout(context.Background(), 3*time.Second)
		upsertRoute(rctx)
		rcancel()

		renewDone := make(chan struct{})
		defer close(renewDone)
		go func() {
			t := time.NewTicker(15 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-renewDone:
					return
				case <-controlLife.Done():
					return
				case <-t.C:
					uCtx, uCancel := context.WithTimeout(context.Background(), 3*time.Second)
					upsertRoute(uCtx)
					uCancel()
				}
			}
		}()
	}

	defer func() {
		if routeReg != nil && nodeID != "" {
			dctx, dcancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = routeReg.DeleteAgentRoute(dctx, srv.ID, nodeID, routeEpoch.Load())
			dcancel()
		}
		h.mu.Lock()
		if c.control == client {
			c.control = nil
			c.controlTLS = false
			c.controlLife, c.stopControlLife = nil, nil
		}
		h.mu.Unlock()
		tc.Close()
	}()

	// Returning from this handler ends the stream, so wait until either side
	// goes away.
	select {
	case <-stream.Context().Done():
	case <-c.ctx.Done():
	case <-tc.Done():
	}
	return nil
}
