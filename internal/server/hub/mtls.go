package hub

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/platform/mtls"
	"opshub/internal/server/store"
)

const defaultAgentCertValidity = 90 * 24 * time.Hour

// MTLSConfig configures built-in CA signing, leaf pinning, revocation checking,
// and legacy static-secret transition policy on Hub.
type MTLSConfig struct {
	CA                     *mtls.CA
	AuthorityID            string
	Pins                   *mtls.PinRegistry
	Revocations            *mtls.RevocationList
	CertValidity           time.Duration
	DisableLegacyAgentAuth bool
	// RequireMTLSOnTLS requires CSR-based mTLS enrollment for fresh hosts
	// connecting over TLS when CA is active. Defaults to true when CA != nil.
	RequireMTLSOnTLS   *bool
	Now                func() time.Time
	OnCertStateChanged func(ctx context.Context, event string)
}

func (c MTLSConfig) certValidity() time.Duration {
	if c.CertValidity > 0 {
		return c.CertValidity
	}
	return defaultAgentCertValidity
}

func (c MTLSConfig) requireMTLSOnTLS() bool {
	if c.RequireMTLSOnTLS != nil {
		return *c.RequireMTLSOnTLS
	}
	return c.CA != nil
}

func (c MTLSConfig) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now().UTC()
}

type authResult struct {
	Server  *store.Server
	Peer    *mtls.PeerIdentity
	ViaMTLS bool
}

type authCtxKey struct{}

type wrappedServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (w *wrappedServerStream) Context() context.Context { return w.ctx }

// SetMTLS configures the built-in CA, pin registry, revocation list, and
// legacy-auth transition settings used by per-RPC authentication.
func (h *Hub) SetMTLS(cfg MTLSConfig) {
	if cfg.Pins == nil && cfg.CA != nil {
		cfg.Pins = mtls.NewPinRegistry()
	}
	if cfg.Revocations == nil && cfg.CA != nil {
		cfg.Revocations = mtls.NewRevocationList()
	}
	h.mtlsMu.Lock()
	h.mtlsCfg = cfg
	h.mtlsMu.Unlock()
}

// SetDisableLegacyAgentAuth globally enables or disables legacy static-secret
// authentication (--disable-legacy-agent-auth).
func (h *Hub) SetDisableLegacyAgentAuth(disabled bool) {
	h.mtlsMu.Lock()
	h.mtlsCfg.DisableLegacyAgentAuth = disabled
	h.mtlsMu.Unlock()
}

func (h *Hub) mtlsSnapshot() MTLSConfig {
	h.mtlsMu.RLock()
	cfg := h.mtlsCfg
	h.mtlsMu.RUnlock()
	return cfg
}

// UnaryAuthInterceptor enforces per-RPC authentication on AgentService unary
// methods over the single VerifyClientCertIfGiven listener:
//   - Register authenticates exclusively via one-time enrollment token.
//   - RotateCertificate authenticates via mTLS peer cert (or legacy secret
//     only for pre-v1 hosts with mtls_enabled = 0 when legacy auth is allowed).
func (h *Hub) UnaryAuthInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if info.FullMethod == agentv1.AgentService_Register_FullMethodName {
			return handler(ctx, req)
		}
		res, err := h.authenticatePeer(ctx)
		if err != nil {
			return nil, err
		}
		return handler(context.WithValue(ctx, authCtxKey{}, res), req)
	}
}

// StreamAuthInterceptor enforces per-RPC authentication on AgentService
// streaming RPCs (Connect, Tunnel).
func (h *Hub) StreamAuthInterceptor() grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		res, err := h.authenticatePeer(ss.Context())
		if err != nil {
			return err
		}
		return handler(srv, &wrappedServerStream{
			ServerStream: ss,
			ctx:          context.WithValue(ss.Context(), authCtxKey{}, res),
		})
	}
}

func (h *Hub) authenticateWithResult(ctx context.Context) (*authResult, error) {
	if res, ok := ctx.Value(authCtxKey{}).(*authResult); ok && res != nil && res.Server != nil {
		return res, nil
	}
	return h.authenticatePeer(ctx)
}

func (h *Hub) authenticatePeer(ctx context.Context) (*authResult, error) {
	mc := h.mtlsSnapshot()

	if p, ok := peer.FromContext(ctx); ok && p != nil {
		if tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo); ok && len(tlsInfo.State.PeerCertificates) > 0 {
			if mc.CA == nil {
				return nil, status.Error(codes.Unauthenticated, "mTLS CA not configured")
			}
			peerID, err := mtls.VerifyPeerState(tlsInfo.State, mc.CA.CertPool(), mc.now(), mc.Revocations, mc.Pins)
			if err != nil {
				return nil, status.Errorf(codes.Unauthenticated, "mTLS peer verification failed: %v", err)
			}
			srv, err := h.store.GetServer(ctx, peerID.AgentID)
			if err != nil || srv.Mode != "agent" {
				return nil, status.Error(codes.Unauthenticated, "unknown or invalid agent")
			}
			// If the agent reconnected with its staged rotating certificate,
			// atomically commit the rotation and revoke the retired leaf pin.
			if mc.Pins != nil && mc.Pins.IsPending(srv.ID, peerID.LeafSHA256) {
				retired, commitErr := h.store.CommitRotatingAgentCertificate(ctx, srv.ID, peerID.FingerprintHex)
				if commitErr != nil {
					h.log.Error("commit rotating agent cert", "id", srv.ID, "err", commitErr)
					return nil, status.Error(codes.Internal, "failed to commit certificate rotation")
				}
				retiredPin, pinErr := mc.Pins.CommitRotation(srv.ID)
				if pinErr == nil && mc.Revocations != nil {
					var expiresAt time.Time
					if retired != nil && retired.NotAfter > 0 {
						expiresAt = time.Unix(retired.NotAfter, 0).UTC()
					}
					mc.Revocations.RevokeWithExpiry(retiredPin, "rotated", expiresAt)
				}
				if mc.OnCertStateChanged != nil {
					mc.OnCertStateChanged(ctx, "mtls.crl.updated")
				}
				srv.MTLSEnabled = true
				srv.ActiveCertSHA256 = peerID.FingerprintHex
				srv.SecretHash = ""
			} else if srv.MTLSEnabled && srv.ActiveCertSHA256 != "" && srv.ActiveCertSHA256 != peerID.FingerprintHex {
				return nil, status.Error(codes.Unauthenticated, "client certificate fingerprint does not match active host certificate")
			}
			return &authResult{Server: srv, Peer: peerID, ViaMTLS: true}, nil
		}
	}

	if mc.DisableLegacyAgentAuth {
		return nil, status.Error(codes.Unauthenticated, "legacy static secret authentication is disabled; mTLS client certificate required")
	}

	md, _ := metadata.FromIncomingContext(ctx)
	first := func(k string) string {
		if v := md.Get(k); len(v) > 0 {
			return v[0]
		}
		return ""
	}
	id, secret := first("x-agent-id"), first("x-agent-secret")
	if id == "" || secret == "" {
		return nil, status.Error(codes.Unauthenticated, "missing agent credentials")
	}
	srv, err := h.store.GetServer(ctx, id)
	if err != nil || srv.Mode != "agent" {
		return nil, status.Error(codes.Unauthenticated, "invalid agent credentials")
	}
	if srv.MTLSEnabled {
		return nil, status.Error(codes.Unauthenticated, "mTLS client certificate required for this host")
	}
	if srv.SecretHash == "" || subtle.ConstantTimeCompare([]byte(srv.SecretHash), []byte(store.HashToken(secret))) != 1 {
		return nil, status.Error(codes.Unauthenticated, "invalid agent credentials")
	}
	return &authResult{Server: srv, ViaMTLS: false}, nil
}

// RotateCertificate signs a fresh Ed25519 CSR for an authenticated agent.
//   - For legacy upgraded hosts (mtls_enabled = 0): atomically and irreversibly
//     sets mtls_enabled = 1 and clears secret_hash = ''.
//   - For mTLS hosts (mtls_enabled = 1): stages dual-pin rotation; the previous
//     certificate is revoked once the agent reconnects with the new certificate.
func (h *Hub) RotateCertificate(ctx context.Context, req *agentv1.RotateCertificateRequest) (*agentv1.RotateCertificateResponse, error) {
	res, err := h.authenticateWithResult(ctx)
	if err != nil {
		return nil, err
	}
	mc := h.mtlsSnapshot()
	if mc.CA == nil {
		return nil, status.Error(codes.FailedPrecondition, "mTLS CA is not enabled on server")
	}
	if len(req.GetCsrPem()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "csr_pem is required")
	}
	if res.ViaMTLS && req.GetCurrentFingerprint() != "" && req.GetCurrentFingerprint() != res.Peer.FingerprintHex {
		return nil, status.Error(codes.InvalidArgument, "current_fingerprint does not match authenticated client certificate")
	}

	issued, err := mc.CA.SignAgentCSR(req.GetCsrPem(), res.Server.ID, mc.certValidity())
	if err != nil {
		if errors.Is(err, mtls.ErrCSRTooLarge) {
			return nil, status.Error(codes.InvalidArgument, "CSR exceeds maximum allowed size")
		}
		return nil, status.Error(codes.InvalidArgument, "invalid CSR")
	}

	caCertPEM, _, err := mc.CA.MarshalPEM()
	if err != nil {
		return nil, status.Error(codes.Internal, "CA certificate unavailable")
	}

	certRecord := &store.AgentCertificate{
		ServerID:          res.Server.ID,
		AuthorityID:       mc.AuthorityID,
		Serial:            issued.Serial,
		FingerprintSHA256: issued.FingerprintHex,
		CertPEM:           string(issued.CertPEM),
		NotBefore:         issued.NotBefore.Unix(),
		NotAfter:          issued.NotAfter.Unix(),
	}

	if !res.Server.MTLSEnabled {
		// Legacy host one-way cutover: irreversibly enable mTLS and clear secret_hash.
		if err := h.store.ActivateServerMTLS(ctx, res.Server.ID, certRecord); err != nil {
			h.log.Error("activate server mtls", "id", res.Server.ID, "err", err)
			return nil, status.Error(codes.Internal, "failed to activate mTLS")
		}
		if mc.Pins != nil {
			_ = mc.Pins.Bind(res.Server.ID, issued.LeafSHA256)
		}
		if mc.OnCertStateChanged != nil {
			mc.OnCertStateChanged(ctx, "mtls.crl.updated")
		}
		h.log.Info("agent upgraded to mTLS", "id", res.Server.ID, "fingerprint", issued.FingerprintHex)
	} else {
		if !res.ViaMTLS {
			return nil, status.Error(codes.Unauthenticated, "mTLS client certificate required to rotate certificate")
		}
		if _, err := h.store.StageRotatingAgentCertificate(ctx, res.Server.ID, certRecord, false); err != nil {
			if errors.Is(err, store.ErrRotationInProgress) {
				return nil, status.Error(codes.FailedPrecondition, "certificate rotation already in progress")
			}
			h.log.Error("stage rotating cert", "id", res.Server.ID, "err", err)
			return nil, status.Error(codes.Internal, "failed to stage certificate rotation")
		}
		if mc.Pins != nil {
			if err := mc.Pins.BeginRotation(res.Server.ID, issued.LeafSHA256); err != nil {
				if errors.Is(err, mtls.ErrRotationInProgress) {
					return nil, status.Error(codes.FailedPrecondition, "certificate rotation already in progress")
				}
				return nil, status.Error(codes.Internal, "failed to stage leaf pin")
			}
		}
		if mc.OnCertStateChanged != nil {
			mc.OnCertStateChanged(ctx, "mtls.crl.updated")
		}
		h.log.Info("agent certificate rotation staged", "id", res.Server.ID, "next_fingerprint", issued.FingerprintHex)
	}

	return &agentv1.RotateCertificateResponse{
		CaCertPem:       caCertPEM,
		ClientCertPem:   issued.CertPEM,
		CertNotAfter:    issued.NotAfter.Unix(),
		CertFingerprint: issued.FingerprintHex,
	}, nil
}

// RequestCertRotation pushes a RotateCertNotice over the agent's serialized
// Connect stream writer.
func (h *Hub) RequestCertRotation(serverID, reason string, deadline time.Time) error {
	h.mu.RLock()
	c, ok := h.conns[serverID]
	h.mu.RUnlock()
	if !ok {
		return ErrOffline
	}
	return c.send(&agentv1.ConnectResponse{
		Payload: &agentv1.ConnectResponse_RotateCert{
			RotateCert: &agentv1.RotateCertNotice{
				Reason:       reason,
				DeadlineUnix: deadline.UTC().Unix(),
			},
		},
	})
}

// ParseFingerprintHex decodes a 64-char hex SHA-256 string into a 32-byte array.
func ParseFingerprintHex(fp string) ([32]byte, bool) {
	var out [32]byte
	raw, err := hex.DecodeString(fp)
	if err != nil || len(raw) != 32 {
		return out, false
	}
	copy(out[:], raw)
	return out, true
}
