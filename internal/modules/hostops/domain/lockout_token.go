package domain

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

const DefaultLockoutTokenTTL = 2 * time.Minute

// LockoutTokenBinding binds an L2 confirmation token to an exact org, actor,
// server, expected ruleset state, and action payload hash (CTO Decision D5).
type LockoutTokenBinding struct {
	OrgID        string
	ActorID      string
	ServerID     string
	RulesetHash  string
	ActionHash   string
	AffectedPort []uint32
}

// LockoutJTIStore persists consumed lockout token JTIs atomically across HA
// replicas (backed by the lockout_token_jtis table on PostgreSQL / SQLite).
type LockoutJTIStore interface {
	// MarkUsed atomically claims jti (valid until expiresAt Unix seconds).
	// Returns (true, nil) if this call was the first consumer of jti, or
	// (false, nil) if jti was already consumed (replay).
	MarkUsed(ctx context.Context, jti string, expiresAt int64) (bool, error)
}

type memLockoutJTIStore struct {
	mu    sync.Mutex
	nowFn func() time.Time
	used  map[string]int64
}

func newMemLockoutJTIStore(nowFn func() time.Time) *memLockoutJTIStore {
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &memLockoutJTIStore{nowFn: nowFn, used: make(map[string]int64)}
}

func (s *memLockoutJTIStore) setNowFunc(fn func() time.Time) {
	s.mu.Lock()
	if fn != nil {
		s.nowFn = fn
	}
	s.mu.Unlock()
}

func (s *memLockoutJTIStore) MarkUsed(_ context.Context, jti string, expiresAt int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowFn().UTC().Unix()
	for k, exp := range s.used {
		if now > exp+60 {
			delete(s.used, k)
		}
	}
	if _, exists := s.used[jti]; exists {
		return false, nil
	}
	s.used[jti] = expiresAt
	return true, nil
}

// LockoutTokenManager mints and verifies short-lived, single-use, stateless
// HMAC-SHA256 L2 anti-lockout confirmation tokens.
//
// Token format: l2_<base64url(jti + "." + expUnix + "." + hmacHex)>
// Verification requires zero process-local state so tokens minted on Replica A
// verify cleanly on Replica B when both share the derived OPSHUB_SECRET_KEY
// subkey and a DB-backed LockoutJTIStore (lockout_token_jtis).
type LockoutTokenManager struct {
	mu       sync.Mutex
	secret   []byte
	ttl      time.Duration
	nowFn    func() time.Time
	jtiStore LockoutJTIStore
}

// NewLockoutTokenManager creates a manager with a 2-minute TTL and an in-memory
// JTI replay store by default. Call SetJTIStore or NewLockoutTokenManagerWithStore
// for multi-replica DB-backed single-use JTI enforcement.
func NewLockoutTokenManager(secret []byte, ttl time.Duration) *LockoutTokenManager {
	return NewLockoutTokenManagerWithStore(secret, ttl, nil)
}

// NewLockoutTokenManagerWithStore creates a stateless HMAC lockout token manager
// backed by jtiStore (defaulting to an in-memory store when nil).
func NewLockoutTokenManagerWithStore(secret []byte, ttl time.Duration, jtiStore LockoutJTIStore) *LockoutTokenManager {
	if len(secret) == 0 {
		secret = make([]byte, 32)
		_, _ = rand.Read(secret)
	}
	if ttl <= 0 {
		ttl = DefaultLockoutTokenTTL
	}
	nowFn := func() time.Time { return time.Now().UTC() }
	if jtiStore == nil {
		jtiStore = newMemLockoutJTIStore(nowFn)
	}
	return &LockoutTokenManager{
		secret:   append([]byte(nil), secret...),
		ttl:      ttl,
		nowFn:    nowFn,
		jtiStore: jtiStore,
	}
}

// SetJTIStore replaces the JTI replay protection store.
func (m *LockoutTokenManager) SetJTIStore(store LockoutJTIStore) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if store != nil {
		m.jtiStore = store
	}
}

// SetNowFunc overrides the clock (for deterministic expiry unit tests).
func (m *LockoutTokenManager) SetNowFunc(fn func() time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if fn != nil {
		m.nowFn = fn
		if mem, ok := m.jtiStore.(*memLockoutJTIStore); ok {
			mem.setNowFunc(fn)
		}
	}
}

// ComputeActionHash computes a deterministic SHA-256 hash over an action name and canonical payload.
func ComputeActionHash(action string, payload any) string {
	b, _ := json.Marshal(payload)
	sum := sha256.Sum256(append([]byte(action+"|"), b...))
	return hex.EncodeToString(sum[:])
}

func (m *LockoutTokenManager) signPayload(jti string, expUnix int64, b LockoutTokenBinding) string {
	orgID := b.OrgID
	if orgID == "" {
		orgID = "default"
	}
	payload := fmt.Sprintf("%s|%d|%s|%s|%s|%s|%s",
		jti, expUnix, orgID, b.ActorID, b.ServerID, b.RulesetHash, b.ActionHash)
	mac := hmac.New(sha256.New, m.secret)
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

// Mint issues a stateless HMAC-signed, single-use confirmation token bound to binding.
func (m *LockoutTokenManager) Mint(binding LockoutTokenBinding) (token string, expiresAt time.Time, err error) {
	m.mu.Lock()
	now := m.nowFn().UTC()
	ttl := m.ttl
	m.mu.Unlock()

	jtiBytes := make([]byte, 16)
	if _, err := rand.Read(jtiBytes); err != nil {
		return "", time.Time{}, err
	}
	jti := hex.EncodeToString(jtiBytes)
	exp := now.Add(ttl).Truncate(time.Second)
	if !exp.After(now) {
		exp = now.Add(ttl)
	}
	expUnix := exp.Unix()

	sig := m.signPayload(jti, expUnix, binding)
	rawToken := "l2_" + base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("%s.%d.%s", jti, expUnix, sig)))
	return rawToken, time.Unix(expUnix, 0).UTC(), nil
}

// Consume verifies and atomically marks a token as used using a background context.
func (m *LockoutTokenManager) Consume(token string, expected LockoutTokenBinding) error {
	return m.ConsumeContext(context.Background(), token, expected)
}

// ConsumeContext verifies the stateless HMAC signature, expiry, and binding,
// then atomically claims the JTI via LockoutJTIStore to guarantee single-use
// across all HA replicas.
func (m *LockoutTokenManager) ConsumeContext(ctx context.Context, token string, expected LockoutTokenBinding) error {
	m.mu.Lock()
	now := m.nowFn().UTC()
	jtiStore := m.jtiStore
	m.mu.Unlock()

	trimmed := strings.TrimSpace(token)
	if !strings.HasPrefix(trimmed, "l2_") {
		return &ValidationError{Message: "invalid lockout confirmation token format"}
	}
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(trimmed, "l2_"))
	if err != nil {
		return &ValidationError{Message: "malformed lockout confirmation token"}
	}
	parts := strings.Split(string(decoded), ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return &ValidationError{Message: "malformed lockout confirmation token"}
	}
	jti := parts[0]
	expUnix, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || expUnix <= 0 {
		return &ValidationError{Message: "malformed lockout confirmation token"}
	}
	sigHex := parts[2]

	// Verify HMAC signature against expected binding BEFORE touching JTI store
	// so forged or mismatched tokens cannot pollute lockout_token_jtis.
	wantSig := m.signPayload(jti, expUnix, expected)
	if !hmac.Equal([]byte(sigHex), []byte(wantSig)) {
		return &ValidationError{Message: "lockout confirmation token does not match actor, server, ruleset, or payload"}
	}

	if now.Unix() > expUnix {
		return &ValidationError{Message: "lockout confirmation token has expired"}
	}

	if ctx == nil {
		ctx = context.Background()
	}
	claimed, err := jtiStore.MarkUsed(ctx, jti, expUnix)
	if err != nil {
		return fmt.Errorf("lockout token replay protection failed: %w", err)
	}
	if !claimed {
		return &ValidationError{Message: "lockout confirmation token has already been used"}
	}
	return nil
}
