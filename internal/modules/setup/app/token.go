package app

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	setupdomain "opshub/internal/modules/setup/domain"
)

const (
	// SetupTokenFileName is written with mode 0600 into <dataDir> during Setup Mode.
	SetupTokenFileName = "setup.token"
	// SetupTokenRateWindow is the sliding window for failed X-Setup-Token attempts.
	SetupTokenRateWindow = 10 * time.Minute
	// SetupTokenMaxFails is the maximum failed token attempts per IP within SetupTokenRateWindow (5 fails / 10 min, aligned with login limiter).
	SetupTokenMaxFails = 5
	// SetupTokenMaxTrackedIPs bounds memory usage of per-IP failure tracking under public scans.
	SetupTokenMaxTrackedIPs = 4096
)

// TokenManager manages the one-time high-entropy Setup Token and per-IP failure
// rate limiting to prevent unauthorized DB probing (SSRF) or setup hijacking.
type TokenManager struct {
	dataDir   string
	tokenPath string
	token     string
	now       func() time.Time

	mu    sync.Mutex
	fails map[string][]time.Time
}

// InitTokenManager initializes a one-time Setup Token:
//   - If presetToken (e.g. OPSHUB_SETUP_TOKEN) is non-empty, it must be >= 24 characters.
//   - Otherwise, generates 32 random bytes (64 hex characters) via crypto/rand.
//
// Persists the token to <dataDir>/setup.token with directory 0700 and file 0600.
func InitTokenManager(dataDir, presetToken string) (*TokenManager, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, fmt.Errorf("setup: data directory is required")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("setup: mkdir %s: %w", dataDir, err)
	}
	if err := os.Chmod(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("setup: chmod %s: %w", dataDir, err)
	}

	tok := strings.TrimSpace(presetToken)
	if tok != "" {
		if len(tok) < setupdomain.MinSetupTokenLength {
			return nil, fmt.Errorf("setup: OPSHUB_SETUP_TOKEN must be at least %d characters", setupdomain.MinSetupTokenLength)
		}
	} else {
		var raw [32]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return nil, fmt.Errorf("setup: generate random token: %w", err)
		}
		tok = hex.EncodeToString(raw[:])
	}

	tokPath := filepath.Join(dataDir, SetupTokenFileName)
	tmpPath := tokPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("setup: write %s: %w", tokPath, err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return nil, err
	}
	if _, err := f.WriteString(tok + "\n"); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return nil, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return nil, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}
	if err := os.Rename(tmpPath, tokPath); err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}
	_ = os.Chmod(tokPath, 0o600)

	return &TokenManager{
		dataDir:   dataDir,
		tokenPath: tokPath,
		token:     tok,
		now:       time.Now,
		fails:     make(map[string][]time.Time),
	}, nil
}

// Token returns the active one-time setup token (for startup operator display).
func (m *TokenManager) Token() string {
	if m == nil {
		return ""
	}
	return m.token
}

// TokenPath returns <dataDir>/setup.token.
func (m *TokenManager) TokenPath() string {
	if m == nil {
		return ""
	}
	return m.tokenPath
}

func (m *TokenManager) pruneLocked(ip string, now time.Time) []time.Time {
	cut := now.Add(-SetupTokenRateWindow)
	list := m.fails[ip]
	kept := list[:0]
	for _, ts := range list {
		if ts.After(cut) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(m.fails, ip)
		return nil
	}
	m.fails[ip] = kept
	return kept
}

func (m *TokenManager) evictExpiredLocked(now time.Time) {
	cut := now.Add(-SetupTokenRateWindow)
	for k, list := range m.fails {
		kept := list[:0]
		for _, ts := range list {
			if ts.After(cut) {
				kept = append(kept, ts)
			}
		}
		if len(kept) == 0 {
			delete(m.fails, k)
		} else {
			m.fails[k] = kept
		}
	}
	for len(m.fails) >= SetupTokenMaxTrackedIPs {
		var oldestIP string
		var oldestTime time.Time
		first := true
		for k, list := range m.fails {
			last := list[len(list)-1]
			if first || last.Before(oldestTime) {
				oldestIP = k
				oldestTime = last
				first = false
			}
		}
		if oldestIP == "" {
			break
		}
		delete(m.fails, oldestIP)
	}
}

// Verify validates candidate against the active setup token using constant-time
// comparison and enforces per-IP failure rate limiting (5 failures / 10 min -> 429).
func (m *TokenManager) Verify(clientIP, candidate string) error {
	if m == nil || m.token == "" {
		return setupdomain.ErrSetupTokenInvalid
	}
	ip := strings.TrimSpace(clientIP)
	if ip == "" {
		ip = "unknown"
	}

	m.mu.Lock()
	now := m.now()
	recent := m.pruneLocked(ip, now)
	if len(recent) >= SetupTokenMaxFails {
		m.mu.Unlock()
		return setupdomain.ErrSetupRateLimited
	}
	m.mu.Unlock()

	cand := strings.TrimSpace(candidate)
	if len(cand) == len(m.token) && subtle.ConstantTimeCompare([]byte(cand), []byte(m.token)) == 1 {
		m.mu.Lock()
		delete(m.fails, ip)
		m.mu.Unlock()
		return nil
	}

	m.mu.Lock()
	failNow := m.now()
	if len(m.fails) >= SetupTokenMaxTrackedIPs {
		m.evictExpiredLocked(failNow)
	}
	recent = m.pruneLocked(ip, failNow)
	m.fails[ip] = append(recent, failNow)
	m.mu.Unlock()
	return setupdomain.ErrSetupTokenInvalid
}

// Cleanup deletes <dataDir>/setup.token from disk after setup completes.
func (m *TokenManager) Cleanup() error {
	if m == nil || m.tokenPath == "" {
		return nil
	}
	err := os.Remove(m.tokenPath)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}
