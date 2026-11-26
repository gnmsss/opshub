package web

import (
	"context"
	"errors"
	"path"
	"strconv"
	"strings"
	"time"

	sitedomain "opshub/internal/modules/site/domain"
	"opshub/internal/server/remote"
	"opshub/internal/server/store"
)

const settingACMEEmail = "acme_email"

func (m *Manager) ACMEEmail(ctx context.Context) string {
	v, _ := m.store.GetSetting(ctx, settingACMEEmail)
	return v
}

// Issue obtains a Let's Encrypt certificate for a site and installs it.
func (m *Manager) Issue(ctx context.Context, s *store.Site, email string, logf func(string)) error {
	_, err := m.IssueWithObservation(ctx, s, email, logf)
	return err
}

func (m *Manager) IssueWithObservation(ctx context.Context, s *store.Site, email string, logf func(string)) (TLSObservation, error) {
	email = strings.TrimSpace(email)
	if email == "" || !strings.Contains(email, "@") {
		return TLSNotObserved, errors.New("请填写有效的邮箱（Let's Encrypt 用于发送证书到期提醒）")
	}
	_ = m.store.SetSetting(ctx, settingACMEEmail, email)

	env, c, err := m.env(ctx, s.ServerID)
	if err != nil {
		return TLSNotObserved, err
	}
	if env.HTTPPort != 80 {
		logf("注意：该服务器网站 HTTP 端口为 " + strconv.Itoa(env.HTTPPort) + "，Let's Encrypt 只会访问 80 端口，验证可能失败")
	}
	challengeDir := path.Join(env.AcmeRoot, ".well-known", "acme-challenge")
	cert, err := m.ACME.Obtain(ctx, email, s.Domains,
		func(token, keyAuth string) error {
			if err := remote.MkdirAll(ctx, c, challengeDir); err != nil {
				return err
			}
			return remote.WriteFile(ctx, c, path.Join(challengeDir, token), []byte(keyAuth), 0o644)
		},
		func(token string) { _ = remote.Remove(context.Background(), c, path.Join(challengeDir, token)) },
		logf)
	if err != nil {
		s.CertError = err.Error()
		_ = m.store.SaveSite(ctx, s)
		return TLSNotObserved, err
	}
	logf("证书签发成功，有效期至 " + cert.NotAfter.Format("2006-01-02") + "，正在部署…")
	s.CertChallengeType = "http-01"
	s.CertDNSCredentialID = ""
	return m.install(ctx, s, "letsencrypt", cert)
}

// IssueDNS01 obtains a Let's Encrypt certificate (including wildcards) via DNS-01 and installs it.
func (m *Manager) IssueDNS01(ctx context.Context, s *store.Site, email string, provider sitedomain.DNSProvider, credID string, opts DNS01Options, logf func(string)) error {
	_, err := m.IssueDNS01WithObservation(ctx, s, email, provider, credID, opts, logf)
	return err
}

// IssueDNS01WithObservation obtains a certificate via DNS-01, installs it on the target server,
// and encrypts the issued private key at rest via Store.SaveSite.
func (m *Manager) IssueDNS01WithObservation(ctx context.Context, s *store.Site, email string, provider sitedomain.DNSProvider, credID string, opts DNS01Options, logf func(string)) (TLSObservation, error) {
	email = strings.TrimSpace(email)
	if email == "" || !strings.Contains(email, "@") {
		return TLSNotObserved, errors.New("请填写有效的邮箱（Let's Encrypt 用于发送证书到期提醒）")
	}
	_ = m.store.SetSetting(ctx, settingACMEEmail, email)

	if _, _, err := m.env(ctx, s.ServerID); err != nil {
		return TLSNotObserved, err
	}
	cert, err := m.ACME.ObtainDNS01(ctx, email, s.Domains, provider, opts, logf)
	if err != nil {
		s.CertError = err.Error()
		_ = m.store.SaveSite(ctx, s)
		return TLSNotObserved, err
	}
	logf("DNS-01 证书签发成功，有效期至 " + cert.NotAfter.Format("2006-01-02") + "，正在部署…")
	s.CertChallengeType = "dns-01"
	s.CertDNSCredentialID = credID
	return m.install(ctx, s, "letsencrypt_dns01", cert)
}

// Upload installs a user-provided certificate. It returns the site domains
// the certificate doesn't cover (installed anyway; browsers will warn).
func (m *Manager) Upload(ctx context.Context, s *store.Site, certPEM, keyPEM string) ([]string, TLSObservation, error) {
	cert, err := ParseCertificate(certPEM, keyPEM)
	if err != nil {
		return nil, TLSNotObserved, err
	}
	missing := cert.Missing(s.Domains)
	observed, err := m.install(ctx, s, "custom", cert)
	return missing, observed, err
}

func (m *Manager) install(ctx context.Context, s *store.Site, issuer string, cert *Cert) (TLSObservation, error) {
	prev := *s
	s.CertIssuer, s.CertPEM, s.KeyPEM = issuer, cert.CertPEM, cert.KeyPEM
	s.CertDomains, s.CertNotAfter, s.CertError = cert.Domains, cert.NotAfter.Unix(), ""
	observed, reloadConfirmed, err := m.applyCertificate(ctx, s)
	if err != nil && !reloadConfirmed {
		*s = prev
		s.CertError = err.Error()
		_ = m.store.SaveSite(ctx, s)
		return TLSNotObserved, err
	}
	return observed, err
}

// RemoveCert switches a site back to plain HTTP.
func (m *Manager) RemoveCert(ctx context.Context, s *store.Site) error {
	prev := *s
	s.CertIssuer, s.CertPEM, s.KeyPEM, s.CertDomains, s.CertNotAfter, s.CertError = "", "", "", nil, 0, ""
	s.Config.ForceHTTPS, s.Config.HSTS = false, false
	if err := m.Apply(ctx, s, ""); err != nil {
		*s = prev
		return err
	}
	// This is not verified retirement of a live certificate. Keep the
	// old PEMs, including any files referenced by a manual config.

	return m.store.SaveSite(ctx, s)
}

// RenewBefore is how long before expiry Let's Encrypt certs are renewed.
const RenewBefore = 30 * 24 * time.Hour

// RenewDue renews auto-renewing Let's Encrypt certificates that expire
// within RenewBefore. Errors are recorded on each site.
func (m *Manager) RenewDue(ctx context.Context) {
	m.renewDue(ctx, time.Now, func(serverID string) bool {
		_, err := m.dialControl(ctx, serverID)
		return err == nil
	}, func(ctx context.Context, s *store.Site, email string, logf func(string)) error {
		if s.CertChallengeType == "dns-01" || s.CertIssuer == "letsencrypt_dns01" {
			provider, err := m.resolveDNSProvider(ctx, s.CertDNSCredentialID)
			if err != nil {
				return err
			}
			return m.IssueDNS01(ctx, s, email, provider, s.CertDNSCredentialID, DNS01Options{}, logf)
		}
		return m.Issue(ctx, s, email, logf)
	})
}

func renewalEligible(s *store.Site, now time.Time) bool {
	isACME := s.CertIssuer == "letsencrypt" || s.CertIssuer == "letsencrypt_http01" || s.CertIssuer == "letsencrypt_dns01"
	return isACME && s.CertAutoRenew && time.Unix(s.CertNotAfter, 0).Sub(now) <= RenewBefore
}

// Keep the production selection path testable without contacting an Agent or CA.
func (m *Manager) renewDue(ctx context.Context, now func() time.Time, reachable func(string) bool,
	issue func(context.Context, *store.Site, string, func(string)) error) {
	sites, err := m.store.ListSites(ctx, "")
	if err != nil {
		return
	}
	email := m.ACMEEmail(ctx)
	for _, queued := range sites {
		if !renewalEligible(queued, now()) {
			continue
		}
		if !reachable(queued.ServerID) {
			continue // offline: try next round
		}
		// Earlier renewals can keep this entry queued for minutes. Re-read the
		// current site before dispatch; a stale list entry is only a candidate.
		s, err := m.store.GetSite(ctx, queued.ID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			m.log.Warn("certificate renewal skipped: current site state unavailable", "site_id", queued.ID)
			continue
		}
		if s.ServerID != queued.ServerID || !renewalEligible(s, now()) {
			continue
		}
		m.log.Info("renewing certificate", "site", s.Name, "expires", time.Unix(s.CertNotAfter, 0))
		rctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		err = issue(rctx, s, email, func(string) {})
		cancel()
		if err != nil {
			m.log.Error("certificate renewal failed", "site", s.Name, "err", err)
		}
	}
}

// RenewLoop runs RenewDue shortly after start and then every 6 hours.
func (m *Manager) RenewLoop(ctx context.Context) {
	renewLoop(ctx, func(rctx context.Context) {
		m.renewDrainer.RunTick(func() {
			m.RenewDue(rctx)
		})
	})
}

// PauseAndDrain pauses ACME renewal ticks and waits for any in-flight renewal to finish.
func (m *Manager) PauseAndDrain(ctx context.Context) error {
	if m == nil {
		return nil
	}
	return m.renewDrainer.PauseAndDrain(ctx)
}

// Resume resumes ACME renewal ticks after a maintenance barrier is lifted.
func (m *Manager) Resume() {
	if m == nil {
		return
	}
	m.renewDrainer.Resume()
}

func renewLoop(ctx context.Context, run func(context.Context)) {
	t := time.NewTimer(2 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			run(ctx)
			t.Reset(6 * time.Hour)
		}
	}
}
