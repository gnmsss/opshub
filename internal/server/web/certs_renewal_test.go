package web

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"log/slog"
	"math/big"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"opshub/internal/server/store"
)

func TestManagedSiteRenewalFixedClock(t *testing.T) {
	ctx := t.Context()
	st, m, env := setupFixture(t)
	const email = "synthetic-contact@example.invalid"
	if err := st.SetSetting(ctx, settingACMEEmail, email); err != nil {
		t.Fatal(err)
	}
	user, err := st.CreateUser(ctx, "offline-renewal-fixture", "not-an-account")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := st.CreateEnrollToken(ctx, user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	offline, _, err := st.RegisterServer(ctx, token, store.HostInfo{Hostname: "offline-renewal-fixture"})
	if err != nil {
		t.Fatal(err)
	}
	// A single reference instant for stored certificates of differing
	// lengths; these are generated locally, never trusted or installed.
	now := time.Date(2032, 1, 20, 12, 0, 0, 0, time.UTC)
	const fixedWindow = 30 * 24 * time.Hour
	type scenario struct {
		id           string
		lifetime     int
		left         time.Duration
		issuer       string
		auto, online bool
		wantIssue    bool
	}
	var cases []scenario
	for _, d := range []int{90, 64, 45} {
		for _, w := range []struct {
			name string
			left time.Duration
			want bool
		}{
			{"before-window", fixedWindow + time.Second, false},
			{"boundary", fixedWindow, true},
			{"within-window", fixedWindow - time.Second, true},
			{"expired", -time.Second, true},
		} {
			cases = append(cases, scenario{fmt.Sprintf("leaf-%d-%s", d, w.name), d, w.left, "letsencrypt", true, true, w.want})
		}
	}
	cases = append(cases,
		scenario{"auto-renew-disabled", 45, time.Hour, "letsencrypt", false, true, false},
		scenario{"custom-certificate", 64, time.Hour, "custom", true, true, false},
		scenario{"no-issuer", 64, time.Hour, "", true, true, false},
		scenario{"offline-in-window", 45, time.Hour, "letsencrypt", true, false, false},
	)

	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	stored := make(map[string]store.Site)
	for i, c := range cases {
		expires := now.Add(c.left)
		domain := c.id + ".example.invalid"
		sample := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), NotBefore: expires.Add(-time.Duration(c.lifetime) * 24 * time.Hour),
			NotAfter: expires, DNSNames: []string{domain}}
		der, err := x509.CreateCertificate(rand.Reader, sample, sample, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil || leaf.NotAfter.Sub(leaf.NotBefore) != time.Duration(c.lifetime)*24*time.Hour {
			t.Fatal("invalid synthetic certificate metadata")
		}
		site := store.Site{ServerID: env.ServerID, Name: c.id, Type: "static", Domains: []string{domain},
			CertIssuer: c.issuer, CertAutoRenew: c.auto, CertNotAfter: leaf.NotAfter.Unix()}
		if !c.online {
			site.ServerID = offline.ID
		}
		if err := st.SaveSite(ctx, &site); err != nil {
			t.Fatal(err)
		}
		stored[c.id] = site
	}

	checks, attempts := map[string]int{}, map[string]int{}
	m.renewDue(ctx, func() time.Time { return now }, func(serverID string) bool {
		checks[serverID]++
		return serverID == env.ServerID
	}, func(callCtx context.Context, site *store.Site, gotEmail string, _ func(string)) error {
		want, ok := stored[site.Name]
		deadline, bounded := callCtx.Deadline()
		if !ok || site.ID != want.ID || site.ServerID != want.ServerID || gotEmail != email ||
			!bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 5*time.Minute {
			t.Fatal("wrong record, contact or unbounded renewal callback")
		}
		attempts[site.Name]++
		return fmt.Errorf("synthetic failure without any CA, Nginx or Agent call")
	})
	if len(checks) != 2 || checks[env.ServerID] != 9 || checks[offline.ID] != 1 {
		t.Fatalf("unexpected online gate calls: %v", checks)
	}
	for _, c := range cases {
		want := 0
		if c.wantIssue {
			want = 1
		}
		if attempts[c.id] != want {
			t.Errorf("%s: got %d renewal attempts, want %d", c.id, attempts[c.id], want)
		}
		before := stored[c.id]
		after, err := st.GetSite(ctx, before.ID)
		if err != nil || after.CertNotAfter != before.CertNotAfter || after.CertIssuer != before.CertIssuer ||
			after.CertAutoRenew != before.CertAutoRenew || after.CertError != before.CertError {
			t.Fatal("selection advertised deployment or changed certificate metadata")
		}
	}
}

func TestManagedSiteRenewalRechecksQueuedState(t *testing.T) {
	ctx := t.Context()
	st, m, env := setupFixture(t)
	now := time.Date(2032, 1, 20, 12, 0, 0, 0, time.UTC)
	order := []string{"00-first", "01-disabled", "02-refreshed-leaf", "03-deleted", "04-custom", "05-edited-domains", "06-unaffected"}
	queued := make(map[string]*store.Site, len(order))
	for _, name := range order {
		s := &store.Site{ServerID: env.ServerID, Name: name, Type: "static", Domains: []string{name + ".example.invalid"},
			CertIssuer: "letsencrypt", CertAutoRenew: true, CertNotAfter: now.Add(time.Hour).Unix()}
		if err := st.SaveSite(ctx, s); err != nil {
			t.Fatal(err)
		}
		queued[name] = s
	}
	edit := func(name string, change func(*store.Site)) {
		t.Helper()
		id := queued[name].ID
		s, err := st.GetSite(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		change(s)
		if err := st.SaveSite(ctx, s); err != nil {
			t.Fatal(err)
		}
	}

	var attempted []string
	m.renewDue(ctx, func() time.Time { return now }, func(serverID string) bool {
		return serverID == env.ServerID
	}, func(_ context.Context, s *store.Site, _ string, _ func(string)) error {
		attempted = append(attempted, s.Name)
		switch s.Name {
		case "00-first":
			// Simulate ordinary operator actions/another successful renewal
			// while the first candidate is still blocking this pass.
			if err := st.SetSiteCertAutoRenew(ctx, queued["01-disabled"].ID, false); err != nil {
				t.Fatal(err)
			}
			edit("02-refreshed-leaf", func(row *store.Site) { row.CertNotAfter = now.Add(RenewBefore + time.Second).Unix() })
			if err := st.DeleteSite(ctx, queued["03-deleted"].ID); err != nil {
				t.Fatal(err)
			}
			edit("04-custom", func(row *store.Site) { row.CertIssuer = "custom" })
			edit("05-edited-domains", func(row *store.Site) { row.Domains = []string{"updated.example.invalid"} })
		case "05-edited-domains":
			if s.ID != queued[s.Name].ID || !slices.Equal(s.Domains, []string{"updated.example.invalid"}) {
				t.Error("issuance received a stale domain or wrong site identity")
			}
		}
		return nil // simulated dispatch only, never contacts an Agent or CA
	})
	if want := []string{"00-first", "05-edited-domains", "06-unaffected"}; !slices.Equal(attempted, want) {
		t.Fatalf("wrong attempt order or ineligible dispatch: got %v, want %v", attempted, want)
	}
}

func TestManagedSiteRenewalSkipsUnreadableCurrentState(t *testing.T) {
	ctx := t.Context()
	st, m, env := setupFixture(t)
	now := time.Date(2032, 1, 20, 12, 0, 0, 0, time.UTC)
	s := &store.Site{ServerID: env.ServerID, Name: "unreadable", Type: "static", Domains: []string{"unreadable.example.invalid"},
		CertIssuer: "letsencrypt", CertAutoRenew: true, CertNotAfter: now.Add(time.Hour).Unix()}
	if err := st.SaveSite(ctx, s); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	m.log = slog.New(slog.NewTextHandler(&logs, nil))
	checked := false
	m.renewDue(ctx, func() time.Time { return now }, func(_ string) bool {
		checked = true
		// The queue read succeeded, but the subsequent authoritative
		// read cannot complete. This only closes the owned test DB.
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		return true
	}, func(context.Context, *store.Site, string, func(string)) error {
		t.Fatal("scheduled issuance with unknown current eligibility")
		return nil
	})
	if !checked || !strings.Contains(logs.String(), "certificate renewal skipped: current site state unavailable") {
		t.Fatal("expected the unreadable state to skip rather than claim a renewal")
	}
}

func TestManagedSiteRenewalLoopCadence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		start := time.Now()
		var mu sync.Mutex
		var passes []time.Duration
		snapshot := func() []time.Duration {
			mu.Lock()
			defer mu.Unlock()
			return append([]time.Duration(nil), passes...)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			renewLoop(ctx, func(context.Context) {
				mu.Lock()
				passes = append(passes, time.Since(start))
				mu.Unlock()
				// The next timer starts after the pass completes.
				time.Sleep(3 * time.Minute)
			})
		}()
		synctest.Wait()
		time.Sleep(2*time.Minute - time.Second)
		synctest.Wait()
		if len(snapshot()) != 0 {
			t.Fatal("first pass fired before the startup delay")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if got := snapshot(); len(got) != 1 || got[0] != 2*time.Minute {
			t.Fatalf("wrong first pass: %v", got)
		}
		time.Sleep(3*time.Minute + 6*time.Hour - time.Second)
		synctest.Wait()
		if len(snapshot()) != 1 {
			t.Fatal("reset did not wait six hours after finishing the pass")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if got := snapshot(); len(got) != 2 || got[1] != 5*time.Minute+6*time.Hour {
			t.Fatalf("wrong second pass: %v", got)
		}
		cancel()
		<-done
	})
}
