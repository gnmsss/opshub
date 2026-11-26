package api

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"opshub/internal/server/store"
)

// Run a separate database write after the real handler resolves the site
// but before it reads this authenticated request's renewal value.
type siteRenewalInterleave struct {
	io.Reader
	beforeRead func()
}

func (r *siteRenewalInterleave) Read(p []byte) (int, error) {
	if r.beforeRead != nil {
		hook := r.beforeRead
		r.beforeRead = nil
		hook()
	}
	return r.Reader.Read(p)
}

func TestCertificateAutoRenewPreservesConcurrentSiteChanges(t *testing.T) {
	ctx := t.Context()
	a, user := auditFixture(t)
	session, err := a.store.CreateSession(ctx, user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := a.store.CreateEnrollToken(ctx, user.ID, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	server, _, err := a.store.RegisterServer(ctx, token, store.HostInfo{Hostname: "renewal-fixture"})
	if err != nil {
		t.Fatal(err)
	}
	site := &store.Site{
		ServerID: server.ID, Name: "old.example.test", Domains: []string{"old.example.test"}, Type: "static",
		Config:     store.SiteConfig{Root: "/fixture-before"},
		CertIssuer: "letsencrypt", CertPEM: "fixture-old-certificate", KeyPEM: "fixture-old-key",
		CertDomains: []string{"old.example.test"}, CertNotAfter: 1_800_000_000, CertAutoRenew: true,
	}
	if err := a.store.SaveSite(ctx, site); err != nil {
		t.Fatal(err)
	}
	readSite := func() *store.Site {
		t.Helper()
		row, err := a.store.GetSite(ctx, site.ID)
		if err != nil {
			t.Fatal(err)
		}
		return row
	}
	handler := a.Handler()
	patch := func(auth string, autoRenew bool, beforeRead func()) *httptest.ResponseRecorder {
		t.Helper()
		body := &siteRenewalInterleave{Reader: strings.NewReader(fmt.Sprintf(`{"auto_renew":%t}`, autoRenew)), beforeRead: beforeRead}
		req := httptest.NewRequest(http.MethodPatch, fmt.Sprintf("/api/sites/%d/cert", site.ID), body)
		req.Header.Set("Content-Type", "application/json")
		if auth != "" {
			req.AddCookie(&http.Cookie{Name: sessionCookie, Value: auth})
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}

	if w := patch("", false, func() { t.Fatal("unauthenticated request read a mutation body") }); w.Code != http.StatusUnauthorized || !readSite().CertAutoRenew {
		t.Fatal("authentication or renewal state changed")
	}
	if w := patch(session, false, func() {
		pending := readSite()
		pending.Name = "new.example.test"
		pending.Domains = []string{"new.example.test", "also.example.test"}
		pending.Type = "proxy"
		pending.Config = store.SiteConfig{Upstream: "http://127.0.0.1:18888", HSTS: true}
		pending.CertIssuer = "custom"
		pending.CertPEM, pending.KeyPEM = "fixture-new-certificate", "fixture-new-key"
		pending.CertDomains, pending.CertNotAfter = []string{"new.example.test"}, 1_900_000_000
		pending.CertError = "fixture exception record"
		if err := a.store.SaveSite(ctx, pending); err != nil {
			t.Fatal(err)
		}
		site = pending
	}); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"ok":true}` {
		t.Fatalf("renewal patch not confirmed: status=%d", w.Code)
	}
	after := readSite()
	want := *site
	want.CertAutoRenew, want.UpdatedAt = false, after.UpdatedAt
	if !reflect.DeepEqual(*after, want) {
		t.Fatal("renewal PATCH reverted newer certificate or site fields")
	}
	if w := patch(session, false, nil); w.Code != http.StatusOK || !reflect.DeepEqual(readSite(), after) {
		t.Fatal("same-value PATCH was not a no-op")
	}

	// The reverse interleaving: the flag is re-enabled before an older
	// site/certificate snapshot is written. The snapshot cannot undo it.
	older := readSite()
	if w := patch(session, true, nil); w.Code != http.StatusOK {
		t.Fatalf("re-enable failed: status=%d", w.Code)
	}
	older.CertNotAfter++
	if err := a.store.SaveSite(ctx, older); err != nil {
		t.Fatal(err)
	}
	if row := readSite(); !row.CertAutoRenew || row.CertNotAfter != older.CertNotAfter {
		t.Fatal("later site/certificate save reverted the renewal setting or was not saved")
	}

	if w := patch(session, false, func() {
		if err := a.store.DeleteSite(ctx, site.ID); err != nil {
			t.Fatal(err)
		}
	}); w.Code != http.StatusNotFound {
		t.Fatalf("concurrent deletion falsely reported a save: status=%d", w.Code)
	}
	if w := patch(session, true, func() { t.Fatal("request read body for deleted site") }); w.Code != http.StatusNotFound {
		t.Fatalf("deleted site did not stay missing: status=%d", w.Code)
	}
	if _, err := a.store.GetSite(ctx, site.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("PATCH recreated a deleted site")
	}
}
