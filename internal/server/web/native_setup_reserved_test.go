package web

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestNativeAdmissionBeforeAnyMutation(t *testing.T) {
	st, m, e := setupFixture(t)
	f := &setupAgent{t: t, st: st, id: e.ServerID, conf: "include /etc/nginx/conf.d/*.conf;"}
	calls := 0
	err := m.setupEnvWithAdmission(context.Background(), e, f, func(string) {}, func() error { calls++; return errors.New("SYNTHETIC_ADMISSION_FAILURE") })
	var d *NativeSetupDiagnostic
	if !errors.As(err, &d) || d.Outcome != "not_started" || calls != 1 {
		t.Fatal(err, calls)
	}
	for _, c := range f.calls {
		if strings.HasPrefix(c, "write ") || strings.HasPrefix(c, "mkdir ") || strings.Contains(c, "reload") {
			t.Fatal("mutation before durable admission", f.calls)
		}
	}
}

func TestNativeReservedFakeLifecycle(t *testing.T) {
	st, m, e := setupFixture(t)
	e.BaseDir = "/opt/opshub"
	ctx := context.Background()
	u, err := st.CreateUser(ctx, "reserved-fixture", "synthetic")
	if err != nil {
		t.Fatal(err)
	}
	session, err := st.CreateSession(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pa, err := st.StartAuditEntry(ctx, u, "POST /api/servers/{id}/web/native-setup/prepare", e.ServerID)
	if err != nil {
		t.Fatal(err)
	}
	row, token, err := st.PrepareNativeSetup(ctx, u.ID, session, pa, e.ServerID, NativeSetupConfigHash(e), e.HTTPPort, e.HTTPSPort, "/opt/opshub")
	if err != nil {
		t.Fatal(err)
	}
	if err = st.FinishAuditEntry(ctx, pa, 200); err != nil {
		t.Fatal(err)
	}
	ea, err := st.StartAuditEntry(ctx, u, "POST /api/servers/{id}/web/env", e.ServerID)
	if err != nil {
		t.Fatal(err)
	}
	row, err = st.ClaimNativeSetup(ctx, u.ID, session, ea, e.ServerID, NativeSetupConfigHash(e), row.ID, token)
	if err != nil {
		t.Fatal(err)
	}
	f := &setupAgent{t: t, st: st, id: e.ServerID, conf: "include /etc/nginx/conf.d/*.conf;"}
	err = m.setupEnvWithAdmission(ctx, e, f, func(string) {}, func() error { return st.MarkNativeSetupDispatch(ctx, row.ID, u.ID, session, ea) })
	if err != nil {
		t.Fatal(err)
	}
	if err = st.FinishNativeSetup(ctx, row.ID, "completed", "{}"); err != nil {
		t.Fatal(err)
	}
	if _, ready, _, err := st.StatusNativeSetup(ctx, e.ServerID); err != nil || ready {
		t.Fatal("unconfirmed audit released")
	}
	if err = st.FinishAuditEntry(ctx, ea, 200); err != nil {
		t.Fatal(err)
	}
	if _, ready, _, err := st.StatusNativeSetup(ctx, e.ServerID); err != nil || !ready {
		t.Fatal("confirmed success not fresh-eligible")
	}
}

func TestNativeReservedRevokedBeforeControl(t *testing.T) {
	st, m, e := setupFixture(t)
	e.BaseDir = "/opt/opshub"
	ctx := context.Background()
	u, err := st.CreateUser(ctx, "revoked-fixture", "synthetic")
	if err != nil {
		t.Fatal(err)
	}
	session, err := st.CreateSession(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pa, err := st.StartAuditEntry(ctx, u, "POST /api/servers/{id}/web/native-setup/prepare", e.ServerID)
	if err != nil {
		t.Fatal(err)
	}
	row, token, err := st.PrepareNativeSetup(ctx, u.ID, session, pa, e.ServerID, NativeSetupConfigHash(e), e.HTTPPort, e.HTTPSPort, e.BaseDir)
	if err != nil {
		t.Fatal(err)
	}
	if err = st.FinishAuditEntry(ctx, pa, 200); err != nil {
		t.Fatal(err)
	}
	ea, err := st.StartAuditEntry(ctx, u, "POST /api/servers/{id}/web/env", e.ServerID)
	if err != nil {
		t.Fatal(err)
	}
	row, err = st.ClaimNativeSetup(ctx, u.ID, session, ea, e.ServerID, NativeSetupConfigHash(e), row.ID, token)
	if err != nil {
		t.Fatal(err)
	}
	if err = st.DeleteSession(ctx, session); err != nil {
		t.Fatal(err)
	}
	// A Control access would panic: revocation must reject before reaching Hub.
	m.hub = nil
	err = m.SetupNativeReserved(ctx, e, row.ID, u.ID, session, ea, func(string) { t.Fatal("unexpected remote log") })
	var d *NativeSetupDiagnostic
	if !errors.As(err, &d) || d.Stage != "control" || d.Outcome != "not_started" {
		t.Fatal(err)
	}
	current, err := st.GetLatestNativeSetup(ctx, e.ServerID)
	if err != nil || current.Status != "reserved" {
		t.Fatal(current, err)
	}
}
