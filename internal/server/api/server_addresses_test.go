package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

func TestServerAddressHTTPContract(t *testing.T) {
	a, user := auditFixture(t)
	ctx := t.Context()
	const modern = "0123456789abcdef"
	const legacy = "abcdef0123456789"
	if _, err := a.store.PlatformDB().ExecContext(ctx, `INSERT INTO servers(id,name,secret_hash,created_at,mode,host_json,lan_ip,public_ip,public_ip_source)
		VALUES (?, 'modern', 'unused', 1, 'agent', '{"capabilities":["ip_discovery_v1"],"ip_addrs":["172.24.46.14"]}', '172.24.46.14', '93.184.216.34', 'imds'),
		       (?, 'legacy', 'unused', 1, 'agent', '{"ip_addrs":["10.0.0.2"]}', '', '', '')`, modern, legacy); err != nil {
		t.Fatal(err)
	}
	token, err := a.store.CreateSession(ctx, user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	handler := a.Handler()
	for _, query := range []string{"93.184.216", "172.24.46"} {
		resp := doWave2Req(t, handler, token, "GET", "/api/servers?q="+query, nil)
		var rows []map[string]any
		if err := json.Unmarshal(resp.Body.Bytes(), &rows); err != nil || resp.Code != http.StatusOK || len(rows) != 1 ||
			rows[0]["public_ip"] != "93.184.216.34" || rows[0]["lan_ip"] != "172.24.46.14" || rows[0]["public_ip_source"] != "imds" {
			t.Fatalf("list query %s status=%d body=%s unmarshal=%v", query, resp.Code, resp.Body.String(), err)
		}
	}
	for _, fixture := range []struct{ id, lan, public, source string }{
		{modern, "172.24.46.14", "93.184.216.34", "imds"}, {legacy, "10.0.0.2", "", ""},
	} {
		resp := doWave2Req(t, handler, token, "GET", "/api/servers/"+fixture.id, nil)
		var row map[string]any
		if err := json.Unmarshal(resp.Body.Bytes(), &row); err != nil || resp.Code != http.StatusOK ||
			row["public_ip"] != fixture.public || row["lan_ip"] != fixture.lan || row["public_ip_source"] != fixture.source {
			t.Fatalf("detail %s status=%d body=%s unmarshal=%v", fixture.id, resp.Code, resp.Body.String(), err)
		}
	}
}
