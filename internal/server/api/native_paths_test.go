package api

import (
	"encoding/json"
	"opshub/internal/server/store"
	"testing"
)

func TestNativePathsRejectedBeforePreparationOrExecution(t *testing.T) {
	a, session, id := nativeAttemptAPIFixture(t)
	for _, key := range []string{"nginx_bin", "nginx_conf_dir"} {
		for _, value := range []string{"nginx", "/etc/../tmp", "/x\ny", "/x;id", "/x$(id)", "/x y", "/x|y", "/x`id`"} {
			body := map[string]any{"mode": "native", "base_dir": "/opt/opshub", "http_port": 80, "https_port": 443, key: value}
			data, _ := json.Marshal(body)
			for _, route := range []string{"/web/native-setup/prepare", "/web/env"} {
				w := nativeAttemptRequest(a, session, "POST", "/api/servers/"+id+route, string(data))
				if w.Code != 400 {
					t.Fatal(route, key, value, w.Code, w.Body.String())
				}
			}
		}
	}
	if _, err := a.store.GetLatestNativeSetup(t.Context(), id); err != store.ErrNotFound {
		t.Fatal("invalid paths created attempt", err)
	}
}
func TestNativePreparedPathsAreFrozenAndBoundToClaim(t *testing.T) {
	a, session, id := nativeAttemptAPIFixture(t)
	c := map[string]any{"mode": "native", "base_dir": "/opt/opshub", "http_port": 80, "https_port": 443, "nginx_bin": "/www/server/nginx/sbin/nginx", "nginx_conf_dir": "/www/server/panel/vhost/nginx"}
	data, _ := json.Marshal(c)
	w := nativeAttemptRequest(a, session, "POST", "/api/servers/"+id+"/web/native-setup/prepare", string(data))
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var p map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	config := p["config"].(map[string]any)
	for _, key := range []string{"nginx_bin", "nginx_conf_dir"} {
		if config[key] != c[key] {
			t.Fatal("lost custom path", p)
		}
	}
	c["attempt_id"] = p["attempt_id"]
	c["token"] = p["token"]
	c["confirmation"] = "confirm-native-setup-v1"
	for _, key := range []string{"nginx_bin", "nginx_conf_dir"} {
		orig := c[key]
		c[key] = "/tampered/path"
		data, _ = json.Marshal(c)
		w = nativeAttemptRequest(a, session, "POST", "/api/servers/"+id+"/web/env", string(data))
		if w.Code < 400 {
			t.Fatal("tampered path accepted", w.Code, w.Body.String())
		}
		c[key] = orig
	}
	data, _ = json.Marshal(c)
	w = nativeAttemptRequest(a, session, "POST", "/api/servers/"+id+"/web/env", string(data))
	if w.Code != 200 {
		t.Fatal("matching prepared paths rejected", w.Code, w.Body.String())
	}
}
