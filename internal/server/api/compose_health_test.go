package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/docker"
	"opshub/internal/server/store"
)

type fixtureHealthAgent struct {
	agentv1.AgentControlServiceClient
	read      func(context.Context, *agentv1.DockerRequest) ([]*agentv1.DockerResponse, error)
	recvCount int
}

type fixtureHealthStream struct {
	agentv1.AgentControlService_DockerClient
	msgs      []*agentv1.DockerResponse
	recvCount *int
}

func (f *fixtureHealthStream) Recv() (*agentv1.DockerResponse, error) {
	*f.recvCount++
	if len(f.msgs) == 0 {
		return nil, io.EOF
	}
	m := f.msgs[0]
	f.msgs = f.msgs[1:]
	return m, nil
}

func (f *fixtureHealthAgent) Docker(ctx context.Context, r *agentv1.DockerRequest, _ ...grpc.CallOption) (agentv1.AgentControlService_DockerClient, error) {
	msgs, err := f.read(ctx, r)
	if err != nil {
		return nil, err
	}
	return &fixtureHealthStream{msgs: msgs, recvCount: &f.recvCount}, nil
}

func healthResponse(v any) []*agentv1.DockerResponse {
	b, _ := json.Marshal(v)
	return []*agentv1.DockerResponse{{Status: 200, ContentType: "application/json", Data: b}}
}

func TestComposeHealthPolicyCanonical(t *testing.T) {
	for _, raw := range []string{"", "8@0123456789abcdef/proj_1"} {
		_, err := ParseComposeHealthPolicy(raw)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, raw := range []string{"0@0123456789abcdef/p", "+8@0123456789abcdef/p", "08@0123456789abcdef/p",
		"8@0123456789abcdeF/p", "8@0123456789abcdef/p/x", "8@0123456789abcdef/p\n", "8@0123456789abcdef/", "all", "8@0123456789abcdef/*"} {
		if _, err := ParseComposeHealthPolicy(raw); err == nil {
			t.Fatal("noncanonical policy accepted")
		}
	}
}

func TestComposeHealthHTTPScopesAndProjectsOneLiveAgent(t *testing.T) {
	const server = "0123456789abcdef"
	const project = "sample"
	const fakeSecret = "do-not-echo-fixture"
	db, err := store.Open(filepath.Join(t.TempDir(), "isolated.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	session := func(name string) (*store.User, string) {
		t.Helper()
		u, err := db.CreateUser(t.Context(), name, "synthetic")
		if err != nil {
			t.Fatal(err)
		}
		token, err := db.CreateSession(t.Context(), u.ID, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return u, token
	}
	u, token := session("op")
	_, other := session("other")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	calls, gets := 0, 0
	life, replace := context.WithCancel(t.Context())
	defer replace()
	f := &fixtureHealthAgent{}
	resolve := func(ctx context.Context, id string) (agentv1.AgentControlServiceClient, context.Context, error) {
		gets++
		if id != server || ctx.Err() != nil {
			t.Fatal("unexpected Agent lookup")
		}
		return f, life, nil
	}
	makeMux := func(policy ComposeHealthPolicy) *http.ServeMux {
		a := New(Config{ComposeHealth: policy}, db, nil, nil, nil, nil, log)
		m := http.NewServeMux()
		a.registerComposeHealth(m, resolve)
		return m
	}
	policy := ComposeHealthPolicy{u.ID, server, project}
	m := makeMux(policy)
	base := "/api/servers/" + server + "/docker/compose-health/" + project
	send := func(m http.Handler, method, path, auth, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
		if auth != "" {
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: auth})
		}
		w := httptest.NewRecorder()
		m.ServeHTTP(w, r)
		if strings.Contains(w.Body.String(), fakeSecret) {
			t.Fatal("raw diagnostic escaped")
		}
		return w
	}
	for _, test := range []struct {
		handler                  http.Handler
		method, path, auth, body string
		code                     int
	}{
		{makeMux(ComposeHealthPolicy{}), "GET", base, token, "", 404},
		{m, "GET", base, "", "", 401},
		{m, "GET", base, other, "", 404},
		{m, "GET", strings.Replace(base, server, "1111111111111111", 1), token, "", 404},
		{m, "GET", base + "2", token, "", 404},
		{m, "GET", base + "?project=other", token, "", 400},
		{m, "GET", base, token, "not allowed", 400},
		{m, "HEAD", base, token, "", 405},
		{m, "POST", base, token, "", 405},
	} {
		if w := send(test.handler, test.method, test.path, test.auth, test.body); w.Code != test.code {
			t.Fatalf("status got %d want %d", w.Code, test.code)
		}
	}
	if gets != 0 || calls != 0 {
		t.Fatal("invalid requests reached Agent")
	}

	const projectLabel = "com.docker.compose.project"
	labels := func(p string) map[string]string {
		return map[string]string{
			projectLabel: p, "com.docker.compose.service": "web", "com.docker.compose.project.config_files": "/approved/compose.yaml",
			"com.docker.compose.project.working_dir": "/approved", "com.docker.compose.config-hash": strings.Repeat("1", 64),
		}
	}
	key := func(x string) string { return strings.Repeat(x, 64) }
	list := func(ids ...string) []map[string]any {
		result := []map[string]any{}
		for _, id := range ids {
			result = append(result, map[string]any{"Id": id, "Labels": labels(project), "Status": "Up (healthy) " + fakeSecret})
		}
		return result
	}
	read := func(id string, ls map[string]string, state any) any {
		return map[string]any{"Id": id, "Config": map[string]any{"Labels": ls, "Env": []string{fakeSecret}},
			"State": state, "HostConfig": map[string]any{"SecretPath": fakeSecret}}
	}
	running := func(health string) any {
		return map[string]any{"Status": "running", "Running": true, "Health": map[string]any{"Status": health, "Log": []string{fakeSecret}}}
	}
	checkReq := func(r *agentv1.DockerRequest) {
		t.Helper()
		calls++
		if r.Method != http.MethodGet || len(r.Body) != 0 || r.ContentType != "" {
			t.Fatal("unexpected Agent request")
		}
	}
	f.read = func(_ context.Context, r *agentv1.DockerRequest) ([]*agentv1.DockerResponse, error) {
		checkReq(r)
		if strings.HasPrefix(r.Path, "/containers/json?") {
			p, err := url.Parse(r.Path)
			if err != nil || p.Query().Get("all") != "1" || p.Query().Get("filters") != "{\"label\":[\"com.docker.compose.project=sample\"]}" {
				t.Fatal("unexpected list filter")
			}
			rows := list(key("a"), key("b"), key("c"), key("d"), key("e"), key("e"))
			rows = append(rows, map[string]any{"Id": key("f"), "Labels": labels("sibling")})
			return healthResponse(rows), nil
		}
		switch r.Path {
		case "/containers/" + key("a") + "/json":
			return healthResponse(read(key("a"), labels(project), running("healthy"))), nil
		case "/containers/" + key("b") + "/json":
			different := labels(project)
			different["com.docker.compose.project.config_files"] = "/other/compose.yaml"
			return healthResponse(read(key("b"), different, running("healthy"))), nil
		case "/containers/" + key("c") + "/json":
			return healthResponse(read(key("c"), labels(project), map[string]any{"Status": "running", "Running": true})), nil
		case "/containers/" + key("d") + "/json":
			return healthResponse(read(key("d"), labels(project), running("unhealthy"))), nil
		default:
			t.Fatal("excluded/foreign container was inspected")
		}
		return nil, errors.New("unexpected mock read")
	}
	w := send(m, "GET", base, token, "")
	var got docker.ComposeHealthObservation
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal("missing sanitized projection")
	}
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || got != (docker.ComposeHealthObservation{Observed: 2, Healthy: 1, Unhealthy: 1, Unknown: 1, Excluded: 4}) || calls != 5 || gets != 1 {
		t.Fatalf("unexpected scoped sampling: status=%d, counts=%+v, calls=%d lookups=%d", w.Code, got, calls, gets)
	}
	if strings.Contains(w.Body.String(), "approved") || strings.Contains(w.Body.String(), project) || strings.Contains(w.Body.String(), key("a")) {
		t.Fatal("identity data escaped")
	}

	f.read = func(_ context.Context, r *agentv1.DockerRequest) ([]*agentv1.DockerResponse, error) {
		checkReq(r)
		return []*agentv1.DockerResponse{{Status: 502, ContentType: "application/json", Data: []byte(fakeSecret)}, {Data: []byte(fakeSecret)}}, nil
	}
	before := f.recvCount
	if w := send(m, "GET", base, token, ""); w.Code != 503 || f.recvCount != before+1 {
		t.Fatal("error body was drained or exposed")
	}

	for _, fixture := range []struct {
		frameSize, frames int
		duplicateHeaders  bool
	}{
		{(64 << 10) + 1, 1, false}, {64 << 10, 9, false}, {1, 130, false}, {1, 2, true},
	} {
		f.read = func(_ context.Context, r *agentv1.DockerRequest) ([]*agentv1.DockerResponse, error) {
			checkReq(r)
			msg := make([]*agentv1.DockerResponse, fixture.frames)
			for i := range msg {
				msg[i] = &agentv1.DockerResponse{Data: []byte(strings.Repeat("x", fixture.frameSize))}
			}
			msg[0].Status, msg[0].ContentType = http.StatusOK, "application/json"
			if fixture.duplicateHeaders {
				msg[1].Status = http.StatusOK
			}
			return msg, nil
		}
		before = calls
		if w := send(m, "GET", base, token, ""); w.Code != 503 || calls != before+1 {
			t.Fatal("invalid wire limits triggered an inspect or exposed a list")
		}
	}

	f.read = func(_ context.Context, r *agentv1.DockerRequest) ([]*agentv1.DockerResponse, error) {
		checkReq(r)
		if !strings.HasPrefix(r.Path, "/containers/json?") {
			t.Fatal("ambiguous same-name project reached inspect")
		}
		second := labels(project)
		second["com.docker.compose.project.working_dir"] = "/other"
		second["com.docker.compose.project.config_files"] = "/other/compose.yaml"
		return healthResponse(append(list(key("a")), map[string]any{"Id": key("b"), "Labels": second})), nil
	}
	before = calls
	if w := send(m, "GET", base, token, ""); w.Code != 503 || calls != before+1 {
		t.Fatal("colliding same-name projects were aggregated")
	}

	many := make([]string, 15)
	for i := range many {
		many[i] = fmt.Sprintf("%064x", i+1)
	}
	f.read = func(_ context.Context, r *agentv1.DockerRequest) ([]*agentv1.DockerResponse, error) {
		checkReq(r)
		if strings.HasPrefix(r.Path, "/containers/json?") {
			return healthResponse(list(many...)), nil
		}
		id := strings.TrimSuffix(strings.TrimPrefix(r.Path, "/containers/"), "/json")
		switch id {
		case many[0]:
			return healthResponse(read(id, labels(project), running("starting"))), nil
		case many[1]:
			return healthResponse(read(id, labels(project), map[string]any{"Status": "exited", "Running": false})), nil
		case many[2]:
			return healthResponse(read(many[3], labels(project), running("healthy"))), nil
		case many[3]:
			drift := labels(project)
			drift["com.docker.compose.service"] = "different"
			return healthResponse(read(id, drift, running("healthy"))), nil
		case many[4]:
			drift := labels(project)
			drift["com.docker.compose.config-hash"] = strings.Repeat("2", 64)
			return healthResponse(read(id, drift, running("healthy"))), nil
		default:
			return healthResponse(read(id, labels(project), running("none"))), nil
		}
	}
	before = calls
	w = send(m, "GET", base, token, "")
	got = docker.ComposeHealthObservation{}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 || calls != before+13 ||
		got != (docker.ComposeHealthObservation{Observed: 2, Starting: 1, NotRunning: 1, Unknown: 7, Excluded: 6}) {
		t.Fatal("bounds or structured health/identity projection did not hold")
	}

	f.read = func(_ context.Context, r *agentv1.DockerRequest) ([]*agentv1.DockerResponse, error) {
		checkReq(r)
		replace()
		return healthResponse(list(key("a"))), nil
	}
	before = calls
	if w := send(m, "GET", base, token, ""); w.Code != 503 || calls != before+1 {
		t.Fatal("Agent replacement allowed subsequent Inspect or released stale result")
	}

	life, replace = context.WithCancel(t.Context())
	defer replace()

	f.read = func(_ context.Context, r *agentv1.DockerRequest) ([]*agentv1.DockerResponse, error) {
		checkReq(r)
		if strings.HasPrefix(r.Path, "/containers/json?") {
			return healthResponse(list(key("a"), key("b"), key("c"), key("d"), key("e"), key("f"), key("0"), key("1"))), nil
		}
		id := strings.TrimSuffix(strings.TrimPrefix(r.Path, "/containers/"), "/json")
		state := map[string]any{"Status": "running", "Running": true, "Health": map[string]any{"Status": "healthy"}}
		result := map[string]any{"Id": id, "Config": map[string]any{"Labels": labels(project)}, "State": state}
		cfg := result["Config"].(map[string]any)
		switch id {
		case key("a"):
			state["Status"] = "paused" // real pause can still have Running=true
		case key("b"):
			state["Status"] = "exited"
			state["Running"] = false
		case key("c"):
			state["Status"] = "restarting"
		case key("d"):
			state["Restarting"] = true // contradictory running status must not win
		case key("e"):
			cfg["Healthcheck"] = map[string]any{"Test": []string{"NONE"}}
			delete(state, "Health")
		case key("f"):
			delete(state, "Health") // unset configuration cannot establish disabled
		case key("0"):
			cfg["Healthcheck"] = map[string]any{"Test": []string{"NONE"}} // stale healthy conflicts
		case key("1"):
			state["Paused"] = true
		}
		return healthResponse(result), nil
	}
	w = send(m, "GET", base, token, "")
	got = docker.ComposeHealthObservation{}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 ||
		got != (docker.ComposeHealthObservation{Observed: 2, NotRunning: 1, ProbeDisabled: 1, Unknown: 6}) {
		t.Fatalf("stale health or missing probe misclassified: %v", got)
	}

	f.read = func(_ context.Context, r *agentv1.DockerRequest) ([]*agentv1.DockerResponse, error) {
		checkReq(r)
		if err := db.DeleteSession(t.Context(), token); err != nil {
			t.Fatal(err)
		}
		return healthResponse(list()), nil
	}
	if w := send(m, "GET", base, token, ""); w.Code != 401 {
		t.Fatal("session revoked during observation received a result")
	}
}
