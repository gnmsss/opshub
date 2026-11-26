package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"opshub/internal/server/docker"
	"opshub/internal/server/hub"
	"opshub/internal/server/store"
)

func TestDockerOverviewMixedCompletionUsesStableSlots(t *testing.T) {
	servers := []*store.Server{
		{ID: "slow", Name: "slow agent"}, {ID: "offline", Name: "offline agent"},
		{ID: "fast", Name: "fast agent"}, {ID: "unavailable", Name: "agent without engine"},
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	releaseSlow := make(chan struct{})
	controlErr := errors.New("synthetic control unavailable")
	engineErr := errors.New("synthetic Docker unavailable")
	// Only this coordinator writes the ordered call slice. Agent readers
	// below are pure synthetic functions; no engine or sockets are used.
	var calls []string
	gotServers, gotContainers := collectDockerOverview(ctx, servers, "", func(id string) (dockerContainerReader, error) {
		calls = append(calls, id)
		switch id {
		case "slow":
			return func(ctx context.Context) ([]docker.Container, error) {
				select {
				case <-releaseSlow:
					return []docker.Container{{ID: "same-id"}, {ID: "slow-other"}}, nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}, nil
		case "offline":
			return nil, controlErr
		case "fast":
			return func(context.Context) ([]docker.Container, error) {
				return []docker.Container{{ID: "same-id"}}, nil
			}, nil
		case "unavailable":
			return func(context.Context) ([]docker.Container, error) {
				close(releaseSlow)
				// Even if a source responds with partial contents and error,
				// the overview has not confirmed those container records.
				return []docker.Container{{ID: "unconfirmed"}}, engineErr
			}, nil
		default:
			return nil, errors.New("unexpected control lookup")
		}
	})
	if !reflect.DeepEqual(calls, []string{"slow", "offline", "fast", "unavailable"}) {
		t.Fatal("control lookup scope/order changed", calls)
	}
	wantServers := []serverDocker{
		{ID: "slow", Name: "slow agent", Online: true, Docker: true},
		{ID: "offline", Name: "offline agent", Error: controlErr.Error()},
		{ID: "fast", Name: "fast agent", Online: true, Docker: true},
		{ID: "unavailable", Name: "agent without engine", Online: true, Error: engineErr.Error()},
	}
	wantContainers := []containerView{
		{Container: docker.Container{ID: "same-id"}, ServerID: "slow", ServerName: "slow agent"},
		{Container: docker.Container{ID: "slow-other"}, ServerID: "slow", ServerName: "slow agent"},
		{Container: docker.Container{ID: "same-id"}, ServerID: "fast", ServerName: "fast agent"},
	}
	if !reflect.DeepEqual(gotServers, wantServers) || !reflect.DeepEqual(gotContainers, wantContainers) {
		t.Fatal("container overview lost, reordered, or associated records incorrectly", gotServers, gotContainers)
	}
}

func TestDockerOverviewFilterAndEmptyArrays(t *testing.T) {
	servers := []*store.Server{{ID: "alpha", Name: "unselected"}, {ID: "beta", Name: "selected"}}
	calls := 0
	control := func(id string) (dockerContainerReader, error) {
		calls++
		if id != "beta" {
			t.Fatal("selective overview called a different target")
		}
		return func(context.Context) ([]docker.Container, error) { return nil, nil }, nil
	}
	ss, cs := collectDockerOverview(t.Context(), servers, "beta", control)
	if calls != 1 || len(ss) != 1 || ss[0] != (serverDocker{ID: "beta", Name: "selected", Online: true, Docker: true}) || cs == nil || len(cs) != 0 {
		t.Fatal("filtered overview did not return one verified empty host")
	}
	ss, cs = collectDockerOverview(t.Context(), servers, "absent", control)
	if calls != 1 || ss == nil || len(ss) != 0 || cs == nil || len(cs) != 0 {
		t.Fatal("missing filter was not represented by two empty arrays")
	}
}

func TestDockerOverviewHTTPPreservesAuthAndOfflineState(t *testing.T) {
	a, u := auditFixture(t)
	a.hub = hub.New(a.store, a.log)
	ctx := t.Context()
	token, err := a.store.CreateSession(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	enroll, _, err := a.store.CreateEnrollToken(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	offline, _, err := a.store.RegisterServer(ctx, enroll, store.HostInfo{})
	if err != nil {
		t.Fatal(err)
	}
	h := a.Handler()
	path := "/api/docker/containers?server_id=" + offline.ID
	r := httptest.NewRequest(http.MethodGet, path, nil)
	denied := httptest.NewRecorder()
	h.ServeHTTP(denied, r)
	if denied.Code != http.StatusUnauthorized {
		t.Fatal("overview no longer requires the established authentication")
	}
	r = httptest.NewRequest(http.MethodGet, path, nil)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var payload struct {
		Servers    []serverDocker  `json:"servers"`
		Containers []containerView `json:"containers"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &payload) != nil ||
		len(payload.Servers) != 1 || payload.Servers[0].ID != offline.ID || payload.Servers[0].Name != offline.Name ||
		payload.Servers[0].Online || payload.Servers[0].Docker || payload.Servers[0].Error == "" ||
		payload.Containers == nil || len(payload.Containers) != 0 {
		t.Fatal("unexpected offline HTTP overview")
	}
}
