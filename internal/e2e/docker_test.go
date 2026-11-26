package e2e

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"opshub/internal/server/docker"
)

// fakeDocker serves a tiny subset of the Docker Engine API on a unix socket.
func fakeDocker(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "ohd") // short path: unix socket paths are length-limited
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /containers/json", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("all") != "1" {
			t.Errorf("expected all=1")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`[
		 {"Id":"aaaaaaaaaaaa1111","Names":["/web"],"Image":"nginx:1.27","ImageID":"sha256:img1","State":"running","Status":"Up 2 hours",
		  "Ports":[{"IP":"0.0.0.0","PrivatePort":80,"PublicPort":8080,"Type":"tcp"},{"IP":"::","PrivatePort":80,"PublicPort":8080,"Type":"tcp"}],
		  "Labels":{"com.docker.compose.project":"site","com.docker.compose.service":"web",
		            "com.docker.compose.project.working_dir":"/opt/site","com.docker.compose.project.config_files":"/opt/site/docker-compose.yml"}},
		 {"Id":"bbbbbbbbbbbb2222","Names":["/db"],"Image":"redis:7","ImageID":"sha256:img2","State":"exited","Status":"Exited (0)","Ports":[],"Labels":null}
		]`))
	})
	mux.HandleFunc("GET /containers/{id}/json", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") == "missing" {
			w.WriteHeader(404)
			w.Write([]byte(`{"message":"No such container: missing"}`))
			return
		}
		w.Write([]byte(`{"Config":{"Tty":false}}`))
	})
	mux.HandleFunc("GET /containers/{id}/logs", func(w http.ResponseWriter, r *http.Request) {
		// Docker's multiplexed stream: header [stream,0,0,0,len(be32)] + payload.
		frame := func(stream byte, s string) []byte {
			h := make([]byte, 8)
			h[0] = stream
			binary.BigEndian.PutUint32(h[4:], uint32(len(s)))
			return append(h, s...)
		}
		w.Write(frame(1, "hello stdout\n"))
		w.(http.Flusher).Flush()
		w.Write(frame(2, "oops stderr\n"))
	})
	mux.HandleFunc("POST /images/create", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("fromImage") != "redis" || r.URL.Query().Get("tag") != "7-alpine" {
			t.Errorf("bad pull params: %s", r.URL.RawQuery)
		}
		w.Write([]byte(`{"status":"Pulling from library/redis","id":"7-alpine"}` + "\n" +
			`{"status":"Downloading","id":"layer1","progress":"[=>  ]"}` + "\n" +
			`{"status":"Downloading","id":"layer1","progress":"[==> ]"}` + "\n" +
			`{"status":"Pull complete","id":"layer1"}` + "\n"))
	})
	mux.HandleFunc("POST /containers/{id}/stop", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close(); os.RemoveAll(dir) })
	return sock
}

func TestDockerPassthrough(t *testing.T) {
	t.Setenv("DOCKER_HOST", "unix://"+fakeDocker(t))
	e := startServer(t)
	_, c := connectAgent(t, e)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	d := docker.New(c)

	cs, err := d.Containers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 2 || cs[0].Name != "web" || cs[0].Project != "site" || cs[0].Service != "web" {
		t.Fatalf("unexpected containers: %+v", cs)
	}
	if len(cs[0].Ports) != 1 || cs[0].Ports[0].PublicPort != 8080 {
		t.Fatalf("IPv4/IPv6 duplicate ports should collapse: %+v", cs[0].Ports)
	}
	if cs[1].Labels == nil {
		t.Fatal("labels must never be nil (null in JSON breaks the UI)")
	}

	// Compose project resolution comes from labels.
	p, err := d.Project(ctx, "site")
	if err != nil || p.WorkingDir != "/opt/site" || len(p.ConfigFiles) != 1 {
		t.Fatalf("project: %+v %v", p, err)
	}

	// Logs: multiplexed frames are decoded.
	var logs strings.Builder
	if err := d.Logs(ctx, "web", 100, false, func(b []byte) error { logs.Write(b); return nil }); err != nil {
		t.Fatal(err)
	}
	if logs.String() != "hello stdout\noops stderr\n" {
		t.Fatalf("logs not demultiplexed: %q", logs.String())
	}

	// Pull: repeated progress for the same layer/status is collapsed.
	var lines []string
	if err := d.Pull(ctx, "redis:7-alpine", func(l string) { lines = append(lines, l) }); err != nil {
		t.Fatal(err)
	}
	if len(lines) != 3 || lines[1] != "layer1: Downloading" {
		t.Fatalf("pull progress: %q", lines)
	}

	// Actions and API errors.
	if err := d.ContainerAction(ctx, "web", "stop"); err != nil {
		t.Fatal(err)
	}
	if err := d.ContainerAction(ctx, "web", "rm -rf"); err == nil {
		t.Fatal("unknown action must be rejected")
	}
	_, err = d.Inspect(ctx, "missing")
	var apiErr *docker.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != 404 || !strings.Contains(apiErr.Message, "No such container") {
		t.Fatalf("want 404 APIError, got %v", err)
	}
}

func TestDockerUnavailable(t *testing.T) {
	t.Setenv("DOCKER_HOST", "unix:///nonexistent/docker.sock")
	e := startServer(t)
	_, c := connectAgent(t, e)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := docker.New(c).Containers(ctx); !errors.Is(err, docker.ErrUnavailable) {
		t.Fatalf("want ErrUnavailable, got %v", err)
	}
}

func TestExec(t *testing.T) {
	e := startServer(t)
	_, c := connectAgent(t, e)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var out strings.Builder
	if err := docker.Run(ctx, c, "/", []string{"sh", "-c", "echo out; echo err >&2"}, 5*time.Second, func(b []byte) { out.Write(b) }); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "out") || !strings.Contains(out.String(), "err") {
		t.Fatalf("missing output: %q", out.String())
	}
	err := docker.Run(ctx, c, "/", []string{"sh", "-c", "echo boom >&2; exit 3"}, 5*time.Second, nil)
	if err == nil || !strings.Contains(err.Error(), "3") || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("non-zero exit should report code and last output, got %v", err)
	}
	if err := docker.Run(ctx, c, "/", []string{"sleep", "5"}, time.Second, nil); err == nil {
		t.Fatal("timeout should fail")
	}
}
