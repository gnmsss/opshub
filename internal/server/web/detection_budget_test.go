package web

import (
	"context"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
)

type concurrentDetectAgent struct {
	agentv1.AgentControlServiceClient
	mu                           sync.Mutex
	dockerStarted, nativeStarted chan struct{}
	dockerOnce, nativeOnce       sync.Once
	active, maxActive            int
}

func (f *concurrentDetectAgent) Docker(ctx context.Context, r *agentv1.DockerRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.DockerResponse], error) {
	f.dockerOnce.Do(func() { close(f.dockerStarted) })
	select {
	case <-f.nativeStarted:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return &detectDocker{containers: r.Path == "/containers/json?all=1"}, nil
}
func (f *concurrentDetectAgent) Exec(ctx context.Context, r *agentv1.ExecRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ExecResponse], error) {
	if r.Argv[0] == "__opshub_hostops_fileops__" {
		f.nativeOnce.Do(func() { close(f.nativeStarted) })
		select {
		case <-f.dockerStarted:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return nil, status.Error(codes.NotFound, "no PATH nginx")
	}
	f.mu.Lock()
	f.active++
	if f.active > f.maxActive {
		f.maxActive = f.active
	}
	f.mu.Unlock()
	defer func() { f.mu.Lock(); f.active--; f.mu.Unlock() }()
	timer := time.NewTimer(20 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if r.Argv[0] != "/www/server/nginx/sbin/nginx" {
		return nil, status.Error(codes.NotFound, "missing")
	}
	return &setupExec{messages: []*agentv1.ExecResponse{{Payload: &agentv1.ExecResponse_Stderr{Stderr: []byte("nginx/1.28.0 --prefix=/www/server/nginx")}}, {Payload: &agentv1.ExecResponse_ExitCode{}}}}, nil
}
func (f *concurrentDetectAgent) ReadFile(ctx context.Context, r *agentv1.ReadFileRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ReadFileResponse], error) {
	return &setupRead{data: []byte("http { include /www/server/panel/vhost/nginx/*.conf; }")}, nil
}
func TestDetectionRunsDockerAndNativeConcurrentlyWithOrderedCandidates(t *testing.T) {
	for range 10 {
		f := &concurrentDetectAgent{dockerStarted: make(chan struct{}), nativeStarted: make(chan struct{})}
		got := new(Manager).Detect(t.Context(), f)
		if got.DockerStatus != "verified" || got.NativeNginxBin != "/www/server/nginx/sbin/nginx" || got.NativeConfDir != "/www/server/panel/vhost/nginx" {
			t.Fatalf("concurrent discovery: %+v", got)
		}
		f.mu.Lock()
		peak := f.maxActive
		f.mu.Unlock()
		if peak < 2 || peak > 4 {
			t.Fatal("candidate concurrency outside bound", peak)
		}
		if len(got.NativeCandidates) != 7 || got.NativeCandidates[1].Path != "/usr/sbin/nginx" || got.NativeCandidates[6].Path != "/www/server/nginx/sbin/nginx" {
			t.Fatal("candidate precedence lost", got.NativeCandidates)
		}
	}
}

type stalledDetectAgent struct {
	agentv1.AgentControlServiceClient
}

func (f stalledDetectAgent) Docker(ctx context.Context, _ *agentv1.DockerRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.DockerResponse], error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func (f stalledDetectAgent) Exec(ctx context.Context, _ *agentv1.ExecRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ExecResponse], error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func (f stalledDetectAgent) ReadFile(ctx context.Context, _ *agentv1.ReadFileRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ReadFileResponse], error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func TestDetectionWorstCaseStallsStayBelowAPIBudget(t *testing.T) {
	if detectionTimeout > 15*time.Second || detectionTimeout >= 20*time.Second {
		t.Fatal("invalid detection budget")
	}
	start := time.Now()
	got := new(Manager).Detect(t.Context(), stalledDetectAgent{})
	if elapsed := time.Since(start); elapsed > 15*time.Second {
		t.Fatal("probe exceeded 15s", elapsed)
	}
	if got.NativeStatus != "unknown" || got.ConfigStatus != "unknown" || got.DockerStatus != "unknown" {
		t.Fatal(got)
	}
}
