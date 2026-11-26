package docker

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/common/dockerpolicy"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type composeReceiptFixture struct {
	agentv1.AgentControlServiceClient
	frames []*agentv1.ExecResponse
	final  error
	cancel context.CancelFunc
}

func (f composeReceiptFixture) Exec(ctx context.Context, req *agentv1.ExecRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ExecResponse], error) {
	if strings.Join(req.GetArgv(), " ") == "docker compose version" {
		return &composeReceiptStream{frames: []*agentv1.ExecResponse{composeExit(0)}, final: io.EOF}, nil
	}
	if strings.Join(req.GetArgv(), " ") != "docker compose -p project --project-directory /fixtures -f /fixtures/compose.yml up -d" || req.GetDir() != "/fixtures" {
		return nil, errors.New("unexpected fixture dispatch")
	}
	if _, ok := ctx.Deadline(); !ok {
		return nil, errors.New("missing bounded stream")
	}
	return &composeReceiptStream{frames: f.frames, final: f.final, cancel: f.cancel}, nil
}

type composeReceiptStream struct {
	grpc.ClientStream
	frames []*agentv1.ExecResponse
	final  error
	cancel func()
}

func (s *composeReceiptStream) Recv() (*agentv1.ExecResponse, error) {
	if len(s.frames) != 0 {
		m := s.frames[0]
		s.frames = s.frames[1:]
		return m, nil
	}
	if s.cancel != nil {
		s.cancel()
	}
	return nil, s.final
}

func composeExit(code int32) *agentv1.ExecResponse {
	return &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_ExitCode{ExitCode: code}}
}

func TestGuardedComposeRequiresUniqueTerminalAndCleanEOF(t *testing.T) {
	log := func(s string) *agentv1.ExecResponse {
		return &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_Stdout{Stdout: []byte(s)}}
	}
	for _, tc := range []struct {
		name                 string
		frames               []*agentv1.ExecResponse
		last                 error
		abort, ok, uncertain bool
		log                  string
	}{
		{name: "confirmed", frames: []*agentv1.ExecResponse{log("before"), composeExit(0)}, last: io.EOF, ok: true, log: "before"},
		{name: "late trailer unavailable", frames: []*agentv1.ExecResponse{composeExit(0)}, last: status.Error(codes.Unavailable, "fixture lost"), uncertain: true},
		{name: "late conflict", frames: []*agentv1.ExecResponse{composeExit(0), composeExit(9)}, last: io.EOF, uncertain: true},
		{name: "duplicate success", frames: []*agentv1.ExecResponse{composeExit(0), composeExit(0)}, last: io.EOF, uncertain: true},
		{name: "late data suppressed", frames: []*agentv1.ExecResponse{log("before"), composeExit(0), log("not a valid update")}, last: io.EOF, uncertain: true, log: "before"},
		{name: "no terminal", frames: []*agentv1.ExecResponse{log("before")}, last: io.EOF, uncertain: true, log: "before"},
		{name: "unknown payload", frames: []*agentv1.ExecResponse{{}, composeExit(0)}, last: io.EOF, uncertain: true},
		{name: "canceled during EOF", frames: []*agentv1.ExecResponse{composeExit(0)}, last: io.EOF, abort: true, uncertain: true},
		{name: "clean nonzero", frames: []*agentv1.ExecResponse{log("before"), composeExit(3)}, last: io.EOF, log: "before"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			ctrl := composeReceiptFixture{frames: tc.frames, final: tc.last}
			if tc.abort {
				ctrl.cancel = cancel
			}
			p := &Project{Name: "project", WorkingDir: "/fixtures", ConfigFiles: []string{"/fixtures/compose.yml"}}
			run, err := PrepareGuardedCompose(ctx, ctrl, p)
			if err != nil {
				t.Fatal(err)
			}
			var out strings.Builder
			err = run(ctx, []string{"up", "-d"}, func(b []byte) { _, _ = out.Write(b) })
			if (err == nil) != tc.ok || errors.Is(err, errComposeCommandReceipt) != tc.uncertain || out.String() != tc.log {
				t.Fatalf("unexpected result or output: %v", err)
			}
		})
	}
}

type composePinPreflightFixture struct {
	agentv1.AgentControlServiceClient
	preflight error
	calls     []string
}

func (f *composePinPreflightFixture) Exec(_ context.Context, req *agentv1.ExecRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ExecResponse], error) {
	name := strings.Join(req.GetArgv(), " ")
	f.calls = append(f.calls, name)
	if name == "docker compose version" {
		return &composeReceiptStream{final: f.preflight}, nil
	}
	if name == "docker-compose version" {
		return &composeReceiptStream{frames: []*agentv1.ExecResponse{composeExit(0)}, final: io.EOF}, nil
	}
	return nil, errors.New("unexpected mutation")
}

func TestGuardedComposePinReadOnlyDisallowsLegacyFallback(t *testing.T) {
	fixture := &composePinPreflightFixture{preflight: status.Error(codes.FailedPrecondition, dockerpolicy.ReadPinOnly)}
	p := &Project{Name: "project", WorkingDir: "/fixtures", ConfigFiles: []string{"/fixtures/compose.yml"}}
	run, err := PrepareGuardedCompose(t.Context(), fixture, p)
	if err == nil || run != nil || !slices.Equal(fixture.calls, []string{"docker compose version"}) {
		t.Fatal("explicit Agent denial fell back to old CLI")
	}
	// Other failures keep the established fallback; notably, the code alone
	// does not accidentally start treating all old Agents as opted-in.
	fixture = &composePinPreflightFixture{preflight: status.Error(codes.FailedPrecondition, "legacy fixture")}
	cmd, err := ComposeCommand(t.Context(), fixture)
	if err != nil || !slices.Equal(cmd, []string{"docker-compose"}) || len(fixture.calls) != 2 {
		t.Fatal("legacy retry contract changed without read-pin evidence")
	}
}
