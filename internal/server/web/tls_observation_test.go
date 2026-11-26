package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/store"
)

type observedControl struct {
	agentv1.AgentControlServiceClient
	grpc.ClientStream
	req    *agentv1.ExecRequest
	frames []*agentv1.ExecResponse
	cancel func()
}

func (c *observedControl) Exec(_ context.Context, r *agentv1.ExecRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ExecResponse], error) {
	c.req = r
	return c, nil
}
func (c *observedControl) Recv() (*agentv1.ExecResponse, error) {
	if len(c.frames) == 0 {
		if c.cancel != nil {
			c.cancel()
		}
		return nil, io.EOF
	}
	f := c.frames[0]
	c.frames = c.frames[1:]
	return f, nil
}

func TestManagedTLSObservationBoundToExactAgentAndLeaf(t *testing.T) {
	target := parseTLSObservationTarget("fixture-id@fixture.example:9443")
	for _, raw := range []string{"", "fixture-id@127.0.0.1:443", "fixture-id@fixture.example:0443", "fixture-id@*.example:443", "fixture-id@else/one:443"} {
		if parseTLSObservationTarget(raw).server != "" {
			t.Fatal("unsafe opt-in selector accepted")
		}
	}
	env := ResolveEnv(&store.WebEnv{Mode: "native", HTTPSPort: 9443, ServerID: "fixture-id"})
	cert, key := selfSigned(t, []string{"fixture.example"}, time.Now().Add(time.Hour))
	site := &store.Site{Name: "fixture.example", ServerID: "fixture-id", Domains: []string{"fixture.example"}, CertPEM: cert, KeyPEM: key}
	if !target.matches(env, site) {
		t.Fatal("explicit matching fixture not eligible")
	}
	for _, edit := range []func(*store.Site, *Env){
		func(s *store.Site, _ *Env) { s.ServerID = "other" },
		func(s *store.Site, _ *Env) { s.Name = "other.example" },
		func(s *store.Site, _ *Env) { s.CertPEM = "" },
		func(_ *store.Site, e *Env) { e.Mode = "docker" },
		func(_ *store.Site, e *Env) { e.HTTPSPort = 443 },
	} {
		changed := *site
		webEnv := *env.WebEnv
		other := *env
		other.WebEnv = &webEnv
		edit(&changed, &other)
		if target.matches(&other, &changed) {
			t.Fatal("proof could cross site or target mode")
		}
	}
	first, _ := pem.Decode([]byte(cert))
	sum := sha256.Sum256(first.Bytes)
	pin := hex.EncodeToString(sum[:])
	line := `{"scope":"ipv4_loopback_tls","status":"expected_leaf_verified","observed_leaf_sha256":"` + pin + "\"}\n"
	out := func(s string) *agentv1.ExecResponse {
		return &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_Stdout{Stdout: []byte(s)}}
	}
	exit := &agentv1.ExecResponse{Payload: &agentv1.ExecResponse_ExitCode{ExitCode: 0}}
	for _, tc := range []struct {
		frames []*agentv1.ExecResponse
		drop   bool
		want   TLSObservation
	}{
		{[]*agentv1.ExecResponse{out(line), exit}, false, TLSExpectedLeafObserved},
		{[]*agentv1.ExecResponse{out(strings.Replace(line, pin, strings.Repeat("9", 64), 1)), exit}, false, TLSObservationUnknown},
		{[]*agentv1.ExecResponse{out(line), exit, exit}, false, TLSObservationUnknown},
		{[]*agentv1.ExecResponse{out(line), exit}, true, TLSObservationUnknown},
		{[]*agentv1.ExecResponse{out(strings.Repeat("x", 513)), exit}, false, TLSObservationUnknown},
	} {
		life, cancel := context.WithCancel(t.Context())
		c := &observedControl{frames: tc.frames}
		if tc.drop {
			c.cancel = cancel
		}
		got := observeManagedTLS(t.Context(), c, life, target, cert)
		cancel()
		if got != tc.want || c.req == nil || !slices.Equal(c.req.Argv, []string{managedTLSHelper, "--managed-agent-ca", "--name", "fixture.example", "--port", "9443", "--expected-leaf-sha256", pin}) || len(c.req.Stdin) != 0 {
			t.Fatal("receipt was trusted with wrong scope, lifetime, or digest")
		}
	}
}

func TestManagedTLSObservationCancelCannotUndoSavedInventory(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	writes := 0
	observed, applied, err := completeCertificateApply(ctx, func() error { return nil }, func() error { writes++; return nil }, func(context.Context) TLSObservation {
		if writes != 1 {
			t.Fatal("inventory did not persist before probe")
		}
		cancel()
		return TLSObservationUnknown
	})
	if !applied || err != nil || observed != TLSObservationUnknown || writes != 1 {
		t.Fatal("post-save cancellation affected inventory")
	}
}
