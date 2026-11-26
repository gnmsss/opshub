package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/store"
)

const managedTLSHelper = "/usr/local/libexec/opshub/site-tls-check"

type TLSObservation string

const (
	TLSNotObserved          TLSObservation = "not_observed"
	TLSObservationUnknown   TLSObservation = "local_observation_unverified"
	TLSExpectedLeafObserved TLSObservation = "agent_loopback_expected_leaf_observed"
)

type tlsObservationTarget struct {
	server, name string
	port         int
}

var tlsObservationServer = regexp.MustCompile("^[a-zA-Z0-9_-]{1,64}$")
var tlsObservationName = regexp.MustCompile("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")

func parseTLSObservationTarget(raw string) tlsObservationTarget {
	id, rest, ok := strings.Cut(raw, "@")
	name, p, err := net.SplitHostPort(rest)
	port, nerr := strconv.Atoi(p)
	if !ok || err != nil || nerr != nil || !tlsObservationServer.MatchString(id) || !tlsObservationName.MatchString(name) ||
		len(name) > 253 || net.ParseIP(name) != nil || port < 1 || port > 65535 || p != strconv.Itoa(port) {
		return tlsObservationTarget{}
	}
	return tlsObservationTarget{id, name, port}
}
func (t tlsObservationTarget) matches(env *Env, s *store.Site) bool {
	return t.server != "" && env.Mode == "native" && env.ServerID == t.server && s.ServerID == t.server &&
		env.HTTPSPort == t.port && s.Name == t.name && s.HTTPS() && len(s.Domains) > 0 && s.Domains[0] == t.name
}

func (m *Manager) managedTLSObserver(env *Env, c agentv1.AgentControlServiceClient, s *store.Site) func(context.Context) TLSObservation {
	if !m.tlsObservation.matches(env, s) {
		return nil
	}
	target, certPEM := m.tlsObservation, s.CertPEM
	return func(ctx context.Context) TLSObservation {
		if ctx.Err() != nil {
			return TLSObservationUnknown
		}
		verified, life, err := m.dialVerifiedControl(ctx, target.server)
		if err != nil || verified != c || life == nil || life.Err() != nil {
			return TLSObservationUnknown
		}
		return observeManagedTLS(ctx, c, life, target, certPEM)
	}
}

func observeManagedTLS(ctx context.Context, c agentv1.AgentControlServiceClient, life context.Context, target tlsObservationTarget, certPEM string) TLSObservation {
	if ctx.Err() != nil || life == nil || life.Err() != nil {
		return TLSObservationUnknown
	}
	leaf, _ := pem.Decode([]byte(certPEM))
	if leaf == nil || leaf.Type != "CERTIFICATE" {
		return TLSObservationUnknown
	}
	digest := sha256.Sum256(leaf.Bytes)
	expected := hex.EncodeToString(digest[:])
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	stop := context.AfterFunc(life, cancel)
	defer stop()
	if ctx.Err() != nil || life.Err() != nil {
		return TLSObservationUnknown
	}
	st, err := c.Exec(ctx, &agentv1.ExecRequest{Argv: []string{managedTLSHelper, "--managed-agent-ca", "--name", target.name, "--port", strconv.Itoa(target.port), "--expected-leaf-sha256", expected}, Dir: "/", TimeoutSeconds: 6})
	if err != nil || st == nil {
		return TLSObservationUnknown
	}
	var stdout []byte
	var done bool
	for {
		frame, e := st.Recv()
		if ctx.Err() != nil || life.Err() != nil {
			return TLSObservationUnknown
		}
		if e == io.EOF && frame == nil && done {
			break
		}
		if e != nil || frame == nil || done {
			return TLSObservationUnknown
		}
		switch p := frame.GetPayload().(type) {
		case *agentv1.ExecResponse_Stdout:
			if len(p.Stdout) > 512-len(stdout) {
				return TLSObservationUnknown
			}
			stdout = append(stdout, p.Stdout...)
		case *agentv1.ExecResponse_ExitCode:
			if p.ExitCode != 0 {
				return TLSObservationUnknown
			}
			done = true
		default:
			return TLSObservationUnknown
		}
	}
	good, _ := json.Marshal(struct {
		Scope  string `json:"scope"`
		Status string `json:"status"`
		Leaf   string `json:"observed_leaf_sha256"`
	}{"ipv4_loopback_tls", "expected_leaf_verified", expected})
	if ctx.Err() == nil && life.Err() == nil && bytes.Equal(stdout, append(good, '\n')) {
		return TLSExpectedLeafObserved
	}
	return TLSObservationUnknown
}
