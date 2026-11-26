package control

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

type ComposeRuntimeStatus string

const (
	ComposeRuntimeInputRejected    ComposeRuntimeStatus = "configuration_rejected"
	composeRuntimeUnsupported      ComposeRuntimeStatus = "platform_unsupported"
	composeRuntimeBinaryUnverified ComposeRuntimeStatus = "binary_unverified"
	composeRuntimeEngineUnverified ComposeRuntimeStatus = "engine_unverified"
	ComposeRuntimeObserved         ComposeRuntimeStatus = "local_prerequisites_observed"
)

const (
	ComposeRuntimeStablePeerObserved ComposeRuntimeStatus = "local_prerequisites_and_stable_peer_observed"
	composeRuntimePeerUnverified     ComposeRuntimeStatus = "local_peer_generation_unverified"
)

const composeRuntimeBinary = "/usr/local/libexec/opshub/docker-compose"

// CheckComposeRuntime is a local operator diagnostic. It launches no process
// and does not enable (or qualify) the server's Compose mutation endpoints.
func CheckComposeRuntime(ctx context.Context, lookup func(string) (string, bool), digest, daemonID string, stable bool) ComposeRuntimeStatus {
	want, ok := composeRuntimeInputs(digest, daemonID)
	if !ok {
		return ComposeRuntimeInputRejected
	}
	configured, explicit := lookup(pinnedDockerSocketEnv)
	socket, err := dockerPinnedEndpoint(configured, lookup)
	if !explicit || err != nil {
		return ComposeRuntimeInputRejected
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return checkComposeRuntime(ctx, socket, want, daemonID, stable)
}

func composeRuntimeInputs(digest, daemonID string) ([32]byte, bool) {
	var want [32]byte
	if len(digest) != 64 || strings.ToLower(digest) != digest || len(daemonID) == 0 || len(daemonID) > 128 {
		return want, false
	}
	if _, err := hex.Decode(want[:], []byte(digest)); err != nil {
		return want, false
	}
	for _, c := range daemonID {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == ':') {
			return want, false
		}
	}
	return want, true
}

// The only request is one fixed, bodyless Engine read. Use the same stat/dial
// transport as pinned Docker discovery, with a stricter Linux peer predicate.
func observeComposeEngine(ctx context.Context, socket, daemonID string, dial func(context.Context, string, string) (net.Conn, error)) bool {
	client, err := pinnedDockerHTTPClient(socket, pinnedSocketMetadata, dial)
	if err != nil {
		return false
	}
	client.Transport.(*http.Transport).MaxResponseHeaderBytes = 32 << 10
	return composeEngineIDMatches(ctx, client, daemonID)
}

const composeInfoLimit = 512 << 10

func composeEngineIDMatches(ctx context.Context, client *http.Client, want string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/info", nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ContentLength > composeInfoLimit {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, composeInfoLimit+1))
	return err == nil && len(raw) <= composeInfoLimit && ctx.Err() == nil && exactComposeEngineID(raw, want)
}

// Do not decode into a map or struct: duplicate/case-aliased ID fields
// must never be normalized into one accepted value.
func exactComposeEngineID(raw []byte, want string) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return false
	}
	found := false
	for d.More() {
		key, err := d.Token()
		s, ok := key.(string)
		if err != nil || !ok {
			return false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return false
		}
		if strings.EqualFold(s, "ID") {
			var id string
			if found || s != "ID" || json.Unmarshal(value, &id) != nil || id != want {
				return false
			}
			found = true
		}
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') || !found {
		return false
	}
	_, err = d.Token()
	return err == io.EOF
}

// Each read gets a newly verified pre-dialed connection. The transport cannot
// dial an arbitrary endpoint, retry elsewhere or keep the connection alive.
func observeTwoComposeConnections(ctx context.Context, want string, open func() (net.Conn, error), confirm func(int) bool) bool {
	for i := 1; i <= 2; i++ {
		if ctx.Err() != nil {
			return false
		}
		conn, err := open()
		if err != nil || conn == nil {
			if conn != nil {
				_ = conn.Close()
			}
			return false
		}
		if !readComposeEngineOnConnection(ctx, conn, want) || !confirm(i) {
			return false
		}
	}
	return ctx.Err() == nil
}

func readComposeEngineOnConnection(ctx context.Context, conn net.Conn, want string) bool {
	defer conn.Close()
	var handed atomic.Bool
	tr := &http.Transport{
		DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32 << 10,
		DialContext: func(_ context.Context, network, address string) (net.Conn, error) {
			if ctx.Err() != nil || network != "tcp" || address != "docker:80" || !handed.CompareAndSwap(false, true) {
				return nil, errPinnedDockerSocket
			}
			return conn, nil
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return composeEngineIDMatches(ctx, client, want)
}
