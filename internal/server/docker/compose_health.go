package docker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"google.golang.org/grpc"

	agentv1 "opshub/gen/opshub/agent/v1"
)

const (
	composeHealthMaxInspect   = 12
	composeHealthListLimit    = 512 << 10
	composeHealthInspectLimit = 256 << 10
	composeHealthFrameLimit   = 64 << 10
	labelComposeConfigHash    = "com.docker.compose.config-hash"
)

var (
	errComposeHealthUnverified = errors.New("compose health observation unverified")
	composeFullHex             = regexp.MustCompile("^[0-9a-f]{64}$")
	composeHealthName          = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,127}$")
	composeServiceName         = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")
)

// ComposeHealthObservation counts only observed containers. It never estimates
// desired services/replicas or application readiness.
type ComposeHealthObservation struct {
	Observed      int `json:"observed"`
	Healthy       int `json:"healthy"`
	Unhealthy     int `json:"unhealthy"`
	Starting      int `json:"starting"`
	ProbeDisabled int `json:"probe_disabled"`
	NotRunning    int `json:"not_running"`
	Unknown       int `json:"unknown"`
	Excluded      int `json:"excluded"`
}

type healthIdentity struct {
	id      string
	project string
	service string
	dir     string
	files   string
	hash    string
}

func composeHealthProjectMatches(project string, labels map[string]string) bool {
	files := labels[labelConfigs]
	if labels[labelProject] != project || len(files) > 64<<10 || strings.Count(files, ",") >= 64 {
		return false
	}
	return validDiscoveredProject(&Project{Name: project, WorkingDir: labels[labelWorkingDir], ConfigFiles: strings.Split(files, ",")})
}

func composeHealthIdentity(id, project string, labels map[string]string) (healthIdentity, bool) {
	service, hash := labels[labelService], labels[labelComposeConfigHash]
	return healthIdentity{id, project, service, labels[labelWorkingDir], labels[labelConfigs], hash},
		composeFullHex.MatchString(id) && composeServiceName.MatchString(service) &&
			composeFullHex.MatchString(hash) && composeHealthProjectMatches(project, labels)
}

func (c Client) ObserveComposeHealth(ctx, life context.Context, project string) (ComposeHealthObservation, error) {
	var out ComposeHealthObservation
	if !composeHealthName.MatchString(project) {
		return out, errComposeHealthUnverified
	}
	filter, _ := json.Marshal(map[string][]string{"label": {labelProject + "=" + project}})
	q := url.Values{"all": {"1"}, "filters": {string(filter)}}
	var members []struct {
		ID     string
		Labels map[string]string
	}
	if err := c.readComposeHealthJSON(ctx, life, "/containers/json?"+q.Encode(), composeHealthListLimit, &members); err != nil || members == nil {
		return out, errComposeHealthUnverified
	}
	seen := make(map[string]int, len(members))
	for _, m := range members {
		seen[m.ID]++
	}
	ids := make([]healthIdentity, 0, len(members))
	var workingDir, configFiles string
	for _, m := range members {
		if composeHealthProjectMatches(project, m.Labels) {
			dir, files := m.Labels[labelWorkingDir], m.Labels[labelConfigs]
			if workingDir != "" && (workingDir != dir || configFiles != files) {
				return ComposeHealthObservation{}, errComposeHealthUnverified
			}
			workingDir, configFiles = dir, files
		}
		id, ok := composeHealthIdentity(m.ID, project, m.Labels)
		if !ok || seen[m.ID] != 1 {
			out.Excluded++
			continue
		}
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b healthIdentity) int { return strings.Compare(a.id, b.id) })
	if len(ids) > composeHealthMaxInspect {
		out.Excluded += len(ids) - composeHealthMaxInspect
		ids = ids[:composeHealthMaxInspect]
	}
	for _, id := range ids {
		if ctx.Err() != nil || life.Err() != nil {
			return ComposeHealthObservation{}, errComposeHealthUnverified
		}
		var actual struct {
			ID     string
			Config *struct {
				Labels      map[string]string
				Healthcheck *struct{ Test []string }
			}
			State *struct {
				Status     string
				Running    *bool
				Paused     bool
				Restarting bool
				Health     *struct{ Status string }
			}
		}
		if err := c.readComposeHealthJSON(ctx, life, "/containers/"+id.id+"/json", composeHealthInspectLimit, &actual); err != nil || actual.Config == nil {
			out.Unknown++
			continue
		}
		current, ok := composeHealthIdentity(actual.ID, project, actual.Config.Labels)
		if !ok || current != id {
			out.Excluded++
			continue
		}
		s := actual.State
		check := actual.Config.Healthcheck
		disabled := check != nil && len(check.Test) == 1 && check.Test[0] == "NONE"
		switch {
		case s == nil || s.Running == nil || s.Paused || s.Restarting:
			out.Unknown++
		case !*s.Running && (s.Status == "created" || s.Status == "exited" || s.Status == "dead"):
			out.NotRunning++
		case !*s.Running || s.Status != "running":
			out.Unknown++
		case disabled && (s.Health == nil || s.Health.Status == "none"):
			out.ProbeDisabled++
		case disabled || s.Health == nil:
			out.Unknown++
		default:
			switch s.Health.Status {
			case "healthy":
				out.Healthy++
			case "unhealthy":
				out.Unhealthy++
			case "starting":
				out.Starting++
			default:
				out.Unknown++
			}
		}
	}
	if ctx.Err() != nil || life.Err() != nil {
		return ComposeHealthObservation{}, errComposeHealthUnverified
	}
	out.Observed = out.Healthy + out.Unhealthy + out.Starting + out.NotRunning + out.ProbeDisabled
	return out, nil
}

// This guarded read never drains non-200 bodies or exposes daemon diagnostics.
// Cap both RPC message size and retained bytes/frame count; confirm a clean EOF
// and one response-header frame. Cancellation stops the individual RPC.
func (c Client) readComposeHealthJSON(ctx, life context.Context, path string, limit int, out any) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if ctx.Err() != nil || life.Err() != nil {
		return errComposeHealthUnverified
	}
	recv, err := c.c.Docker(ctx, &agentv1.DockerRequest{Method: http.MethodGet, Path: path}, grpc.MaxCallRecvMsgSize(composeHealthFrameLimit+1024))
	if err != nil || recv == nil {
		return errComposeHealthUnverified
	}
	var raw []byte
	for frames := 0; frames <= 128; frames++ {
		msg, err := recv.Recv()
		if err == io.EOF && msg == nil && frames > 0 && ctx.Err() == nil && life.Err() == nil {
			if exactComposeHealthJSON(raw) && json.Unmarshal(raw, out) == nil {
				return nil
			}
			return errComposeHealthUnverified
		}
		if err != nil || msg == nil {
			return errComposeHealthUnverified
		}
		if frames == 0 {
			ct, _, err := mime.ParseMediaType(msg.GetContentType())
			if msg.GetStatus() != http.StatusOK || err != nil || ct != "application/json" {
				return errComposeHealthUnverified
			}
		} else if msg.GetStatus() != 0 || msg.GetContentType() != "" || len(msg.GetData()) == 0 {
			return errComposeHealthUnverified
		}
		if len(msg.GetData()) > composeHealthFrameLimit || len(msg.GetData()) > limit-len(raw) {
			return errComposeHealthUnverified
		}
		raw = append(raw, msg.GetData()...)
	}
	return errComposeHealthUnverified
}

// Reject duplicate JSON keys (including ASCII-case aliases that encoding/json
// otherwise silently treats as one field), excessively nested and trailing data.
func exactComposeHealthJSON(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var walk func(int) bool
	walk = func(depth int) bool {
		if depth > 48 {
			return false
		}
		t, err := d.Token()
		if err != nil {
			return false
		}
		switch t {
		case json.Delim('{'):
			keys := map[string]bool{}
			for d.More() {
				k, err := d.Token()
				s, ok := k.(string)
				s = strings.ToLower(s)
				if err != nil || !ok || keys[s] {
					return false
				}
				keys[s] = true
				if !walk(depth + 1) {
					return false
				}
			}
			t, err = d.Token()
			return err == nil && t == json.Delim('}')
		case json.Delim('['):
			for d.More() {
				if !walk(depth + 1) {
					return false
				}
			}
			t, err = d.Token()
			return err == nil && t == json.Delim(']')
		case json.Delim(']'), json.Delim('}'):
			return false
		}
		return true
	}
	if !walk(0) {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}
