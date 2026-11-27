// Package docker talks to the Docker Engine on a managed server through the
// agent's Docker passthrough, and runs docker/compose CLI commands via Exec.
package docker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
)

// ErrUnavailable means Docker isn't installed or isn't running on the host.
var ErrUnavailable = errors.New("Docker 未安装或未运行")

// APIError is an error response from the Docker Engine.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string { return e.Message }

type Client struct {
	c agentv1.AgentControlServiceClient
}

func New(c agentv1.AgentControlServiceClient) Client { return Client{c: c} }

// Stream is an in-flight Docker API response.
type Stream struct {
	Status      int
	ContentType string
	first       []byte
	s           agentv1.AgentControlService_DockerClient
}

// Next returns the next chunk of the body, or io.EOF.
func (s *Stream) Next() ([]byte, error) {
	if s.first != nil {
		b := s.first
		s.first = nil
		if len(b) > 0 {
			return b, nil
		}
	}
	m, err := s.s.Recv()
	if err != nil {
		return nil, err
	}
	return m.GetData(), nil
}

// Lines calls fn for each newline-delimited line of the body (for
// JSON-lines endpoints such as image pull). Stops at the first fn error.
func (s *Stream) Lines(fn func(line []byte) error) error {
	var pending []byte
	for {
		chunk, err := s.Next()
		pending = append(pending, chunk...)
		for {
			i := bytes.IndexByte(pending, '\n')
			if i < 0 {
				break
			}
			line := pending[:i]
			pending = pending[i+1:]
			if len(bytes.TrimSpace(line)) > 0 {
				if ferr := fn(line); ferr != nil {
					return ferr
				}
			}
		}
		if err == io.EOF {
			if len(bytes.TrimSpace(pending)) > 0 {
				return fn(pending)
			}
			return nil
		}
		if err != nil {
			return mapErr(err)
		}
	}
}

// ReadAll drains the stream.
func (s *Stream) ReadAll() ([]byte, error) {
	var buf bytes.Buffer
	for {
		b, err := s.Next()
		if err == io.EOF {
			return buf.Bytes(), nil
		}
		if err != nil {
			return buf.Bytes(), err
		}
		buf.Write(b)
	}
}

// Open sends a request and returns once response headers arrive. Error
// statuses (>= 400) are returned as *APIError.
func (c Client) Open(ctx context.Context, method, path string, body any) (*Stream, error) {
	req := &agentv1.DockerRequest{Method: method, Path: path}
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		req.Body = b
	}
	s, err := c.c.Docker(ctx, req)
	if err != nil {
		return nil, mapErr(err)
	}
	first, err := s.Recv()
	if err != nil {
		return nil, mapErr(err)
	}
	st := &Stream{Status: int(first.GetStatus()), ContentType: first.GetContentType(), first: first.GetData(), s: s}
	if st.Status >= 400 {
		b, _ := st.ReadAll()
		var e struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(b, &e) != nil || e.Message == "" {
			e.Message = strings.TrimSpace(string(b))
		}
		return nil, &APIError{Status: st.Status, Message: e.Message}
	}
	return st, nil
}

// Do performs a request and decodes a JSON response into out (if non-nil).
func (c Client) Do(ctx context.Context, method, path string, body, out any) error {
	s, err := c.Open(ctx, method, path, body)
	if err != nil {
		return err
	}
	b, err := s.ReadAll()
	if err != nil {
		return mapErr(err)
	}
	if out == nil || len(b) == 0 {
		return nil
	}
	return json.Unmarshal(b, out)
}

func mapErr(err error) error {
	if status.Code(err) == codes.Unavailable && strings.Contains(status.Convert(err).Message(), "Docker") {
		return ErrUnavailable
	}
	return err
}

// ---- containers ----

type Port struct {
	IP          string `json:"ip,omitempty"`
	PrivatePort int    `json:"private_port"`
	PublicPort  int    `json:"public_port,omitempty"`
	Type        string `json:"type"`
}

type Container struct {
	NetworkMode string            `json:"network_mode,omitempty"`
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Image       string            `json:"image"`
	ImageID     string            `json:"image_id"`
	Command     string            `json:"command"`
	Created     int64             `json:"created"`
	State       string            `json:"state"`
	Status      string            `json:"status"`
	Ports       []Port            `json:"ports"`
	Labels      map[string]string `json:"labels"`
	// Compose metadata (from labels), empty for standalone containers.
	Project string `json:"project,omitempty"`
	Service string `json:"service,omitempty"`
}

const (
	labelProject    = "com.docker.compose.project"
	labelService    = "com.docker.compose.service"
	labelWorkingDir = "com.docker.compose.project.working_dir"
	labelConfigs    = "com.docker.compose.project.config_files"
)

func (c Client) Containers(ctx context.Context) ([]Container, error) {
	var raw []struct {
		ID      string `json:"Id"`
		Names   []string
		Image   string
		ImageID string
		Command string
		Created int64
		State   string
		Status  string
		Ports   []struct {
			IP          string
			PrivatePort int
			PublicPort  int
			Type        string
		}
		Labels     map[string]string
		HostConfig struct{ NetworkMode string }
	}
	if err := c.Do(ctx, http.MethodGet, "/containers/json?all=1", nil, &raw); err != nil {
		return nil, err
	}
	out := make([]Container, 0, len(raw))
	for _, r := range raw {
		name := r.ID[:min(12, len(r.ID))]
		if len(r.Names) > 0 {
			name = strings.TrimPrefix(r.Names[0], "/")
		}
		ports := make([]Port, 0, len(r.Ports))
		seen := map[string]bool{}
		for _, p := range r.Ports {
			// Docker lists IPv4 and IPv6 bindings separately; show one.
			k := fmt.Sprintf("%d/%d/%s", p.PrivatePort, p.PublicPort, p.Type)
			if seen[k] {
				continue
			}
			seen[k] = true
			ports = append(ports, Port{IP: p.IP, PrivatePort: p.PrivatePort, PublicPort: p.PublicPort, Type: p.Type})
		}
		if r.Labels == nil {
			r.Labels = map[string]string{}
		}
		out = append(out, Container{
			ID: r.ID, Name: name, Image: r.Image, ImageID: r.ImageID, Command: r.Command,
			Created: r.Created, State: r.State, Status: r.Status, Ports: ports, Labels: r.Labels,
			Project: r.Labels[labelProject], Service: r.Labels[labelService],
			NetworkMode: r.HostConfig.NetworkMode,
		})
	}
	return out, nil
}

// ContainerActions are the lifecycle operations allowed via ContainerAction.
var ContainerActions = map[string]bool{"start": true, "stop": true, "restart": true, "pause": true, "unpause": true, "kill": true}

func (c Client) ContainerAction(ctx context.Context, id, action string) error {
	if !ContainerActions[action] {
		return fmt.Errorf("unknown action %q", action)
	}
	return c.Do(ctx, http.MethodPost, "/containers/"+url.PathEscape(id)+"/"+action, nil, nil)
}

func (c Client) RemoveContainer(ctx context.Context, id string, force, volumes bool) error {
	q := url.Values{}
	if force {
		q.Set("force", "1")
	}
	if volumes {
		q.Set("v", "1")
	}
	return c.Do(ctx, http.MethodDelete, "/containers/"+url.PathEscape(id)+"?"+q.Encode(), nil, nil)
}

func (c Client) Inspect(ctx context.Context, id string) (json.RawMessage, error) {
	var raw json.RawMessage
	err := c.Do(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/json", nil, &raw)
	return raw, err
}

// ---- info ----

type Info struct {
	ServerVersion     string   `json:"server_version"`
	APIVersion        string   `json:"api_version"`
	OperatingSystem   string   `json:"operating_system"`
	Containers        int      `json:"containers"`
	ContainersRunning int      `json:"containers_running"`
	Images            int      `json:"images"`
	DockerRootDir     string   `json:"docker_root_dir"`
	RegistryMirrors   []string `json:"registry_mirrors"`
}

func (c Client) Info(ctx context.Context) (*Info, error) {
	var raw struct {
		ServerVersion     string
		OperatingSystem   string
		Containers        int
		ContainersRunning int
		Images            int
		DockerRootDir     string
		RegistryConfig    struct{ Mirrors []string }
	}
	if err := c.Do(ctx, http.MethodGet, "/info", nil, &raw); err != nil {
		return nil, err
	}
	var ver struct{ APIVersion string }
	_ = c.Do(ctx, http.MethodGet, "/version", nil, &ver)
	return &Info{
		ServerVersion: raw.ServerVersion, APIVersion: ver.APIVersion, OperatingSystem: raw.OperatingSystem,
		Containers: raw.Containers, ContainersRunning: raw.ContainersRunning, Images: raw.Images,
		DockerRootDir: raw.DockerRootDir, RegistryMirrors: raw.RegistryConfig.Mirrors,
	}, nil
}
