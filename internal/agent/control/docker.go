package control

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/common/dockerpolicy"
)

// dockerSocket finds the Docker Engine unix socket: $DOCKER_HOST
// (unix://...), then the standard locations.
func dockerSocket() string {
	if h := os.Getenv("DOCKER_HOST"); strings.HasPrefix(h, "unix://") {
		return strings.TrimPrefix(h, "unix://")
	}
	candidates := []string{"/var/run/docker.sock", "/run/docker.sock"}
	if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates,
			filepath.Join(home, ".docker/run/docker.sock"),
			filepath.Join(home, ".orbstack/run/docker.sock"),
			filepath.Join(home, ".colima/default/docker.sock"))
	}
	for _, c := range candidates {
		if fi, err := os.Stat(c); err == nil && fi.Mode()&os.ModeSocket != 0 {
			return c
		}
	}
	return ""
}

var (
	dockerOnce   sync.Once
	dockerClient *http.Client
)

func docker() *http.Client {
	dockerOnce.Do(func() {
		dockerClient = &http.Client{Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				sock := dockerSocket() // re-resolve: Docker may be installed after the agent started
				if sock == "" {
					return nil, os.ErrNotExist
				}
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
			DisableCompression: true,
		}}
	})
	return dockerClient
}

func (s *Service) Docker(req *agentv1.DockerRequest, stream agentv1.AgentControlService_DockerServer) error {
	path := req.GetPath()
	if !strings.HasPrefix(path, "/") {
		return status.Error(codes.InvalidArgument, "path must start with /")
	}
	var body io.Reader
	if len(req.GetBody()) > 0 {
		body = bytes.NewReader(req.GetBody())
	}
	method := req.GetMethod()
	if method == "" {
		method = http.MethodGet
	}
	pinned, explicit := os.LookupEnv(pinnedDockerSocketEnv)
	if explicit && (method != http.MethodGet || body != nil) {
		return status.Error(codes.FailedPrecondition, dockerpolicy.ReadPinOnly)
	}
	hr, err := http.NewRequestWithContext(stream.Context(), method, "http://docker"+path, body)
	if err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	if ct := req.GetContentType(); ct != "" {
		hr.Header.Set("Content-Type", ct)
	} else if body != nil {
		hr.Header.Set("Content-Type", "application/json")
	}
	if md, ok := metadata.FromIncomingContext(stream.Context()); ok {
		if vals := md.Get("x-registry-auth"); len(vals) > 0 && vals[0] != "" && !strings.ContainsAny(vals[0], "\r\n") {
			hr.Header.Set("X-Registry-Auth", vals[0])
		}
	}
	var client *http.Client
	if explicit {
		socket, err := dockerPinnedEndpoint(pinned, os.LookupEnv)
		if err != nil {
			return status.Error(codes.FailedPrecondition, errPinnedDockerSocket.Error())
		}
		var d net.Dialer
		client, err = pinnedDockerHTTPClient(socket, pinnedSocketMetadata, d.DialContext)
		if err != nil {
			return status.Error(codes.FailedPrecondition, errPinnedDockerSocket.Error())
		}
	} else {
		client = docker()
	}
	resp, err := client.Do(hr)
	if err != nil {
		if stream.Context().Err() != nil {
			return status.FromContextError(stream.Context().Err()).Err()
		}
		if explicit {
			return status.Error(codes.Unavailable, errPinnedDockerSocket.Error())
		}
		return status.Errorf(codes.Unavailable, "Docker 未安装或未运行（%v）", err)
	}
	defer resp.Body.Close()

	first := &agentv1.DockerResponse{Status: int32(resp.StatusCode), ContentType: resp.Header.Get("Content-Type")}
	buf := make([]byte, 64*1024)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 || first != nil {
			msg := first
			if msg == nil {
				msg = &agentv1.DockerResponse{}
			}
			msg.Data = append([]byte(nil), buf[:n]...)
			if err := stream.Send(msg); err != nil {
				return err
			}
			first = nil
		}
		if rerr == io.EOF {
			return nil
		}
		if rerr != nil {
			if stream.Context().Err() != nil {
				return nil
			}
			return status.Errorf(codes.Unavailable, "reading docker response: %v", rerr)
		}
	}
}
