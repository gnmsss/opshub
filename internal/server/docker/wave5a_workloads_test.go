package docker

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	agentv1 "opshub/gen/opshub/agent/v1"
)

type recordedDockerCall struct {
	Method       string
	Path         string
	Body         []byte
	ContentType  string
	RegistryAuth string
}

type fakeDockerStream struct {
	grpc.ClientStream
	msgs []*agentv1.DockerResponse
	idx  int
}

func (s *fakeDockerStream) Recv() (*agentv1.DockerResponse, error) {
	if s.idx >= len(s.msgs) {
		return nil, io.EOF
	}
	m := s.msgs[s.idx]
	s.idx++
	return m, nil
}

type fakeDockerControl struct {
	agentv1.AgentControlServiceClient
	mu      sync.Mutex
	calls   []recordedDockerCall
	handler func(call recordedDockerCall) (int32, string, []byte)
}

func (f *fakeDockerControl) Docker(ctx context.Context, req *agentv1.DockerRequest, _ ...grpc.CallOption) (agentv1.AgentControlService_DockerClient, error) {
	var auth string
	if md, ok := metadata.FromOutgoingContext(ctx); ok {
		if vals := md.Get(registryAuthMetadataKey); len(vals) > 0 {
			auth = vals[0]
		}
	}
	call := recordedDockerCall{
		Method:       req.GetMethod(),
		Path:         req.GetPath(),
		Body:         append([]byte(nil), req.GetBody()...),
		ContentType:  req.GetContentType(),
		RegistryAuth: auth,
	}
	f.mu.Lock()
	f.calls = append(f.calls, call)
	f.mu.Unlock()
	status, ct, body := f.handler(call)
	return &fakeDockerStream{
		msgs: []*agentv1.DockerResponse{{Status: status, ContentType: ct, Data: body}},
	}, nil
}

func TestWave5AValidateBindMountBlocksProtectedHostPaths(t *testing.T) {
	bad := []string{
		"/:/host",
		"/etc/shadow:/shadow:ro",
		"/etc/passwd:/passwd:ro",
		"/root/.ssh:/ssh:ro",
		"/proc:/hostproc:ro",
		"/sys:/hostsys:ro",
		"/boot:/boot:ro",
	}
	for _, b := range bad {
		if err := ValidateBindMount(b); err == nil {
			t.Errorf("expected ValidateBindMount(%q) to fail", b)
		}
	}
	good := []string{
		"/opt/data:/var/lib/app:rw",
		"my_volume:/data:ro",
	}
	for _, g := range good {
		if err := ValidateBindMount(g); err != nil {
			t.Errorf("expected ValidateBindMount(%q) to pass, got %v", g, err)
		}
	}
}

func TestWave5ACreateContainerAndRecreateRollback(t *testing.T) {
	t.Run("create container with full options", func(t *testing.T) {
		ctrl := &fakeDockerControl{
			handler: func(call recordedDockerCall) (int32, string, []byte) {
				switch {
				case call.Method == http.MethodPost && strings.HasPrefix(call.Path, "/containers/create"):
					return 201, "application/json", []byte(`{"Id":"cid-new-1","Warnings":[]}`)
				case call.Method == http.MethodPost && call.Path == "/containers/cid-new-1/start":
					return 204, "", nil
				default:
					return 404, "application/json", []byte(`{"message":"not found"}`)
				}
			},
		}
		res, err := New(ctrl).CreateContainer(context.Background(), CreateContainerRequest{
			Image:         "nginx:alpine",
			Name:          "web-demo",
			Ports:         []PortMapping{{HostPort: 8080, ContainerPort: 80, Protocol: "tcp"}},
			Env:           []string{"ENV=prod"},
			Binds:         []string{"web_data:/usr/share/nginx/html:ro"},
			Network:       "app-net",
			RestartPolicy: "unless-stopped",
			CPULimit:      1.5,
			MemoryLimitMB: 256,
		}, "")
		if err != nil {
			t.Fatalf("CreateContainer failed: %v", err)
		}
		if res.ID != "cid-new-1" || !res.Started {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("recreate rolls back old container when new container fails to start", func(t *testing.T) {
		var seq []string
		ctrl := &fakeDockerControl{
			handler: func(call recordedDockerCall) (int32, string, []byte) {
				seq = append(seq, call.Method+" "+call.Path)
				switch {
				case call.Method == http.MethodGet && call.Path == "/containers/old-cid/json":
					return 200, "application/json", []byte(`{
						"Id":"old-cid","Name":"/my-app","State":{"Running":true},
						"Config":{"Image":"nginx:1.25","Env":["A=1"]},
						"HostConfig":{"Binds":["data:/data"],"NetworkMode":"bridge","RestartPolicy":{"Name":"unless-stopped"}}
					}`)
				case call.Method == http.MethodPost && strings.HasPrefix(call.Path, "/containers/old-cid/rename"):
					return 204, "", nil
				case call.Method == http.MethodPost && call.Path == "/containers/old-cid/stop":
					return 204, "", nil
				case call.Method == http.MethodPost && strings.HasPrefix(call.Path, "/containers/create"):
					return 201, "application/json", []byte(`{"Id":"bad-new-cid"}`)
				case call.Method == http.MethodPost && call.Path == "/containers/bad-new-cid/start":
					return 500, "application/json", []byte(`{"message":"port already allocated"}`)
				case call.Method == http.MethodDelete && strings.HasPrefix(call.Path, "/containers/bad-new-cid"):
					return 204, "", nil
				case call.Method == http.MethodPost && call.Path == "/containers/old-cid/start":
					return 204, "", nil
				default:
					return 404, "application/json", []byte(`{"message":"unexpected"}`)
				}
			},
		}
		_, err := New(ctrl).RecreateContainer(context.Background(), "old-cid", RecreateContainerRequest{
			Image: "nginx:1.27",
		}, "")
		if err == nil {
			t.Fatal("expected recreate error when new start fails")
		}
		joined := strings.Join(seq, " -> ")
		if !strings.Contains(joined, "DELETE /containers/bad-new-cid") ||
			!strings.Contains(joined, "POST /containers/old-cid/rename?name=my-app") ||
			!strings.Contains(joined, "POST /containers/old-cid/start") {
			t.Fatalf("expected rollback sequence (delete bad, rename old back, restart old), got: %s", joined)
		}
	})
}

func TestWave5ANetworksVolumesRegistriesAndExportImport(t *testing.T) {
	ctrl := &fakeDockerControl{
		handler: func(call recordedDockerCall) (int32, string, []byte) {
			switch {
			case call.Method == http.MethodGet && call.Path == "/networks":
				return 200, "application/json", []byte(`[{"Id":"net1","Name":"custom-net","Driver":"bridge","Scope":"local","IPAM":{"Config":[{"Subnet":"172.30.0.0/16","Gateway":"172.30.0.1"}]}}]`)
			case call.Method == http.MethodPost && call.Path == "/networks/create":
				return 201, "application/json", []byte(`{"Id":"net2"}`)
			case call.Method == http.MethodDelete && call.Path == "/networks/net2":
				return 204, "", nil
			case call.Method == http.MethodGet && call.Path == "/volumes":
				return 200, "application/json", []byte(`{"Volumes":[{"Name":"vol1","Driver":"local","Mountpoint":"/var/lib/docker/volumes/vol1/_data","UsageData":{"Size":1024,"RefCount":1}}]}`)
			case call.Method == http.MethodPost && call.Path == "/volumes/create":
				return 201, "application/json", []byte(`{"Name":"vol2","Driver":"local"}`)
			case call.Method == http.MethodDelete && call.Path == "/volumes/vol2":
				return 204, "", nil
			case call.Method == http.MethodPost && (call.Path == "/volumes/prune" || strings.HasPrefix(call.Path, "/volumes/prune?")):
				if strings.Contains(call.Path, "filters=%7B%22all%22%3A%5B%22true%22%5D%7D") {
					return 200, "application/json", []byte(`{"VolumesDeleted":["dangling1","named-unused"],"SpaceReclaimed":8192}`)
				}
				return 200, "application/json", []byte(`{"VolumesDeleted":["dangling1"],"SpaceReclaimed":4096}`)
			case call.Method == http.MethodPost && strings.HasPrefix(call.Path, "/images/create"):
				return 200, "application/json", []byte("{\"status\":\"Downloaded newer image\"}\n")
			case call.Method == http.MethodGet && strings.HasSuffix(call.Path, "/get"):
				return 200, "application/x-tar", []byte("TARBYTES")
			case call.Method == http.MethodPost && strings.HasPrefix(call.Path, "/images/load"):
				return 200, "application/json", []byte("{\"stream\":\"Loaded image: alpine:3.20\\n\"}\n")
			default:
				return 404, "application/json", []byte(`{"message":"not found"}`)
			}
		},
	}

	c := New(ctrl)
	ctx := context.Background()

	nets, err := c.Networks(ctx)
	if err != nil || len(nets) != 1 || nets[0].Subnet != "172.30.0.0/16" {
		t.Fatalf("Networks failed: %+v err=%v", nets, err)
	}
	nid, err := c.CreateNetwork(ctx, CreateNetworkRequest{Name: "app-net", Driver: "bridge", Subnet: "172.31.0.0/16"})
	if err != nil || nid != "net2" {
		t.Fatalf("CreateNetwork failed: id=%q err=%v", nid, err)
	}
	if err := c.RemoveNetwork(ctx, "net2"); err != nil {
		t.Fatalf("RemoveNetwork failed: %v", err)
	}

	vols, err := c.Volumes(ctx)
	if err != nil || len(vols) != 1 || !vols[0].InUse {
		t.Fatalf("Volumes failed: %+v err=%v", vols, err)
	}
	if v, err := c.CreateVolume(ctx, CreateVolumeRequest{Name: "vol2"}); err != nil || v.Name != "vol2" {
		t.Fatalf("CreateVolume failed: %+v err=%v", v, err)
	}
	if err := c.RemoveVolume(ctx, "vol2", false); err != nil {
		t.Fatalf("RemoveVolume failed: %v", err)
	}
	pruned, err := c.PruneVolumes(ctx)
	if err != nil || pruned.SpaceReclaimed != 4096 || len(pruned.VolumesDeleted) != 1 {
		t.Fatalf("PruneVolumes failed: %+v err=%v", pruned, err)
	}
	prunedAll, err := c.PruneVolumes(ctx, true)
	if err != nil || prunedAll.SpaceReclaimed != 8192 || len(prunedAll.VolumesDeleted) != 2 {
		t.Fatalf("PruneVolumes(all=true) failed: %+v err=%v", prunedAll, err)
	}

	// Verify X-Registry-Auth header encoding and propagation on pull.
	authHdr, err := RegistryAuthHeader("registry.example.com", "alice", "s3cr3t!", "alice@example.com")
	if err != nil {
		t.Fatalf("RegistryAuthHeader failed: %v", err)
	}
	decoded, err := base64.URLEncoding.DecodeString(authHdr)
	if err != nil {
		t.Fatalf("decode auth header: %v", err)
	}
	var authMap map[string]string
	_ = json.Unmarshal(decoded, &authMap)
	if authMap["username"] != "alice" || authMap["password"] != "s3cr3t!" {
		t.Fatalf("unexpected decoded auth: %+v", authMap)
	}
	if err := c.PullWithAuth(ctx, "registry.example.com/team/app:v1", authHdr, nil); err != nil {
		t.Fatalf("PullWithAuth failed: %v", err)
	}
	foundAuth := false
	for _, call := range ctrl.calls {
		if strings.HasPrefix(call.Path, "/images/create") && call.RegistryAuth == authHdr {
			foundAuth = true
		}
	}
	if !foundAuth {
		t.Fatal("expected PullWithAuth to propagate x-registry-auth metadata")
	}

	// Verify export & import.
	st, err := c.ExportImage(ctx, "alpine:3.20")
	if err != nil {
		t.Fatalf("ExportImage failed: %v", err)
	}
	raw, err := st.ReadAll()
	if err != nil || string(raw) != "TARBYTES" {
		t.Fatalf("unexpected exported tar: %q err=%v", string(raw), err)
	}
	lines, err := c.ImportImage(ctx, []byte("TARBYTES"))
	if err != nil || len(lines) != 1 || !strings.Contains(lines[0], "alpine:3.20") {
		t.Fatalf("ImportImage failed: %+v err=%v", lines, err)
	}
}
