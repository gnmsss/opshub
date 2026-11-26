package docker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
)

type projectIdentityLabel struct {
	name, dir, files string
}

type projectIdentityFixture struct {
	agentv1.AgentControlServiceClient
	t          *testing.T
	rows       []projectIdentityLabel
	calls      []*agentv1.ExecRequest
	reads      int
	standalone bool
}

func (f *projectIdentityFixture) Docker(_ context.Context, req *agentv1.DockerRequest, _ ...grpc.CallOption) (agentv1.AgentControlService_DockerClient, error) {
	f.reads++
	if req.GetMethod() != http.MethodGet || req.GetPath() != "/containers/json?all=1" || len(req.GetBody()) != 0 {
		f.t.Fatal("unexpected Engine discovery request")
	}
	type row struct{ Labels map[string]string }
	list := make([]row, 0, len(f.rows))
	for _, r := range f.rows {
		list = append(list, row{map[string]string{
			labelProject: r.name, labelWorkingDir: r.dir, labelConfigs: r.files,
		}})
	}
	b, err := json.Marshal(list)
	if err != nil {
		f.t.Fatal(err)
	}
	return &syntheticLogStream{packets: []*agentv1.DockerResponse{{Status: 200, Data: b}}, trailer: io.EOF}, nil
}

func (f *projectIdentityFixture) Exec(_ context.Context, req *agentv1.ExecRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.ExecResponse], error) {
	f.calls = append(f.calls, req)
	if f.standalone && slices.Equal(req.GetArgv(), []string{"docker", "compose", "version"}) {
		return nil, status.Error(codes.NotFound, "synthetic plugin unavailable")
	}
	return &composeReceiptStream{frames: []*agentv1.ExecResponse{composeExit(0)}, final: io.EOF}, nil
}

func TestComposeProjectRejectsMissingAndConflictingObservedLabels(t *testing.T) {
	const files = "/first/location/base yml,/other/override.yml"
	good := projectIdentityLabel{"shared", "/fixture/different directory", files}
	wrongDir := projectIdentityLabel{"shared", "/different", files}
	reordered := projectIdentityLabel{"shared", good.dir, "/other/override.yml,/first/location/base yml"}
	blank := projectIdentityLabel{name: "shared"}
	sameDir := func(files string) projectIdentityLabel { return projectIdentityLabel{"shared", good.dir, files} }
	for _, tc := range []struct {
		name            string
		rows            []projectIdentityLabel
		invalid, absent bool
	}{
		{"multiple matching", []projectIdentityLabel{good, good, {"elsewhere", "", ""}}, false, false},
		{"missing directory and files first", []projectIdentityLabel{blank, good}, true, false},
		{"missing directory and files last", []projectIdentityLabel{good, blank}, true, false},
		{"missing directory only", []projectIdentityLabel{{"shared", "", files}}, true, false},
		{"missing file list only", []projectIdentityLabel{sameDir("")}, true, false},
		{"different directory", []projectIdentityLabel{good, wrongDir}, true, false},
		{"different files", []projectIdentityLabel{good, sameDir("/different.yml")}, true, false},
		{"reordered files", []projectIdentityLabel{good, reordered}, true, false},
		{"relative directory", []projectIdentityLabel{{"shared", "fixtures", files}}, true, false},
		{"noncanonical directory", []projectIdentityLabel{{"shared", "/fixtures/../elsewhere", files}}, true, false},
		{"double separators", []projectIdentityLabel{sameDir("/fixtures//compose.yml")}, true, false},
		{"implicit stdin", []projectIdentityLabel{sameDir("-")}, true, false},
		{"invalid empty component", []projectIdentityLabel{sameDir(files + ",")}, true, false},
		{"cannot split comma in name", []projectIdentityLabel{sameDir("/fixture/com,pose.yml")}, true, false},
		{"remote URL", []projectIdentityLabel{sameDir("oci://fixture.example.test/source")}, true, false},
		{"cannot trim", []projectIdentityLabel{sameDir(files + ", /space.yml")}, true, false},
		{"control character", []projectIdentityLabel{sameDir("/path\n/config.yml")}, true, false},
		{"config cannot be root directory", []projectIdentityLabel{sameDir("/")}, true, false},
		{"oversized list", []projectIdentityLabel{sameDir(strings.Repeat("/name,", 65) + "/last")}, true, false},
		{"no matching name", []projectIdentityLabel{{"elsewhere", "", ""}}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &projectIdentityFixture{t: t, rows: tc.rows}
			p, err := New(f).Project(t.Context(), "shared")
			if tc.invalid {
				if p != nil || !errors.Is(err, ErrComposeProjectIdentity) {
					t.Fatal("incomplete or disputed labels were accepted")
				}
			} else if tc.absent {
				if p != nil || err == nil || errors.Is(err, ErrComposeProjectIdentity) {
					t.Fatal("missing project misclassified")
				}
			} else if err != nil || p.WorkingDir != good.dir || !slices.Equal(p.ConfigFiles, strings.Split(files, ",")) {
				t.Fatal("ordered, consistent label identity not preserved")
			}
			if f.reads != 1 || len(f.calls) != 0 {
				t.Fatal("discovery performed more than one read or called Compose")
			}
		})
	}
}

func TestGuardedComposeUsesExplicitOrderedProjectArgumentsOnly(t *testing.T) {
	for _, standalone := range []bool{false, true} {
		f := &projectIdentityFixture{t: t, standalone: standalone}
		dir := "/fixtures/working dir"
		first, second := "/other/place/base.yml", "/other/place/override.yml"
		p := &Project{"shared", dir, []string{first, second}}
		for _, bad := range []*Project{nil, {"shared", "", []string{first}}, {"shared", dir, nil}, {"shared", dir, []string{"-"}}} {
			if run, err := PrepareGuardedCompose(t.Context(), f, bad); run != nil || !errors.Is(err, ErrComposeProjectIdentity) {
				t.Fatal("invalid project reached CLI")
			}
		}
		if len(f.calls) != 0 {
			t.Fatal("invalid project triggered CLI probe")
		}
		run, err := PrepareGuardedCompose(t.Context(), f, p)
		if err != nil {
			t.Fatal(err)
		}
		p.WorkingDir = "/changed"
		p.ConfigFiles[0] = "/changed.yml"
		if err := run(t.Context(), []string{"up", "-d"}, nil); err != nil {
			t.Fatal(err)
		}
		got := f.calls[len(f.calls)-1]
		base := []string{"docker", "compose"}
		if standalone {
			base = []string{"docker-compose"}
		}
		wanted := append(base, "-p", "shared", "--project-directory", dir, "-f", first, "-f", second, "up", "-d")
		if !slices.Equal(got.GetArgv(), wanted) || got.GetDir() != dir {
			t.Fatal("CLI working context or file ordering did not match recorded identity")
		}
	}
	f := &projectIdentityFixture{t: t}
	explicit := &Project{"app", "/fixtures", []string{"/fixtures/app.yml"}}
	if err := Compose(t.Context(), f, explicit, []string{"up", "-d"}, nil); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 2 || !slices.Equal(f.calls[1].GetArgv(), []string{"docker", "compose", "-p", "app", "-f", "/fixtures/app.yml", "up", "-d"}) {
		t.Fatal("internal app/Nginx runner arguments changed")
	}
}
