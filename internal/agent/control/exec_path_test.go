package control

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	agentv1 "opshub/gen/opshub/agent/v1"
)

func TestExecPathCompletesWithoutReplacingUserPrecedence(t *testing.T) {
	for _, input := range [][]string{nil, {"PATH="}, {"PATH=/custom/bin:/usr/bin"}, {"PATH=/ignored", "PATH=/custom/bin:/usr/local/sbin"}} {
		env := completeExecEnv(input)
		var p string
		for _, v := range env {
			if strings.HasPrefix(v, "PATH=") {
				p = strings.TrimPrefix(v, "PATH=")
			}
		}
		for _, dir := range strings.Split(standardPath, ":") {
			if !slices.Contains(filepath.SplitList(p), dir) {
				t.Fatalf("missing %s in %s", dir, p)
			}
		}
		if len(input) > 0 && strings.Contains(input[len(input)-1], "/custom/bin") && !strings.HasPrefix(p, "/custom/bin:") {
			t.Fatalf("user precedence lost: %s", p)
		}
		if !slices.Equal(completeExecEnv(env), env) {
			t.Fatal("completion not idempotent")
		}
	}
	t.Setenv("PATH", "/custom/bin")
	var p string
	for _, v := range terminalEnv() {
		if strings.HasPrefix(v, "PATH=") {
			p = v
		}
	}
	if !strings.HasPrefix(p, "PATH=/custom/bin:") || !strings.Contains(p, "/usr/sbin") {
		t.Fatal(p)
	}
}

func TestExecRelativeExecutableUsesRequestDirectory(t *testing.T) {
	target := t.TempDir()
	cwd := t.TempDir()
	t.Chdir(cwd)
	if err := os.WriteFile(filepath.Join(cwd, "script.sh"), []byte("#!/bin/sh\necho wrong-cwd\n"), 0755); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(target, "script.sh")
	svc := newTestControlService(t)
	for _, tc := range []struct {
		name string
		mode os.FileMode
		want codes.Code
	}{{"executable", 0755, codes.OK}, {"denied", 0644, codes.PermissionDenied}, {"missing", 0, codes.NotFound}} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.mode == 0 {
				if err := os.Remove(binary); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.WriteFile(binary, []byte("#!/bin/sh\necho correct-dir\n"), tc.mode); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(binary, tc.mode); err != nil {
					t.Fatal(err)
				}
			}
			stream := &fakeExecStream{ctx: t.Context()}
			err := svc.Exec(&agentv1.ExecRequest{Argv: []string{"./script.sh"}, Dir: target, TimeoutSeconds: 10}, stream)
			if status.Code(err) != tc.want {
				t.Fatal(err)
			}
			if tc.want == codes.OK {
				var out string
				for _, m := range stream.msgs {
					out += string(m.GetStdout())
				}
				if out != "correct-dir\n" {
					t.Fatal(out)
				}
			}
		})
	}
	// Preserve Go's ErrDot policy for bare commands found in relative PATH entries.
	_, err := resolveExecutable("script.sh", "", []string{"PATH=."})
	if !errors.Is(err, exec.ErrDot) {
		t.Fatal(err)
	}
}

func TestExecUsesRequestPathBeforeCommandConstruction(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "item121-probe")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nprintf 'resolved:%s' \"$PATH\"\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", "/deliberately-missing")
	stream := &fakeExecStream{ctx: context.Background()}
	svc := newTestControlService(t)
	err := svc.Exec(&agentv1.ExecRequest{Argv: []string{"item121-probe"}, Env: []string{"PATH=" + dir}, TimeoutSeconds: 10}, stream)
	if err != nil {
		t.Fatal(err)
	}
	var out string
	for _, msg := range stream.msgs {
		out += string(msg.GetStdout())
	}
	if !strings.HasPrefix(out, "resolved:"+dir+":") || !strings.Contains(out, "/usr/local/sbin") || !strings.Contains(out, "/usr/sbin") {
		t.Fatal(out)
	}
	// The executable itself must be found through appended standard paths even
	// when both ambient PATH and the explicit child PATH lack system directories.
	stream = &fakeExecStream{ctx: context.Background()}
	if err = svc.Exec(&agentv1.ExecRequest{Argv: []string{"sh", "-c", "exit 0"}, Env: []string{"PATH=/missing-child-path"}, TimeoutSeconds: 10}, stream); err != nil {
		t.Fatal("completed PATH was not used by lookup", err)
	}
}

func TestExecutableLookupReportsDeniedSeparatelyAndBuiltinReturnsActualPath(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "nginx")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nexit 0\n"), 0644); err != nil {
		t.Fatal(err)
	}
	_, err := resolveExecutable("nginx", "", []string{"PATH=" + dir})
	if status.Code(execStartStatus(err)) != codes.PermissionDenied {
		t.Fatal(err)
	}
	_, err = resolveExecutable("missing-item121", "", []string{"PATH=" + dir})
	if status.Code(execStartStatus(err)) != codes.NotFound {
		t.Fatal(err)
	}
	if err = os.Chmod(binary, 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	stream := &fakeExecStream{ctx: context.Background()}
	if err = newTestControlService(t).Exec(&agentv1.ExecRequest{Argv: []string{BuiltinFileOpsCmd, "resolve_executable"}, Stdin: []byte(`{"name":"nginx"}`)}, stream); err != nil {
		t.Fatal(err)
	}
	var found struct {
		Path string `json:"path"`
	}
	if len(stream.msgs) != 2 || json.Unmarshal(stream.msgs[0].GetStdout(), &found) != nil || found.Path != binary {
		t.Fatal(stream.msgs)
	}
}
