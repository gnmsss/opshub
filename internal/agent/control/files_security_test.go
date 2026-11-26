package control

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
)

type fakeWriteFileStream struct {
	grpc.ServerStream
	reqs []*agentv1.WriteFileRequest
	idx  int
	resp *agentv1.WriteFileResponse
}

func (s *fakeWriteFileStream) Recv() (*agentv1.WriteFileRequest, error) {
	if s.idx >= len(s.reqs) {
		return nil, io.EOF
	}
	r := s.reqs[s.idx]
	s.idx++
	return r, nil
}

func (s *fakeWriteFileStream) SendAndClose(resp *agentv1.WriteFileResponse) error {
	s.resp = resp
	return nil
}

func TestProtectedPathsBlockSymlinkEscape(t *testing.T) {
	svc := New(slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx := context.Background()
	work := t.TempDir()

	// Create symlinks targeting protected system paths.
	linkEtc := filepath.Join(work, "link-etc")
	if err := os.Symlink("/etc", linkEtc); err != nil {
		t.Fatal(err)
	}
	linkRoot := filepath.Join(work, "link-root")
	if err := os.Symlink("/", linkRoot); err != nil {
		t.Fatal(err)
	}
	linkUsr := filepath.Join(work, "link-usr")
	if err := os.Symlink("/usr", linkUsr); err != nil {
		t.Fatal(err)
	}
	danglingEtc := filepath.Join(work, "dangling-etc")
	if err := os.Symlink("/etc/opshub-nonexistent-escape-target", danglingEtc); err != nil {
		t.Fatal(err)
	}
	normalFile := filepath.Join(work, "normal.txt")
	if err := os.WriteFile(normalFile, []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Remove must reject direct protected paths, symlinks to protected paths, and symlink escapes into /etc.
	for _, p := range []string{"/", "/etc", "/usr", linkEtc, linkRoot, linkUsr, filepath.Join(linkEtc, "hosts"), danglingEtc} {
		_, err := svc.Remove(ctx, &agentv1.RemoveRequest{Paths: []string{p}})
		if status.Code(err) != codes.PermissionDenied {
			t.Errorf("Remove(%q): expected PermissionDenied, got %v", p, err)
		}
	}

	// 2. Rename must reject both protected/escaped source and destination.
	for _, pair := range [][2]string{
		{"/etc", filepath.Join(work, "moved")},
		{linkEtc, filepath.Join(work, "moved")},
		{linkRoot, filepath.Join(work, "moved")},
		{normalFile, linkEtc},
		{normalFile, filepath.Join(linkEtc, "evil.conf")},
		{normalFile, danglingEtc},
	} {
		_, err := svc.Rename(ctx, &agentv1.RenameRequest{From: pair[0], To: pair[1]})
		if status.Code(err) != codes.PermissionDenied {
			t.Errorf("Rename(%q -> %q): expected PermissionDenied, got %v", pair[0], pair[1], err)
		}
	}

	// 3. Chmod must reject protected paths and symlink escapes.
	for _, p := range []string{"/", "/etc", linkEtc, linkUsr, filepath.Join(linkEtc, "hosts"), danglingEtc} {
		_, err := svc.Chmod(ctx, &agentv1.ChmodRequest{Path: p, Mode: 0o777})
		if status.Code(err) != codes.PermissionDenied {
			t.Errorf("Chmod(%q): expected PermissionDenied, got %v", p, err)
		}
	}

	// 4. WriteFile must reject protected paths and symlink escapes.
	for _, p := range []string{"/etc", linkEtc, linkRoot, filepath.Join(linkEtc, "pwn.conf"), danglingEtc} {
		stream := &fakeWriteFileStream{
			reqs: []*agentv1.WriteFileRequest{
				{Payload: &agentv1.WriteFileRequest_Header{Header: &agentv1.WriteFileHeader{Path: p, Overwrite: true}}},
				{Payload: &agentv1.WriteFileRequest_Data{Data: []byte("evil")}},
			},
		}
		err := svc.WriteFile(stream)
		if status.Code(err) != codes.PermissionDenied {
			t.Errorf("WriteFile(%q): expected PermissionDenied, got %v", p, err)
		}
	}

	// 5. Legitimate operations inside workspace must still work!
	legitFile := filepath.Join(work, "hello.txt")
	stream := &fakeWriteFileStream{
		reqs: []*agentv1.WriteFileRequest{
			{Payload: &agentv1.WriteFileRequest_Header{Header: &agentv1.WriteFileHeader{Path: legitFile, Mode: 0o644, Overwrite: true}}},
			{Payload: &agentv1.WriteFileRequest_Data{Data: []byte("hello world")}},
		},
	}
	if err := svc.WriteFile(stream); err != nil {
		t.Fatalf("legitimate WriteFile failed: %v", err)
	}
	if _, err := svc.Chmod(ctx, &agentv1.ChmodRequest{Path: legitFile, Mode: 0o600}); err != nil {
		t.Fatalf("legitimate Chmod failed: %v", err)
	}
	renamedFile := filepath.Join(work, "hello2.txt")
	if _, err := svc.Rename(ctx, &agentv1.RenameRequest{From: legitFile, To: renamedFile}); err != nil {
		t.Fatalf("legitimate Rename failed: %v", err)
	}
	if _, err := svc.Remove(ctx, &agentv1.RemoveRequest{Paths: []string{renamedFile}}); err != nil {
		t.Fatalf("legitimate Remove failed: %v", err)
	}
}

func TestProtectedSubpathsBlockCriticalSystemFilesAndPreserveOpsPaths(t *testing.T) {
	svc := New(slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx := context.Background()
	work := t.TempDir()
	normalFile := filepath.Join(work, "dummy.txt")
	if err := os.WriteFile(normalFile, []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}

	blocked := []string{
		"/etc/shadow",
		"/etc/gshadow",
		"/etc/passwd",
		"/etc/group",
		"/etc/sudoers",
		"/etc/sudoers.d",
		"/etc/sudoers.d/opshub",
		"/etc/ssh/sshd_config",
		"/etc/ssh/sshd_config.d",
		"/etc/ssh/sshd_config.d/99-custom.conf",
		"/etc/hosts",
		"/etc/fstab",
		"/etc/opshub",
		"/etc/opshub/agent.json",
		"/etc/opshub/certs/site-5/fullchain.pem",
		"/boot/vmlinuz",
		"/proc/1/status",
		"/sys/kernel/hostname",
		"/dev/null",
		"/bin/sh",
		"/sbin/init",
		"/usr/bin/env",
		"/usr/sbin/sshd",
		"/lib/libc.so.6",
		"/lib64/ld-linux-x86-64.so.2",
	}

	for _, p := range blocked {
		if _, err := svc.Remove(ctx, &agentv1.RemoveRequest{Paths: []string{p}}); status.Code(err) != codes.PermissionDenied {
			t.Errorf("Remove(%q): expected PermissionDenied, got %v", p, err)
		}
		if _, err := svc.Chmod(ctx, &agentv1.ChmodRequest{Path: p, Mode: 0o644}); status.Code(err) != codes.PermissionDenied {
			t.Errorf("Chmod(%q): expected PermissionDenied, got %v", p, err)
		}
		if _, err := svc.Rename(ctx, &agentv1.RenameRequest{From: p, To: filepath.Join(work, "moved")}); status.Code(err) != codes.PermissionDenied {
			t.Errorf("Rename(%q -> work): expected PermissionDenied, got %v", p, err)
		}
		if _, err := svc.Rename(ctx, &agentv1.RenameRequest{From: normalFile, To: p}); status.Code(err) != codes.PermissionDenied {
			t.Errorf("Rename(work -> %q): expected PermissionDenied, got %v", p, err)
		}
	}

	// Legitimate ops paths must NOT be rejected by checkProtectedPath.
	allowed := []string{
		"/etc/nginx/conf.d/example.conf",
		"/etc/nginx/opshub-certs/site-5/fullchain.pem",
		"/etc/nginx/opshub-certs/site-5/privkey.pem",
		"/etc/systemd/system/myapp.service",
		"/etc/php/8.3/fpm/php.ini",
		"/www/wwwroot/example.com/index.html",
		"/opt/opshub/apps/demo/docker-compose.yml",
		"/var/www/html/index.html",
		filepath.Join(work, "allowed.conf"),
	}
	for _, p := range allowed {
		if err := checkProtectedPath(p); err != nil {
			t.Errorf("checkProtectedPath(%q) unexpectedly blocked legitimate ops path: %v", p, err)
		}
	}
}
