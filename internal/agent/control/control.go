// Package control implements AgentControlService: the operations the server
// can invoke on this host (terminal, files, ...).
package control

import (
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"os/user"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
)

type Service struct {
	agentv1.UnimplementedAgentControlServiceServer
	log      *slog.Logger
	trashDir string
}

func New(log *slog.Logger) *Service {
	return &Service{log: log}
}

// SetTrashDir overrides the recycle-bin storage root (defaults to
// /var/lib/opshub/trash). Primarily used in tests.
func (s *Service) SetTrashDir(dir string) {
	if s != nil {
		s.trashDir = dir
	}
}

// toStatus maps filesystem errors to gRPC status codes.
func toStatus(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, fs.ErrPermission):
		return status.Error(codes.PermissionDenied, err.Error())
	case errors.Is(err, fs.ErrExist):
		return status.Error(codes.AlreadyExists, err.Error())
	}
	return status.Error(codes.Internal, err.Error())
}

func homeDir() string {
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return h
	}
	if u, err := user.Current(); err == nil && u.HomeDir != "" {
		return u.HomeDir
	}
	return "/"
}

// loginShell picks the shell for terminals: $SHELL, then the user's entry in
// /etc/passwd, then bash, then sh.
func loginShell() string {
	if s := os.Getenv("SHELL"); s != "" {
		return s
	}
	if u, err := user.Current(); err == nil {
		if b, err := os.ReadFile("/etc/passwd"); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				f := strings.Split(line, ":")
				if len(f) >= 7 && f[0] == u.Username && f[6] != "" {
					if _, err := os.Stat(f[6]); err == nil {
						return f[6]
					}
				}
			}
		}
	}
	for _, s := range []string{"/bin/bash", "/usr/bin/bash", "/bin/sh"} {
		if _, err := os.Stat(s); err == nil {
			return s
		}
	}
	return "/bin/sh"
}
