package control

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
)

type writeNoClobberStream struct {
	grpc.ServerStream
	t    *testing.T
	path string
	n    int
}

func (s *writeNoClobberStream) Recv() (*agentv1.WriteFileRequest, error) {
	s.n++
	switch s.n {
	case 1:
		return &agentv1.WriteFileRequest{Payload: &agentv1.WriteFileRequest_Header{
			Header: &agentv1.WriteFileHeader{Path: s.path, Mode: 0o644},
		}}, nil
	case 2:
		if err := os.WriteFile(s.path, []byte("manual config"), 0o600); err != nil {
			s.t.Fatal(err)
		}
		return &agentv1.WriteFileRequest{Payload: &agentv1.WriteFileRequest_Data{Data: []byte("managed")}}, nil
	default:
		return nil, io.EOF
	}
}

func (s *writeNoClobberStream) SendAndClose(*agentv1.WriteFileResponse) error {
	s.t.Fatal("published over a concurrently created file")
	return nil
}

func TestWriteNewConfigDoesNotClobberConcurrentFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "opshub-example.conf")
	s := New(nil)
	if err := s.WriteFile(&writeNoClobberStream{t: t, path: p}); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("expected existing-file rejection, got %v", err)
	}
	data, err := os.ReadFile(p)
	if err != nil || string(data) != "manual config" {
		t.Fatalf("concurrent file changed: %q, %v", data, err)
	}
}
