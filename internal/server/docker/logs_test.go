package docker

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"testing"

	"google.golang.org/grpc"

	agentv1 "opshub/gen/opshub/agent/v1"
)

type syntheticLogsControl struct {
	agentv1.AgentControlServiceClient
	t       *testing.T
	tty     bool
	chunks  [][]byte
	trailer error
	calls   int
	logCtx  context.Context
}

type syntheticLogStream struct {
	agentv1.AgentControlService_DockerClient
	packets []*agentv1.DockerResponse
	trailer error
}

func (s *syntheticLogStream) Recv() (*agentv1.DockerResponse, error) {
	if len(s.packets) == 0 {
		return nil, s.trailer
	}
	v := s.packets[0]
	s.packets = s.packets[1:]
	return v, nil
}

func (f *syntheticLogsControl) Docker(ctx context.Context, req *agentv1.DockerRequest, _ ...grpc.CallOption) (agentv1.AgentControlService_DockerClient, error) {
	f.t.Helper()
	f.calls++
	if req.GetMethod() != http.MethodGet || len(req.GetBody()) != 0 {
		f.t.Fatal("log read unexpectedly used a mutation")
	}
	v := &syntheticLogStream{trailer: io.EOF}
	packet := &agentv1.DockerResponse{Status: 200}
	v.packets = []*agentv1.DockerResponse{packet}
	switch req.GetPath() {
	case "/containers/synthetic/json":
		if f.calls != 1 {
			f.t.Fatal("inspect retried or out of order")
		}
		packet.Data = []byte(`{"Config":{"Tty":false}}`)
		if f.tty {
			packet.Data = []byte(`{"Config":{"Tty":true}}`)
		}
	case "/containers/synthetic/logs?follow=1&stderr=1&stdout=1&tail=100":
		if f.calls != 2 {
			f.t.Fatal("logs retried or out of order")
		}
		f.logCtx = ctx
		if f.trailer != nil {
			v.trailer = f.trailer
		}
		for _, b := range f.chunks {
			v.packets = append(v.packets, &agentv1.DockerResponse{Data: b})
		}
	default:
		f.t.Fatal("unexpected test request")
	}
	return v, nil
}

func syntheticLogFrame(stream byte, data []byte) []byte {
	b := make([]byte, 8+len(data))
	b[0] = stream
	binary.BigEndian.PutUint32(b[4:8], uint32(len(data)))
	copy(b[8:], data)
	return b
}

func TestDockerLogsExactFramingAndTruncation(t *testing.T) {
	first := syntheticLogFrame(1, []byte("first\n"))
	second := syntheticLogFrame(2, []byte("second\n"))
	tooLarge := syntheticLogFrame(1, nil)
	binary.BigEndian.PutUint32(tooLarge[4:8], maxDockerLogFrame+1)
	transportErr := errors.New("synthetic broken transport")
	for _, c := range []struct {
		name       string
		chunks     [][]byte
		trailer    error
		tty        bool
		err        error
		want       string
		wantFrames int
	}{
		{name: "clean-boundary", chunks: [][]byte{first[:3], nil, first[3:7], first[7:], second}, want: "first\nsecond\n", wantFrames: 2},
		{name: "clean-empty"},
		{name: "clean-zero-length-frame", chunks: [][]byte{syntheticLogFrame(1, nil)}, wantFrames: 1},
		{name: "partial-header-only", chunks: [][]byte{second[:1]}, err: ErrLogStreamTruncated},
		{name: "partial-header-after-complete", chunks: [][]byte{first, second[:7]}, err: ErrLogStreamTruncated, want: "first\n", wantFrames: 1},
		{name: "partial-payload-after-complete", chunks: [][]byte{first, second[:8], second[8 : len(second)-1]}, err: ErrLogStreamTruncated, want: "first\n", wantFrames: 1},
		{name: "missing-payload", chunks: [][]byte{first, second[:8]}, err: ErrLogStreamTruncated, want: "first\n", wantFrames: 1},
		{name: "oversize-before-buffering", chunks: [][]byte{first, tooLarge}, err: ErrLogFrameTooLarge, want: "first\n", wantFrames: 1},
		{name: "non-eof-error-after-valid", chunks: [][]byte{first, second[:3]}, trailer: transportErr, err: transportErr, want: "first\n", wantFrames: 1},
		{name: "tty-bytes-no-framing", chunks: [][]byte{{0, 0xff, 0}, []byte("line")}, tty: true, want: "\x00\xff\x00line", wantFrames: 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctrl := &syntheticLogsControl{t: t, tty: c.tty, chunks: c.chunks, trailer: c.trailer}
			var output bytes.Buffer
			published := 0
			err := New(ctrl).Logs(t.Context(), "synthetic", 100, true, func(p []byte) error {
				published++
				_, err := output.Write(p)
				return err
			})
			if !errors.Is(err, c.err) || output.String() != c.want || published != c.wantFrames || ctrl.calls != 2 ||
				ctrl.logCtx == nil || ctrl.logCtx.Err() != context.Canceled {
				t.Fatalf("unexpected output, result, retry or stream lifetime: result=%v count=%d", err, published)
			}
		})
	}
}

func TestDockerLogsWriterFailureKeepsFirstError(t *testing.T) {
	ctrl := &syntheticLogsControl{t: t, chunks: [][]byte{syntheticLogFrame(1, []byte("valid")), {1, 0, 0}}}
	want := errors.New("synthetic consumer closed")
	if err := New(ctrl).Logs(t.Context(), "synthetic", 100, true, func([]byte) error { return want }); err != want || ctrl.calls != 2 {
		t.Fatal("write error must end stream without retry or a replacement result")
	}
}
