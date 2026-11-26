// Package server holds wiring shared by cmd/server and integration tests.
package server

import (
	"net/http"
	"strings"

	"google.golang.org/grpc"
)

// Handler routes gRPC (agents; HTTP/2 + application/grpc) to grpcSrv and
// everything else (browser) to web, so both share one port.
func Handler(grpcSrv *grpc.Server, web http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor == 2 && strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
			grpcSrv.ServeHTTP(w, r)
			return
		}
		web.ServeHTTP(w, r)
	})
}

// Protocols enables HTTP/1.1, HTTP/2 over TLS, and cleartext HTTP/2 (h2c)
// for agents connecting over plain HTTP (dev, or behind a TLS-terminating LB).
func Protocols() *http.Protocols {
	var p http.Protocols
	p.SetHTTP1(true)
	p.SetHTTP2(true)
	p.SetUnencryptedHTTP2(true)
	return &p
}
