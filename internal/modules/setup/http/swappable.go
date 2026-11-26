// Package http provides the Setup Mode HTTP endpoints and the top-level
// atomic SwappableHandler for zero-restart transitions into Normal Mode.
package http

import (
	"net/http"
	"sync/atomic"
)

// SwappableHandler wraps an http.Handler behind an atomic.Pointer so the
// server can transition atomically from Setup Mode to full Normal Mode
// (HTTP + gRPC) without dropping the listening socket.
type SwappableHandler struct {
	current atomic.Pointer[http.Handler]
}

// NewSwappableHandler constructs a SwappableHandler initialized with initial.
func NewSwappableHandler(initial http.Handler) *SwappableHandler {
	h := &SwappableHandler{}
	if initial != nil {
		h.current.Store(&initial)
	}
	return h
}

// Swap atomically replaces the active handler for all subsequent requests.
func (s *SwappableHandler) Swap(next http.Handler) {
	if s == nil || next == nil {
		return
	}
	s.current.Store(&next)
}

// ServeHTTP delegates to the currently active handler.
func (s *SwappableHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s == nil {
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}
	ptr := s.current.Load()
	if ptr == nil || *ptr == nil {
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}
	(*ptr).ServeHTTP(w, r)
}
