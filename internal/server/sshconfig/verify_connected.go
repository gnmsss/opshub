package sshconfig

import (
	"context"
	"errors"
	"net"
	"reflect"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

type VerificationStatus string

const (
	VerificationAuthenticatedClosed VerificationStatus = "authenticated_then_closed"
	VerificationInvalidInput        VerificationStatus = "invalid_input"
	VerificationCanceled            VerificationStatus = "canceled"
	VerificationDeadline            VerificationStatus = "deadline_exceeded"
	VerificationPinMismatch         VerificationStatus = "pin_mismatch"
	VerificationFailed              VerificationStatus = "verification_failed"
	VerificationClosureUnknown      VerificationStatus = "closure_unknown"
)

type verificationOwnedConn struct {
	net.Conn
	once       sync.Once
	closeError error
}

func (c *verificationOwnedConn) Close() error {
	c.once.Do(func() { c.closeError = c.Conn.Close() })
	return c.closeError
}
func verificationContext(ctx context.Context) VerificationStatus {
	if ctx.Err() == context.DeadlineExceeded {
		return VerificationDeadline
	}
	if ctx.Err() != nil {
		return VerificationCanceled
	}
	if d, ok := ctx.Deadline(); ok && !time.Now().Before(d) {
		return VerificationDeadline
	}
	return ""
}

// VerifyConnected exclusively consumes an already-connected stream and always
// closes it, including invalid-input paths. It neither dials nor authorizes a
// target/session, and exposes no SSH Conn, channel, request or command surface.
// The caller must supply a genuine net.Conn whose Close unblocks I/O and whose
// deadline methods honor the net.Conn contract. Arbitrary hostile implementations
// cannot be made time-bounded here. Nil (including typed-nil) has nothing to close.
// A returned result is a historical observation, not permission for future work.
func VerifyConnected(ctx context.Context, connected net.Conn, saved Validated, credential string) (status VerificationStatus) {
	if connected == nil {
		return VerificationInvalidInput
	}
	v := reflect.ValueOf(connected)
	switch v.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan, reflect.Interface:
		if v.IsNil() {
			return VerificationInvalidInput
		}
	}
	owned := &verificationOwnedConn{Conn: connected}
	defer func() {
		if owned.Close() != nil {
			status = VerificationClosureUnknown
		} else if ctx != nil {
			if c := verificationContext(ctx); c != "" {
				status = c
			}
		}
	}()
	if ctx == nil {
		return VerificationInvalidInput
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return VerificationInvalidInput
	}
	if c := verificationContext(ctx); c != "" {
		return c
	}
	config, e := ClientConfig(saved, credential)
	if e != nil {
		return VerificationInvalidInput
	}
	if cap := time.Now().Add(10 * time.Second); cap.Before(deadline) {
		deadline = cap
	}
	bounded, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	if e = owned.SetDeadline(deadline); e != nil {
		return VerificationFailed
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-bounded.Done():
			owned.Close()
		case <-stop:
		}
	}()
	defer func() {
		close(stop)
		<-done
		if c := verificationContext(bounded); c != "" {
			status = c
		}
	}()
	client, _, _, e := ssh.NewClientConn(owned, net.JoinHostPort(saved.Host, strconv.Itoa(saved.Port)), config)
	if client != nil {
		_ = client.Close()
	} // owned Close tracks the actual first result.
	if c := verificationContext(bounded); c != "" {
		return c
	}
	if e == nil && client != nil {
		return VerificationAuthenticatedClosed
	}
	if errors.Is(e, ErrHostKey) {
		return VerificationPinMismatch
	}
	var timeout net.Error
	if errors.As(e, &timeout) && timeout.Timeout() {
		return VerificationDeadline
	}
	return VerificationFailed
}
