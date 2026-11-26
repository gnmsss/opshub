package sshconfig

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

type verificationFaultConn struct {
	net.Conn
	closeFail, deadlineFail bool
	closes                  int
	onClose                 func()
}

func (c *verificationFaultConn) Close() error {
	c.closes++
	e := c.Conn.Close()
	if c.onClose != nil {
		c.onClose()
	}
	if c.closeFail {
		return errors.New("synthetic-secret-close-error")
	}
	return e
}
func (c *verificationFaultConn) SetDeadline(d time.Time) error {
	if c.deadlineFail {
		return errors.New("synthetic-secret-deadline-error")
	}
	return c.Conn.SetDeadline(d)
}
func TestVerifyConnectedInputCleanup(t *testing.T) {
	pin, _ := fixture(t)
	saved, e := Validate("synthetic.invalid", 22, "synthetic", "password", pin, "synthetic")
	if e != nil {
		t.Fatal(e)
	}
	if VerifyConnected(nil, nil, saved, "synthetic") != VerificationInvalidInput {
		t.Fatal("nil")
	}
	var typedNil *verificationFaultConn
	if VerifyConnected(nil, typedNil, saved, "synthetic") != VerificationInvalidInput {
		t.Fatal("typed nil")
	}
	for _, kind := range []string{"nil_context", "no_deadline", "canceled", "expired", "invalid_config", "invalid_credential", "deadline_error", "close_error"} {
		t.Run(kind, func(t *testing.T) {
			a, b := net.Pipe()
			defer b.Close()
			c := &verificationFaultConn{Conn: a}
			defer a.Close()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			v := saved
			credential := "synthetic"
			expected := VerificationInvalidInput
			switch kind {
			case "nil_context":
				ctx = nil
			case "no_deadline":
				ctx = context.Background()
			case "canceled":
				cancel()
				expected = VerificationCanceled
			case "expired":
				x, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
				defer stop()
				ctx = x
				expected = VerificationDeadline
			case "invalid_config":
				v.Fingerprint = "invalid"
			case "invalid_credential":
				credential = ""
			case "deadline_error":
				c.deadlineFail = true
				expected = VerificationFailed
			case "close_error":
				ctx = nil
				c.closeFail = true
				expected = VerificationClosureUnknown
			}
			if got := VerifyConnected(ctx, c, v, credential); got != expected {
				t.Fatal(got, expected)
			}
			if c.closes != 1 {
				t.Fatal("not exclusively closed once", c.closes)
			}
			_ = b.SetReadDeadline(time.Now().Add(time.Second))
			var one [1]byte
			if _, e := b.Read(one[:]); e == nil {
				t.Fatal("peer not closed")
			}
		})
	}
}
