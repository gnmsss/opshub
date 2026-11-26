package notifications

import (
	"context"
	"errors"
	"time"
)

const (
	NotAttempted = "not_attempted"
	Accepted     = "accepted"
	Delivered    = "delivered"
	Rejected     = "rejected"
	Unknown      = "unknown"
)

var ErrUnavailable = errors.New("notification provider is planned and unavailable")
var ErrAttempt = errors.New("notification attempt outcome unavailable")

type Message struct {
	Provider string
	Payload  []byte
}

// Accepted means provider acceptance, never delivery to a recipient.
// Delivered is retained for legacy Sender compatibility; new SMS adapters must
// use Accepted rather than claiming recipient delivery.
type Result struct {
	State string `json:"state"`
}

// Implementations must respect ctx. OneAttempt does not launch a background
// goroutine to pretend an uncooperative sender has terminated.
type Sender interface {
	Send(context.Context, Message) (Result, error)
}

func OneAttempt(ctx context.Context, sender Sender, message Message, timeout time.Duration) (Result, error) {
	if sender == nil || timeout <= 0 || timeout > 30*time.Second || ctx.Err() != nil {
		return Result{NotAttempted}, ErrAttempt
	}
	call, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	r, e := sender.Send(call, message)
	if call.Err() != nil {
		return Result{Unknown}, ErrAttempt
	}
	switch r.State {
	case NotAttempted, Rejected, Unknown:
		// Never propagate an implementation error: provider errors can contain
		// credential-bearing URLs, recipient details or response bodies.
		if e != nil {
			return r, ErrAttempt
		}
		return r, nil
	case Accepted, Delivered:
		if e == nil {
			return r, nil
		}
	}
	return Result{Unknown}, ErrAttempt
}

// Dispatcher has no sender injection or registration API. All production
// providers remain unavailable, regardless of saved draft configuration.
type Dispatcher struct{}

func (Dispatcher) Send(context.Context, Message) (Result, error) {
	return Result{NotAttempted}, ErrUnavailable
}
