package kernel

import (
	"context"
	"sync"
)

// R2Dispatcher is an operator-injected, trusted in-process adapter. The broker
// is the only production code that creates a valid dispatch capability, after
// committing the unique intent and the corresponding authority reservation.
type R2Dispatcher interface {
	Dispatch(context.Context, *R2DispatchIntent) bool
}

// R2DispatchIntent has no exported fields or constructor. Copies share the
// same private state, so even copying the value cannot permit another Take.
type R2DispatchIntent struct{ state *r2DispatchState }
type r2DispatchState struct {
	mu          sync.Mutex
	token, kind string
	increment   int64
	used        bool
}

// Take releases the bounded synthetic dispatch payload at most once. Zero,
// nil, malformed or already-consumed capabilities fail closed.
func (i *R2DispatchIntent) Take() (string, string, int64, bool) {
	if i == nil || i.state == nil {
		return "", "", 0, false
	}
	s := i.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.used {
		return "", "", 0, false
	}
	s.used = true
	token, kind, n := s.token, s.kind, s.increment
	s.token = ""
	if !r2Hex.MatchString(token) || n < 0 || n > 99 || (kind != "conformance.read" && kind != "conformance.write") || (kind == "conformance.read" && n != 0) {
		return "", "", 0, false
	}
	return token, kind, n, true
}
