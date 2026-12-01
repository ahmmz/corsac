package remote

import (
	"sync"
	"time"
)

// OpenSSH PerSourcePenalties is a server feature, on by default since 9.8. The
// server adds a penalty to a source IP each time it sees a bad handshake from
// that IP. When the penalty for a source passes a threshold, the server blocks
// the source. This code copies that count so the scan can slow its own
// connections and stay below the threshold. A scan that trips the block must
// then wait out a long delay.
//
// These values match the sshd defaults seen on the OpenSSH 10.3:
//   - a failed authentication adds about 5s of penalty,
//   - a connection that never authenticates adds about 1s,
//   - the server blocks the source when the penalty passes about 15s,
//   - the penalty goes down over time.
const (
	penaltyPerAuthFailure = 5 * time.Second
	penaltyPerNoAuth      = 1 * time.Second
	penaltyBlockThreshold = 15 * time.Second
)

// PenaltyEvent names what the server saw on one handshake. The limiter adds the
// cost that matches the event.
type PenaltyEvent int

const (
	PenaltyAuthFailure PenaltyEvent = iota
	PenaltyNoAuth
)

// PenaltyLimiter keeps the penalty total for each destination and slows
// connections to keep that total below the block threshold. It is safe for use
// by many goroutines at once. The discover phase and the spray phase share one
// limiter. A penalty from one phase then slows the other, because the server
// sees one source IP for both.
type PenaltyLimiter struct {
	mu      sync.Mutex
	accrued map[string]penaltyState
	now     func() time.Time
}

type penaltyState struct {
	penalty time.Duration
	at      time.Time
}

func NewPenaltyLimiter() *PenaltyLimiter {
	return &PenaltyLimiter{accrued: make(map[string]penaltyState), now: time.Now}
}

// decayed returns the penalty total for one destination, less the amount it has
// gone down since the last update. The caller must hold mu.
func (l *PenaltyLimiter) decayed(key string, at time.Time) time.Duration {
	state, ok := l.accrued[key]
	if !ok {
		return 0
	}
	remaining := state.penalty - at.Sub(state.at)
	if remaining < 0 {
		return 0
	}
	return remaining
}

// Pause returns how long the caller must wait before its next connection to the
// destination. The wait keeps the penalty total for the destination below the
// block threshold. Pause returns zero when the caller can connect now. The wait
// lets the current penalty go down instead of risking the block.
func (l *PenaltyLimiter) Pause(key string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	current := l.decayed(key, l.now())
	if current < penaltyBlockThreshold {
		return 0
	}
	// Wait for the penalty to go back below the threshold
	return current - penaltyBlockThreshold
}

// Record adds the cost of one handshake to the total for the destination. Later
// Pause calls then count that cost.
func (l *PenaltyLimiter) Record(key string, event PenaltyEvent) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	cost := penaltyPerNoAuth
	if event == PenaltyAuthFailure {
		cost = penaltyPerAuthFailure
	}
	l.accrued[key] = penaltyState{penalty: l.decayed(key, now) + cost, at: now}
}

// Blocked records that the server has Blocked the source for one destination.
// The caller detects this from an ErrSourcePenalty. After a block, the limiter
// forces a wait for the full penalty period before the next try.
func (l *PenaltyLimiter) Blocked(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.accrued[key] = penaltyState{penalty: penaltyBlockThreshold + penaltyPerAuthFailure, at: now}
}
