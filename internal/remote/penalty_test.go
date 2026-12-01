package remote

import (
	"testing"
	"time"
)

func TestPenaltyLimiterPausesOnlyAboveThreshold(t *testing.T) {
	now := time.Unix(0, 0)
	limiter := NewPenaltyLimiter()
	limiter.now = func() time.Time { return now }

	const key = "192.0.2.1:22|local"

	// No history: connect freely
	if wait := limiter.Pause(key); wait != 0 {
		t.Fatalf("fresh key should not pause, got %v", wait)
	}

	// Two auth failures = 10s accrued, still under the 15s threshold
	limiter.Record(key, PenaltyAuthFailure)
	limiter.Record(key, PenaltyAuthFailure)
	if wait := limiter.Pause(key); wait != 0 {
		t.Fatalf("a 10s total is under the threshold and must not pause, got %v", wait)
	}

	// Two more failures bring the total to 20s, over the 15s threshold. The Pause
	// is the amount over the threshold, so 20s less 15s is a 5s Pause.
	limiter.Record(key, PenaltyAuthFailure)
	limiter.Record(key, PenaltyAuthFailure)
	if wait := limiter.Pause(key); wait != 5*time.Second {
		t.Fatalf("20s accrued over 15s threshold should pause 5s, got %v", wait)
	}
}

func TestPenaltyLimiterDecaysOverTime(t *testing.T) {
	now := time.Unix(0, 0)
	limiter := NewPenaltyLimiter()
	limiter.now = func() time.Time { return now }

	const key = "h|local"
	// Add 20s of penalty
	for range 4 {
		limiter.Record(key, PenaltyAuthFailure)
	}
	if wait := limiter.Pause(key); wait != 5*time.Second {
		t.Fatalf("expected 5s pause before decay, got %v", wait)
	}

	// Move the clock 10s. The total goes down from 20s to 10s, under the
	// threshold.
	now = now.Add(10 * time.Second)
	if wait := limiter.Pause(key); wait != 0 {
		t.Fatalf("after decay below threshold, should not pause, got %v", wait)
	}

	// Move the clock well past the total. The penalty goes down to zero
	now = now.Add(time.Minute)
	if got := limiter.decayed(key, now); got != 0 {
		t.Fatalf("penalty should fully decay, got %v", got)
	}
}

func TestPenaltyLimiterNoAuthCostsLessThanAuthFailure(t *testing.T) {
	now := time.Unix(0, 0)
	limiter := NewPenaltyLimiter()
	limiter.now = func() time.Time { return now }

	const key = "h|local"
	// A no-auth event adds only 1s, where an auth failure adds 5s. So many
	// no-auth events add up slowly.
	for range 10 {
		limiter.Record(key, PenaltyNoAuth)
	}
	// The total is 10s, still under the threshold
	if wait := limiter.Pause(key); wait != 0 {
		t.Fatalf("10 no-auth events (10s) under threshold, got %v", wait)
	}
}

func TestPenaltyLimiterBlockedBacksOffFullPeriod(t *testing.T) {
	now := time.Unix(0, 0)
	limiter := NewPenaltyLimiter()
	limiter.now = func() time.Time { return now }

	const key = "h|local"
	limiter.Blocked(key)
	// A confirmed block backs off beyond the threshold so the next attempt waits
	// for the penalty period instead of probing during it.
	if wait := limiter.Pause(key); wait <= 0 {
		t.Fatalf("a confirmed block should force a pause, got %v", wait)
	}
}

func TestPenaltyLimiterKeysAreIndependent(t *testing.T) {
	now := time.Unix(0, 0)
	limiter := NewPenaltyLimiter()
	limiter.now = func() time.Time { return now }

	limiter.Blocked("hostA|local")
	// A penalty on one destination must not Pause connections to another
	if wait := limiter.Pause("hostB|local"); wait != 0 {
		t.Fatalf("penalty on hostA must not affect hostB, got %v", wait)
	}
}
