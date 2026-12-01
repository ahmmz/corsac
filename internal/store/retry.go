package store

import (
	"time"
)

const (
	DefaultRetryInitialDelay = 30 * time.Second
	DefaultRetryMaxDelay     = 15 * time.Minute
	DefaultRetryMultiplier   = 2
)

// RetryPolicy computes durable eligibility deadlines without sleeping. Keeping
// the clock here makes queue and persistence behavior deterministic in tests.
type RetryPolicy struct {
	InitialDelay time.Duration
	MaxDelay     time.Duration
	Multiplier   int
	Now          func() time.Time
}

func DefaultRetryPolicy() RetryPolicy {
	return RetryPolicy{
		InitialDelay: DefaultRetryInitialDelay,
		MaxDelay:     DefaultRetryMaxDelay,
		Multiplier:   DefaultRetryMultiplier,
		Now:          time.Now,
	}
}

func (p RetryPolicy) now() time.Time {
	if p.Now == nil {
		return time.Now()
	}
	return p.Now()
}

// Delay returns capped exponential backoff for a one-based attempt count.
func (p RetryPolicy) Delay(attemptCount int) time.Duration {
	initial := p.InitialDelay
	if initial <= 0 {
		initial = DefaultRetryInitialDelay
	}
	maximum := p.MaxDelay
	if maximum < initial {
		maximum = initial
	}
	multiplier := p.Multiplier
	if multiplier < 1 {
		multiplier = 1
	}
	if attemptCount < 1 {
		attemptCount = 1
	}

	delay := initial
	for attempt := 1; attempt < attemptCount; attempt++ {
		if delay >= maximum/time.Duration(multiplier) {
			return maximum
		}
		delay *= time.Duration(multiplier)
	}
	if delay > maximum {
		return maximum
	}
	return delay
}

func (p RetryPolicy) NextRetryUnix(attemptCount int) int64 {
	return p.now().Add(p.Delay(attemptCount)).Unix()
}
