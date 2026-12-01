package store

import (
	"testing"
	"time"
)

func TestRetryPolicyUsesCappedExponentialBackoff(t *testing.T) {
	policy := RetryPolicy{
		InitialDelay: 10 * time.Second,
		MaxDelay:     45 * time.Second,
		Multiplier:   2,
	}
	tests := []struct {
		attempt int
		want    time.Duration
	}{
		{attempt: 0, want: 10 * time.Second},
		{attempt: 1, want: 10 * time.Second},
		{attempt: 2, want: 20 * time.Second},
		{attempt: 3, want: 40 * time.Second},
		{attempt: 4, want: 45 * time.Second},
		{attempt: 20, want: 45 * time.Second},
	}
	for _, test := range tests {
		if got := policy.Delay(test.attempt); got != test.want {
			t.Fatalf("attempt %d: got %s, want %s", test.attempt, got, test.want)
		}
	}
}

func TestRetryPolicyUsesInjectedClock(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	policy := RetryPolicy{
		InitialDelay: time.Minute,
		MaxDelay:     time.Hour,
		Multiplier:   2,
		Now:          func() time.Time { return now },
	}
	if got, want := policy.NextRetryUnix(2), now.Add(2*time.Minute).Unix(); got != want {
		t.Fatalf("got retry deadline %d, want %d", got, want)
	}
}
