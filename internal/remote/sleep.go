package remote

import (
	"context"
	"time"
)

// Sleep waits for d or ctx cancellation, returning true if it slept the full
// duration and false if the context was cancelled.
func Sleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
