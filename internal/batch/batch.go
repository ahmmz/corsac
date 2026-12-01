// Package batch groups streamed values by size or elapsed time.
package batch

import (
	"context"
	"errors"
	"time"
)

const (
	DefaultSize    = 50
	DefaultTimeout = 500 * time.Millisecond
)

// ErrInvalidConfig reports a Group call with a non-positive size or wait.
var ErrInvalidConfig = errors.New("batch size and max wait must be greater than zero")

// Group collects values from in into slices. It emits a batch when it reaches
// maxSize, or when maxWait elapses after the first value of the current batch.
// Closing in emits the final partial batch and then closes the output.
// Canceling ctx closes the output at once and discards the pending batch.
func Group[T any](ctx context.Context, in <-chan T, maxSize int, maxWait time.Duration) (<-chan []T, error) {
	if maxSize <= 0 || maxWait <= 0 {
		return nil, ErrInvalidConfig
	}

	out := make(chan []T, 1)
	go func() {
		defer close(out)

		timer := time.NewTimer(maxWait)
		if !timer.Stop() {
			<-timer.C
		}
		defer timer.Stop()

		var deadline <-chan time.Time
		pending := make([]T, 0, maxSize)

		stopTimer := func() {
			if deadline == nil {
				return
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			deadline = nil
		}

		emit := func() bool {
			if len(pending) == 0 {
				return true
			}

			ready := pending
			pending = make([]T, 0, maxSize)
			stopTimer()

			select {
			case out <- ready:
				return true
			case <-ctx.Done():
				return false
			}
		}

		for {
			select {
			case <-ctx.Done():
				return

			case value, ok := <-in:
				if !ok {
					emit()
					return
				}

				if len(pending) == 0 {
					timer.Reset(maxWait)
					deadline = timer.C
				}
				pending = append(pending, value)
				if len(pending) == maxSize {
					if !emit() {
						return
					}
				}

			case <-deadline:
				deadline = nil
				if !emit() {
					return
				}
			}
		}
	}()
	return out, nil
}
