package batch

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

// startBatch starts Group and fails the test if it rejects the configuration.
func startBatch[T any](t *testing.T, ctx context.Context, in <-chan T, maxSize int, maxWait time.Duration) <-chan []T {
	t.Helper()
	out, err := Group(ctx, in, maxSize, maxWait)
	if err != nil {
		t.Fatalf("batch() returned error for valid configuration: %v", err)
	}
	return out
}

// receiveBatch reads one Group and fails on close or timeout.
func receiveBatch[T any](t *testing.T, batches <-chan []T) []T {
	t.Helper()
	select {
	case values, ok := <-batches:
		if !ok {
			t.Fatal("batch channel closed before producing the expected batch")
		}
		return values
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for a batch")
		return nil
	}
}

// expectClosed fails unless the Group channel is Closed within the timeout.
func expectClosed[T any](t *testing.T, batches <-chan []T) {
	t.Helper()
	select {
	case _, ok := <-batches:
		if ok {
			t.Fatal("batch channel produced a value when it should have closed")
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for the batch channel to close")
	}
}

func TestBatchEmitsBySizeAndOnClose(t *testing.T) {
	in := make(chan int, 10)
	for value := range 10 {
		in <- value
	}
	close(in)

	var got [][]int
	for values := range startBatch(t, context.Background(), in, 6, time.Second) {
		got = append(got, values)
	}

	want := [][]int{{0, 1, 2, 3, 4, 5}, {6, 7, 8, 9}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected batchs: got %v, want %v", got, want)
	}
}

func TestBatchEmitsByWaitFromFirstValue(t *testing.T) {
	// A short wait combined with a large size forces the wait path: the three
	// values never reach the size limit, so only the timer can emit them.
	in := make(chan int)
	batches := startBatch(t, context.Background(), in, 100, 20*time.Millisecond)

	for _, value := range []int{0, 1, 2} {
		in <- value
	}
	if got, want := receiveBatch(t, batches), []int{0, 1, 2}; !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected wait-triggered batch: got %v, want %v", got, want)
	}

	// The next values also stay under the size limit and emit on the next wait.
	for _, value := range []int{3, 4} {
		in <- value
	}
	if got, want := receiveBatch(t, batches), []int{3, 4}; !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected second wait-triggered batch: got %v, want %v", got, want)
	}

	close(in)
	expectClosed(t, batches)
}

func TestBatchEmitsBySizeBeforeWait(t *testing.T) {
	// A long wait ensures the size limit, not the timer, drives every emit.
	in := make(chan int)
	batches := startBatch(t, context.Background(), in, 3, time.Hour)

	for _, value := range []int{0, 1, 2, 3, 4, 5} {
		in <- value
	}
	if got, want := receiveBatch(t, batches), []int{0, 1, 2}; !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected first size batch: got %v, want %v", got, want)
	}
	if got, want := receiveBatch(t, batches), []int{3, 4, 5}; !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected second size batch: got %v, want %v", got, want)
	}
}

func TestBatchKeepsFinalGroupUnderBackpressure(t *testing.T) {
	const valueCount = 201
	in := make(chan int, valueCount)
	for value := range valueCount {
		in <- value
	}
	close(in)

	var got []int
	for values := range startBatch(t, context.Background(), in, 2, time.Second) {
		got = append(got, values...)
		time.Sleep(100 * time.Microsecond)
	}

	want := make([]int, valueCount)
	for value := range valueCount {
		want[value] = value
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("batch stream lost or reordered values: got %d values, want %d", len(got), len(want))
	}
}

func TestBatchCancellationDiscardsPendingGroupAndCloses(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	in := make(chan int)
	// A long wait guarantees the timer never emits, so cancellation is the only
	// way the pending value leaves the batcher.
	batches := startBatch(t, ctx, in, 6, time.Hour)

	in <- 1
	cancel()

	expectClosed(t, batches)
}

func TestBatchRejectsInvalidConfiguration(t *testing.T) {
	tests := []struct {
		name    string
		maxSize int
		maxWait time.Duration
	}{
		{name: "zero size", maxSize: 0, maxWait: time.Second},
		{name: "negative size", maxSize: -1, maxWait: time.Second},
		{name: "zero wait", maxSize: 1, maxWait: 0},
		{name: "negative wait", maxSize: 1, maxWait: -time.Second},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			out, err := Group(context.Background(), make(chan int), test.maxSize, test.maxWait)
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("batch() error = %v, want ErrInvalidConfig", err)
			}
			if out != nil {
				t.Fatal("batch() returned a non-nil channel for invalid configuration")
			}
		})
	}
}
