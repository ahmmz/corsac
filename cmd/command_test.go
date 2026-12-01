package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/charmbracelet/x/exp/golden"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/render"
)

func TestExitCode(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want int
	}{
		{name: "nil", want: 0},
		{name: "runtime", err: errors.New("runtime failure"), want: 1},
		{name: "wrapped usage", err: fmt.Errorf("wrapped: %w", &UsageError{Command: "corsac", Err: errors.New("bad arguments")}), want: 2},
		{name: "wrapped cancel", err: fmt.Errorf("wrapped: %w", context.Canceled), want: 130},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ExitCode(tt.err); got != tt.want {
				t.Errorf("ExitCode(%v) = %d, want %d", tt.err, got, tt.want)
			}
		})
	}
}

func TestMarkReported(t *testing.T) {
	cause := errors.New("partial result")
	err := markReported(cause)
	if !isReported(err) {
		t.Errorf("isReported(markReported(%v)) = false, want true", cause)
	}
	if !errors.Is(err, cause) {
		t.Errorf("errors.Is(markReported(%v), cause) = false, want true", cause)
	}
}

func TestReportExecutionError(t *testing.T) {
	tests := []struct {
		name string
		err  error
	}{
		{name: "unmatched", err: errors.New("invalid target")},
		{name: "connection refused", err: errors.New("dial tcp 192.0.2.10:22: connection refused")},
		{name: "secret", err: fmt.Errorf("authentication failed for %s", credential.Secret("never-print-this-secret"))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, status bytes.Buffer
			reportExecutionError(render.NewTestTerminal(&out, &status, false, false, 80), tt.err)
			if out.Len() != 0 {
				t.Errorf("result output = %q, want none: errors go to the status stream", out.String())
			}
			if strings.Contains(status.String(), "never-print-this-secret") {
				t.Errorf("status output %q exposes the secret", status.String())
			}
			golden.RequireEqual(t, status.String())
		})
	}
}

func TestReportExecutionErrorSkipsReported(t *testing.T) {
	var out, status bytes.Buffer
	reportExecutionError(render.NewTestTerminal(&out, &status, false, false, 80), markReported(errors.New("partial result")))
	if out.Len() != 0 || status.Len() != 0 {
		t.Errorf("output = %q, status = %q, want both empty for a reported error", out.String(), status.String())
	}
}
