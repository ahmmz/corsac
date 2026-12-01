package render

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/exp/golden"

	"github.com/ahmmz/corsac/internal/transfer"
)

func TestInterruptedDownload(t *testing.T) {
	tests := []struct {
		name string
		err  error
		// interrupted runs report unfinished files as warnings, not failures.
		interrupted bool
	}{
		{"canceled", fmt.Errorf("copy stopped: %w", context.Canceled), true},
		{"timed out", fmt.Errorf("copy stopped: %w", context.DeadlineExceeded), true},
		{"incomplete", errors.New("remote filesystem unavailable"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			operation := transfer.Operation{
				Directory: true, Destination: "/saved/evidence", Duration: time.Second,
				Results: []*transfer.Result{
					{Success: true, SourcePath: "/source/saved", DestinationPath: "/saved/evidence/saved", SizeBytes: 1024},
					{SourcePath: "/source/unfinished", SizeBytes: 99 * 1024 * 1024, Error: tt.err},
				},
			}
			render := func(quiet bool) string {
				var output bytes.Buffer
				p := newTestTerminalWithOptions(&output, &output, testOptions{Width: 80, Quiet: quiet})
				if err := p.InterruptedDownload(operation, tt.err); !errors.Is(err, tt.err) {
					t.Fatalf("InterruptedDownload() = %v, want %v", err, tt.err)
				}
				return output.String()
			}
			got := render(false)
			for _, unsaved := range []string{"2 files saved", "99.0 MiB"} {
				if strings.Contains(got, unsaved) {
					t.Errorf("unfinished file counted as saved (%q):\n%s", unsaved, got)
				}
			}
			if tt.interrupted {
				for line := range strings.SplitSeq(got, "\n") {
					if strings.HasPrefix(line, asciiSymbols.Error+" ") {
						t.Errorf("interrupted file reported as a failure: %q", line)
					}
				}
			}
			if quiet := render(true); quiet != got {
				t.Errorf("quiet output = %q, want %q", quiet, got)
			}
			golden.RequireEqual(t, got)
		})
	}
}

func TestInterruptedDownloadWriteError(t *testing.T) {
	writeErr := errors.New("output failed")
	err := NewTestTerminal(failingWriter{err: writeErr}, io.Discard, false, false, 80).InterruptedDownload(transfer.Operation{Directory: true}, context.Canceled)
	if !errors.Is(err, context.Canceled) || !errors.Is(err, writeErr) {
		t.Fatalf("InterruptedDownload() = %v, want both %v and %v", err, context.Canceled, writeErr)
	}
}

func TestDownloadResultsEscapesControls(t *testing.T) {
	path := "/evidence/" + strings.Repeat("long-directory/", 8) + "file\x1b[31m"
	var result bytes.Buffer
	p := newTestTerminalWithOptions(&result, io.Discard, testOptions{Interactive: true, Unicode: true, Width: 40, Verbose: true})
	p.DownloadResults([]*transfer.Result{{SourcePath: path, Skipped: true, SkipReason: transfer.SkipUnchanged}})
	got := result.String()
	assertVisualWidth(t, got, 40)
	if strings.Contains(got, "\x1b") {
		t.Errorf("output has raw escape codes: %q", got)
	}
	if want := sanitize(path); !strings.Contains(strings.Join(strings.Fields(got), ""), want) {
		t.Errorf("output lost %q: %q", want, got)
	}
}

func TestTransferResult(t *testing.T) {
	tests := []struct {
		name   string
		action string
		result *transfer.Result
	}{
		{
			name:   "upload",
			action: "Uploaded",
			result: &transfer.Result{
				SourcePath:      "/local/file",
				DestinationPath: "/tmp/file",
				SizeBytes:       262,
				DurationMs:      0,
				HashSHA256:      "78e8d29b5509d1919e19ae9ee609a4531b223624d4a055b3e3d274108c111f3c",
			},
		},
		{
			name:   "download",
			action: "Downloaded",
			result: &transfer.Result{
				SourcePath:      "/etc/passwd",
				DestinationPath: "/local/passwd",
				SizeBytes:       512,
				DurationMs:      10,
				HashSHA256:      "abcdef",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			p := newTestTerminalWithOptions(&out, io.Discard, testOptions{Interactive: true, Unicode: true, Width: 80})
			p.TransferResult(tt.action, tt.result)
			golden.RequireEqual(t, out.String())
		})
	}
}
