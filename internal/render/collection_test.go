package render

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/exp/golden"

	"github.com/ahmmz/corsac/internal/collection"
	"github.com/ahmmz/corsac/internal/config"
	"github.com/ahmmz/corsac/internal/store"
)

func TestCollectionRunEscapesControls(t *testing.T) {
	var output bytes.Buffer
	p := NewTestTerminal(&output, io.Discard, false, false, 80)
	_ = p.CollectionRun([]*collection.Result{{Host: "host\x1b[31m", Status: "failed", Error: errors.New("problem\x1b[2J\nnext")}}, 1, time.Second, nil)
	if got := output.String(); strings.Contains(got, "\x1b") || !strings.Contains(got, `\u001b`) {
		t.Errorf("output has raw or missing escaped control codes: %q", got)
	}
}

func TestCollectionRun(t *testing.T) {
	tests := []struct {
		name    string
		results []*collection.Result
		planned int
		runErr  error
		// reject is text whose presence would misreport the outcome.
		reject string
	}{
		{
			name: "canceled",
			results: []*collection.Result{
				{SessionID: 41, Host: "192.0.2.10:22", Status: "completed", Success: true, FilesCollected: 18, CommandsRun: 5, BytesTransferred: 1536, SkippedCount: 1},
				{SessionID: 42, Host: "192.0.2.11:22", Status: "partial", FilesCollected: 2, CommandsRun: 1, BytesTransferred: 1024, FailedCount: 2, SkippedCount: 2},
				{SessionID: 43, Host: "192.0.2.12:22", Status: "failed", Error: errors.New("connect to host: dial tcp 192.0.2.12:22: connect: connection refused")},
				{SessionID: 44, Host: "192.0.2.13:22", Status: "cancelled", Error: context.Canceled},
			},
			planned: 5,
			runErr:  context.Canceled,
		},
		{
			name:    "failed setup",
			results: []*collection.Result{{Host: "192.0.2.12:22", Status: "failed", Error: errors.New("connection refused")}},
			planned: 1,
			reject:  "resume 0",
		},
		{
			name:    "unknown outcome",
			results: []*collection.Result{{SessionID: 52, Host: "192.0.2.52:22", Status: "unknown", Error: errors.New("database is locked")}},
			planned: 1,
			reject:  "completed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var output, status bytes.Buffer
			p := newTestTerminalWithOptions(&output, &status, testOptions{Interactive: true, Unicode: true, Width: 80})
			if err := p.CollectionRun(tt.results, tt.planned, 3*time.Second, tt.runErr); err != nil {
				t.Fatal(err)
			}
			got := output.String()
			if tt.reject != "" && strings.Contains(strings.ToLower(got), tt.reject) {
				t.Errorf("output contains %q:\n%s", tt.reject, got)
			}
			if status.Len() != 0 {
				t.Errorf("status = %q, want empty", status.String())
			}
			golden.RequireEqual(t, got)
		})
	}
}

func TestCollectionIssueKeepsFullMessage(t *testing.T) {
	message := "collection session 1 failed: session 1 cannot resume without a saved evidence directory"
	result := &collection.Result{SessionID: 1, Host: "192.0.2.10:22", Status: "failed", Error: errors.New(message)}
	want := strings.Join(strings.Fields(message), "")
	for _, width := range []int{40, 60, 80, 100, 120} {
		var run, single bytes.Buffer
		p := newTestTerminalWithOptions(&run, io.Discard, testOptions{Interactive: true, Unicode: true, Width: width})
		if err := p.CollectionRun([]*collection.Result{result}, 1, time.Second, nil); err != nil {
			t.Fatal(err)
		}
		p = newTestTerminalWithOptions(&single, io.Discard, testOptions{Interactive: true, Unicode: true, Width: width})
		p.CollectionResult(result, true)
		for name, got := range map[string]string{"CollectionRun": run.String(), "CollectionResult": single.String()} {
			assertVisualWidth(t, got, width)
			plain := strings.NewReplacer("│", "", "⎪", "", "|", "").Replace(strings.Join(strings.Fields(got), ""))
			if !strings.Contains(plain, want) {
				t.Errorf("width %d: %s lost the issue text:\n%s", width, name, got)
			}
		}
	}
}

func TestCollectionRunWriteError(t *testing.T) {
	want := errors.New("write failed")
	p := NewTestTerminal(failingWriter{want}, io.Discard, false, false, 80)
	err := p.CollectionRun([]*collection.Result{{SessionID: 1, Host: "host:22", Status: "completed", Success: true}}, 1, time.Second, nil)
	if !errors.Is(err, want) {
		t.Fatalf("CollectionRun() = %v, want %v", err, want)
	}
}

func TestCollectionResult(t *testing.T) {
	var output bytes.Buffer
	p := newTestTerminalWithOptions(&output, io.Discard, testOptions{Interactive: true, Unicode: true, Width: 80})
	p.CollectionResult(&collection.Result{
		SessionID: 42, Host: "192.0.2.10:22", Status: "cancelled", Error: context.DeadlineExceeded,
	}, true)
	got := output.String()
	if strings.Contains(got, "canceled") {
		t.Errorf("deadline reported as cancellation:\n%s", got)
	}
	golden.RequireEqual(t, got)
}

func TestCollectionSession(t *testing.T) {
	tests := []struct {
		name    string
		opts    testOptions
		session *store.CollectionSession
		items   []store.CollectionItem
	}{
		{
			name:    "affected items",
			opts:    testOptions{Width: 80},
			session: &store.CollectionSession{ID: 42, Address: "192.0.2.10:22", User: "operator", Status: "partial", TotalItems: 6, SuccessCount: 1, FailedCount: 4},
			items: []store.CollectionItem{
				{Type: "file", Source: "/skipped", Status: "skipped"},
				{Type: "file", Source: "/pending", Status: "pending"},
				{Type: "file", Source: "/failed-a", Status: "failed", Error: "permission denied"},
				{Type: "file", Source: "/failed-b", Status: "timeout", Error: "deadline exceeded"},
				{Type: "command", Source: "failed-c", Status: "cancelled"},
				{Type: "file", Source: "/success", Status: "success"},
			},
		},
		{
			name:    "verbose",
			opts:    testOptions{Interactive: true, Unicode: true, Width: 80, Verbose: true},
			session: &store.CollectionSession{ID: 42, Address: "192.0.2.10:22", User: "operator", Status: "partial", TotalItems: 2, SuccessCount: 1, FailedCount: 1},
			items: []store.CollectionItem{
				{Type: "file", Source: "/etc/hosts", Status: "success"},
				{Type: "file", Source: "/etc/shadow", Status: "failed", Error: "permission denied"},
			},
		},
		{
			name:    "color",
			opts:    testOptions{Interactive: true, Color: true, Unicode: true, Width: 80},
			session: &store.CollectionSession{ID: 1, Address: "10.42.0.13:22", User: "admin", Status: "partial", TotalItems: 30, SuccessCount: 5, FailedCount: 25},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var output bytes.Buffer
			p := newTestTerminalWithOptions(&output, io.Discard, tt.opts)
			if err := p.Session(tt.session, tt.items); err != nil {
				t.Fatal(err)
			}
			golden.RequireEqual(t, output.String())
		})
	}
}

var summarySession = store.CollectionSession{ID: 42, Address: "192.0.2.10:22", User: "operator", ProxyScope: "local", Profile: "default", Status: "partial", TotalItems: 2, SuccessCount: 1, FailedCount: 1}

func TestSessionSummary(t *testing.T) {
	var result bytes.Buffer
	p := newTestTerminalWithOptions(&result, io.Discard, testOptions{Interactive: true, Unicode: true, Width: 80})
	p.SessionSummary([]store.CollectionSession{summarySession})
	golden.RequireEqual(t, result.String())
}

func TestCollectionSummaryWidth(t *testing.T) {
	for _, width := range []int{40, 60, 80, 120} {
		var result bytes.Buffer
		p := newTestTerminalWithOptions(&result, io.Discard, testOptions{Interactive: true, Unicode: true, Width: width})
		p.SessionSummary([]store.CollectionSession{summarySession})
		got := result.String()
		assertVisualWidth(t, got, width)
		for _, value := range []string{"Collection Summary", "Collection incomplete", summarySession.Address, summarySession.ProxyScope, summarySession.Profile} {
			if !strings.Contains(got, value) {
				t.Errorf("width %d: summary lost %q:\n%s", width, value, got)
			}
		}
	}
}

func TestProfile(t *testing.T) {
	profile := &config.Profile{
		Name:        "default",
		Description: "Default collection profile for general reconnaissance",
		Version:     "1.0",
		Files:       []config.FileTarget{{Path: "/etc/passwd", Description: "Local accounts", MaxSizeMB: 1}},
		Directories: []config.DirectoryTarget{{Path: "/etc/ssh", Description: "SSH configuration", MaxSizeMB: 10}},
		Commands:    []config.CommandTarget{{Name: "system_info", Command: "uname -a", Description: "System information", TimeoutSeconds: 5}},
	}
	var result bytes.Buffer
	p := newTestTerminalWithOptions(&result, io.Discard, testOptions{Interactive: true, Color: true, Unicode: true, Width: 80})
	if err := p.Profile(profile); err != nil {
		t.Fatal(err)
	}
	golden.RequireEqual(t, result.String())
}

func TestCollectionProfileWidth(t *testing.T) {
	profile := config.DefaultProfile()
	for _, width := range []int{60, 80, 100, 120} {
		var result bytes.Buffer
		p := newTestTerminalWithOptions(&result, io.Discard, testOptions{Interactive: true, Color: true, Unicode: true, Width: width})
		if err := p.Profile(profile); err != nil {
			t.Fatal(err)
		}
		assertVisualWidth(t, result.String(), width)
	}
}

func TestHelp(t *testing.T) {
	var status bytes.Buffer
	p := newTestTerminalWithOptions(io.Discard, &status, testOptions{Interactive: true, Color: true, Unicode: true, Width: 80})
	p.Help(`List installed profiles with "corsac collect profiles"`)
	golden.RequireEqual(t, status.String())
}
