package render

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/charmbracelet/x/exp/golden"

	"github.com/ahmmz/corsac/internal/collection"
	"github.com/ahmmz/corsac/internal/discovery"
	"github.com/ahmmz/corsac/internal/importer"
	"github.com/ahmmz/corsac/internal/remote"
	"github.com/ahmmz/corsac/internal/spray"
)

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

func TestDiagnosticsWrap(t *testing.T) {
	path := "/evidence/" + strings.Repeat("long-directory/", 8)
	for _, width := range []int{40, 60, 80} {
		var result, status bytes.Buffer
		p := NewTestTerminal(&result, &status, true, true, 120)
		p.status.width = width
		p.Warning("Cannot read " + path)
		p.Error("Cannot open " + path)
		p.Help("Check " + path)
		p.Tip("Inspect \"" + path + "\"")
		assertVisualWidth(t, status.String(), width)
		assertVisualWidth(t, result.String(), 120)
		if n := strings.Count(strings.Join(strings.Fields(ansi.Strip(status.String())), ""), path); n != 3 {
			t.Errorf("width %d: status holds path %d times, want 3:\n%s", width, n, status.String())
		}
		if !strings.Contains(strings.Join(strings.Fields(ansi.Strip(result.String())), ""), path) {
			t.Errorf("width %d: tip lost path %q:\n%s", width, path, result.String())
		}
	}
}

func TestDiagnosticCase(t *testing.T) {
	tests := []struct {
		name string
		emit func(*Terminal)
		want string
	}{
		{"error sentence case", func(p *Terminal) { p.Error("unknown flag: --unknown") }, "x Unknown flag: --unknown\n"},
		{"error keeps later words", func(p *Terminal) { p.Error("failed to read file: permission denied") }, "x Failed to read file: permission denied\n"},
		{"warning keeps case", func(p *Terminal) { p.Warning("canceled by user") }, "! canceled by user\n"},
		{"attempt error user", func(p *Terminal) {
			p.AttemptError(spray.AttemptError{User: "root", Address: "192.0.2.10:22", CredentialType: "password", Error: errors.New("connection refused")})
		}, "! root@192.0.2.10:22 (password): connection refused\n"},
		{"import problem relative path", func(p *Terminal) {
			_ = p.CredentialImport(importer.Result{Rejected: []importer.Issue{{Path: "keys/id_rsa", Reason: "unsupported key format"}}})
		}, "! keys/id_rsa: unsupported key format\n"},
		{"profile load error name", func(p *Terminal) {
			_ = p.Profiles([]ProfileLoad{{Name: "linux-base", Error: errors.New("parse profile: missing name")}}, "/data")
		}, "! linux-base: parse profile: missing name\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var status bytes.Buffer
			p := newTestTerminalWithOptions(io.Discard, &status, testOptions{Width: 80, Verbose: true})
			tt.emit(p)
			if got := status.String(); !strings.Contains(got, tt.want) {
				t.Errorf("status = %q, want line %q", got, tt.want)
			}
		})
	}
}

func TestBanner(t *testing.T) {
	var out bytes.Buffer
	p := newTest(&out, io.Discard, capabilities{Interactive: true, Unicode: true, Width: 80})
	p.Banner(BannerInfo{Version: "dev"})
	p.Banner(BannerInfo{Version: "dev"})
	if n := strings.Count(out.String(), "Corsac"); n != 1 {
		t.Errorf("banner printed %d times, want 1", n)
	}
	golden.RequireEqual(t, out.String())
}

func TestSection(t *testing.T) {
	var out bytes.Buffer
	p := newTest(&out, io.Discard, capabilities{Interactive: true, Unicode: true, Width: 80})
	p.Section("First")
	p.fields(field{Label: "Host", Value: "192.0.2.10:22"})
	p.Section("Second")
	p.Blank()
	p.Blank()
	p.Section("Third")
	golden.RequireEqual(t, out.String())
}

var testProgress = Progress{
	Label:   "Testing Credentials",
	Current: 1,
	Total:   5,
	Unit:    "attempts",
	Metrics: []Metric{{Label: "Logins", Value: "1"}},
	Detail:  "Host: 192.0.2.10:22",
}

func TestProgress(t *testing.T) {
	var status bytes.Buffer
	p := NewTestTerminal(io.Discard, &status, false, true, 80)
	p.Success("192.0.2.10:22")
	p.latestProgress = testProgress
	p.drawProgressLocked()
	const want = "\r\x1b[K\n  ⠋ Testing Credentials · 1/5 attempts · ━━──────── 20%\n    ╰─ Logins: 1 · Host: 192.0.2.10:22"
	if got := status.String(); got != want {
		t.Errorf("progress = %q, want %q", got, want)
	}
	if !p.progressActive || p.progressLines != 2 {
		t.Errorf("progressActive, progressLines = %v, %d, want true, 2", p.progressActive, p.progressLines)
	}
}

func TestProgressNarrow(t *testing.T) {
	tests := []struct {
		name  string
		width int
		label string
		keep  []string
	}{
		{"45 columns", 45, "Testing", []string{"[2/10]", "Logins: 1", "━━──────── 20%"}},
		{"24 columns", 24, "Testing credentials against discovered hosts", []string{"[2/10]"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var status bytes.Buffer
			p := NewTestTerminal(io.Discard, &status, false, true, 120)
			p.status.width = tt.width
			p.latestProgress = Progress{Label: tt.label, Current: 2, Total: 10,
				Metrics: []Metric{{Label: "Logins", Value: "1"}}, Detail: strings.Repeat("host", 30)}
			p.drawProgressLocked()
			got := strings.TrimPrefix(status.String(), "\r\x1b[K")
			if strings.Contains(got, "\x1b") {
				t.Errorf("uncolored progress has escape codes: %q", got)
			}
			assertVisualWidth(t, got, tt.width-1)
			for _, part := range tt.keep {
				if !strings.Contains(got, part) {
					t.Errorf("progress dropped %q: %q", part, got)
				}
			}
		})
	}
}

func TestProgressRedraw(t *testing.T) {
	var status bytes.Buffer
	p := NewTestTerminal(io.Discard, &status, false, true, 80)
	p.latestProgress = testProgress
	p.drawProgressLocked()
	status.Reset()
	p.drawProgressLocked()
	const erase = "\r\x1b[K\x1b[A\r\x1b[K"
	if got := status.String(); !strings.HasPrefix(got, erase) {
		t.Errorf("redraw = %q, want prefix %q", got, erase)
	}
}

func TestProgressClear(t *testing.T) {
	const clearBlock = "\r\x1b[2K\x1b[A\r\x1b[2K\x1b[A\r\x1b[2K"
	tests := []struct {
		name   string
		active bool
		clear  func(p *Terminal)
		want   string
	}{
		{"finding", true, func(p *Terminal) { p.Success("192.0.2.11:22") }, clearBlock},
		{"finish", true, (*Terminal).FinishProgress, clearBlock},
		{"idle", false, (*Terminal).FinishProgress, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, status bytes.Buffer
			p := NewTestTerminal(&out, &status, false, true, 80)
			p.Success("192.0.2.10:22")
			if tt.active {
				p.latestProgress = testProgress
				p.drawProgressLocked()
			}
			status.Reset()
			tt.clear(p)
			if got := status.String(); got != tt.want {
				t.Errorf("status = %q, want %q", got, tt.want)
			}
			if p.progressActive || p.progressLines != 0 {
				t.Errorf("progressActive, progressLines = %v, %d, want false, 0", p.progressActive, p.progressLines)
			}
			if strings.Contains(out.String(), "\n\n") {
				t.Errorf("progress left a blank line between results: %q", out.String())
			}
		})
	}
}

// progressFrame returns the progress frame that update leaves on an
// 80-column interactive status stream. The animation ticker may redraw
// before FinishProgress stops it, so the frame is redrawn from spinner frame 0.
func progressFrame(update func(p *Terminal)) string {
	var status bytes.Buffer
	p := NewTestTerminal(io.Discard, &status, false, true, 80)
	update(p)
	p.FinishProgress()
	status.Reset()
	p.spinnerIdx = 0
	p.drawProgressLocked()
	return status.String()
}

func TestSprayProgress(t *testing.T) {
	got := progressFrame(func(p *Terminal) {
		p.SprayProgress(spray.Progress{
			Total:             20,
			Address:           "10.42.0.14:2222",
			CooldownRemaining: 12 * time.Second,
			CooldownTotal:     16 * time.Second,
		})
	})
	const want = "\r\x1b[K  ⠋ SSH Penalty Cooldown · 12s remaining · ━━──────── 25%\n    ╰─ Queued: 20 attempts · Host: 10.42.0.14:2222"
	if got != want {
		t.Errorf("SprayProgress() frame = %q, want %q", got, want)
	}
}

func TestCollectionItemProgress(t *testing.T) {
	got := progressFrame(func(p *Terminal) {
		p.CollectionItemProgress("Collecting", "default", collection.Progress{
			Host:      "10.42.0.14:2222",
			Completed: 6,
			Total:     24,
			Item:      "/etc/passwd",
		})
	})
	const want = "\r\x1b[K  ⠋ Collecting · 6/24 artifacts · ━━──────── 25%\n    ╰─ Profile: default · Host: 10.42.0.14:2222 · Artifact: /etc/passwd"
	if got != want {
		t.Errorf("CollectionItemProgress() frame = %q, want %q", got, want)
	}
}

func TestSetColor(t *testing.T) {
	var out, status bytes.Buffer
	p := NewTestTerminal(&out, &status, true, true, 80)
	p.SetColor(false)
	p.Success("Complete")
	p.Warning("Incomplete")
	if err := p.Prompt("Select Target", "[1-2]"); err != nil {
		t.Fatal(err)
	}
	p.table(tableOptions{Headers: []string{"Host"}, Rows: [][]string{{"192.0.2.10:22"}}, CellTone: func(_, _ int, _ string) (lipgloss.Style, bool) {
		return p.result.theme.Body.Bold(true), true
	}})
	if p.result.color || p.StatusColor() {
		t.Errorf("result color, status color = %v, %v, want false, false", p.result.color, p.StatusColor())
	}
	if strings.Contains(out.String()+status.String(), "\x1b[") {
		t.Errorf("output has escape codes after SetColor(false): result=%q status=%q", out.String(), status.String())
	}
}

func TestReconSummary(t *testing.T) {
	var result bytes.Buffer
	p := newTestTerminalWithOptions(&result, io.Discard, testOptions{Interactive: true, Color: true, Unicode: true, Width: 80})
	p.ReconSummary(30, 12)
	golden.RequireEqual(t, result.String())
}

func TestScanSummary(t *testing.T) {
	var result bytes.Buffer
	p := newTestTerminalWithOptions(&result, io.Discard, testOptions{Interactive: true, Unicode: true, Width: 80})
	p.ScanSummary(discovery.Summary{
		Added:       2,
		KnownBefore: 1,
		Scans: map[remote.ScanStatus]int{
			remote.ScanSSH:         2,
			remote.ScanUnreachable: 1,
		},
	}, nil)
	golden.RequireEqual(t, result.String())
}

func TestSpraySummaryMetrics(t *testing.T) {
	var out bytes.Buffer
	p := newTestTerminalWithOptions(&out, io.Discard, testOptions{Interactive: true, Unicode: true, Width: 80})
	p.SpraySummary(spray.Summary{
		Hosts:         2,
		Total:         3,
		Accepted:      3,
		AcceptedHosts: 2,
		DurationMs:    400,
	}, nil)
	got := out.String()
	for _, want := range []string{"2 hosts", "3 attempts", "3 accepted"} {
		if !strings.Contains(got, want) {
			t.Errorf("SpraySummary output missing %q:\n%s", want, got)
		}
	}
}
