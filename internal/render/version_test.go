package render

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/charmbracelet/x/exp/golden"
)

func TestVersion(t *testing.T) {
	var result bytes.Buffer
	p := newTestTerminalWithOptions(&result, io.Discard, testOptions{Interactive: true, Unicode: true, Width: 80, Verbose: true})
	info := BuildInfo{Version: "v1.2.3", Commit: "3734587", Date: "2026-11-23T05:00:00Z", Go: "go1.27.4", Platform: "linux/amd64"}
	if err := p.Version(info); err != nil {
		t.Fatal(err)
	}
	golden.RequireEqual(t, result.String())
}

func TestVersionDefaultSingleLine(t *testing.T) {
	var result bytes.Buffer
	p := newTestTerminalWithOptions(&result, io.Discard, testOptions{Interactive: true, Unicode: true, Width: 80})
	info := BuildInfo{
		Version:  "0.1.0",
		Commit:   "b8faf26daaabb4430fdd6814cb29e642f4430381",
		Date:     "2026-12-02T00:42:03Z",
		Go:       "go1.27.4",
		Platform: "darwin/amd64",
	}
	if err := p.Version(info); err != nil {
		t.Fatal(err)
	}
	want := "Corsac v0.1.0 (darwin/amd64)\n"
	if got := result.String(); got != want {
		t.Fatalf("Version() = %q, want %q", got, want)
	}
}

func TestVersionNarrow(t *testing.T) {
	var result bytes.Buffer
	p := newTestTerminalWithOptions(&result, io.Discard, testOptions{Interactive: true, Width: 17, Verbose: true})
	info := BuildInfo{Version: "release-世界", Commit: "commit\x1b[31m", Date: "date\nnext", Go: "go-marker", Platform: "platform-marker"}
	if err := p.Version(info); err != nil {
		t.Fatal(err)
	}
	got := result.String()
	if strings.Contains(got, "\x1b") {
		t.Errorf("output has raw escape codes: %q", got)
	}
	assertVisualWidth(t, got, 17)
	joined := strings.ReplaceAll(got, "\n", "")
	for _, want := range []string{info.Version, `commit\u001b[31m`, `date\nnext`, info.Go, info.Platform} {
		if !strings.Contains(joined, want) {
			t.Errorf("output lost %q:\n%s", want, got)
		}
	}
}
