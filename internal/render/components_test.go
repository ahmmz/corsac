package render

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

func assertVisualWidth(t *testing.T, output string, width int) {
	t.Helper()
	for line := range strings.SplitSeq(output, "\n") {
		if got := ansi.StringWidth(line); got > width {
			t.Fatalf("line width %d > %d: %q", got, width, line)
		}
	}
}

func assertASCII(t *testing.T, output string) {
	t.Helper()
	for _, char := range ansi.Strip(output) {
		if char > 127 {
			t.Fatalf("ASCII output has %q:\n%s", char, output)
		}
	}
}

func TestRenderTableWidth(t *testing.T) {
	for _, width := range []int{40, 60, 80, 100, 120} {
		for _, color := range []bool{false, true} {
			for _, rows := range [][][]string{
				{{"192.0.2.10:2222", "operator", "exec"}},
				{{"192.0.2.10:2222", "operator", "\x1b[31m" + strings.Repeat("A", 30) + "\x1b[0m"}},
				{{"[2001:db8::10]:2222", "operator", strings.Repeat("long-version-", 14)}},
			} {
				got := renderTable(pickTheme(color), tableOptions{
					Headers: []string{"Host", "User", "Version"}, Rows: rows, Width: width, Unicode: true,
				}, true)
				assertVisualWidth(t, got, width)
				plain := strings.NewReplacer("│", "", "⎪", "", "|", "").Replace(strings.Join(strings.Fields(ansi.Strip(got)), ""))
				for _, value := range rows[0] {
					if !strings.Contains(plain, sanitize(value)) {
						t.Errorf("width %d color=%t: table lost %q:\n%s", width, color, value, got)
					}
				}
			}
		}
	}
}

func TestRenderTableWrapPreservesContent(t *testing.T) {
	headers := []string{"ID", "User", "Type", "Source", "Credential", "Notes"}
	rows := [][]string{
		{"1", "ops", "Password", "corp-creds.txt", "[REDACTED]", "Extracted from /srv/app/.env"},
		{"2", "backup", "SSH Key", "10.42.0.15", "SHA256:uqkHKVyXit5aK0cj3k/oOI/MHFOuVBda1uX/g+Nz+r8", "Cron backup script on web02"},
	}
	for width := 60; width <= 140; width++ {
		got := renderTable(pickTheme(true), tableOptions{
			Headers: headers,
			Rows:    rows,
			Width:   width,
			Unicode: true,
			Wrap:    true,
		}, true)
		assertVisualWidth(t, got, width)
		// Reconstruct each column's wrapped text independently across rows.
		cols := make([]string, len(headers))
		for line := range strings.SplitSeq(ansi.Strip(got), "\n") {
			if strings.Contains(line, "─") {
				continue
			}
			parts := strings.Split(line, "│")
			if len(parts) != len(headers) {
				continue
			}
			for i, part := range parts {
				cols[i] += strings.TrimSpace(part)
			}
		}
		if !strings.Contains(cols[4], "SHA256:uqkHKVyXit5aK0cj3k/oOI/MHFOuVBda1uX/g+Nz+r8") {
			t.Fatalf("width %d: wrapped Credential column lost fingerprint:\n%s", width, ansi.Strip(got))
		}
		gotNotes := strings.ReplaceAll(cols[5], " ", "")
		for _, want := range []string{"/srv/app/.env", "web02"} {
			if !strings.Contains(gotNotes, want) {
				t.Fatalf("width %d: wrapped Notes column lost %q:\n%s", width, want, ansi.Strip(got))
			}
		}
	}
}

func TestFieldsAndOutcomeWrap(t *testing.T) {
	path := "/evidence/" + strings.Repeat("long-directory/", 10) + "session-42"
	for _, width := range []int{17, 40, 60, 80, 120} {
		var out bytes.Buffer
		p := NewTestTerminal(&out, io.Discard, true, true, width)
		p.fields(field{Label: "Output", Value: path})
		p.outcome(outcome{Symbol: p.result.symbols.Warning, Tone: p.result.theme.Warning, Message: "Collection incomplete",
			Metrics: []Metric{{Value: "25", Label: "unfinished items in session"}}, Details: []string{path}})
		got := out.String()
		assertVisualWidth(t, got, width)
		plain := strings.NewReplacer("│", "", "⎪", "", "|", "").Replace(strings.Join(strings.Fields(ansi.Strip(got)), ""))
		if n := strings.Count(plain, path); n != 2 {
			t.Errorf("width %d: output holds path %d times, want 2:\n%s", width, n, got)
		}
	}
}

func TestBranchesAndTreeWrap(t *testing.T) {
	path := "/evidence/" + strings.Repeat("long-directory/", 8)
	for _, width := range []int{40, 60, 80} {
		for _, unicode := range []bool{false, true} {
			var out bytes.Buffer
			p := newTest(&out, io.Discard, capabilities{Interactive: true, Unicode: unicode, Width: width})
			p.detailBranch(path, false)
			p.detailBranch(path, true)
			p.tree(treeNode{Label: "Group", Children: []treeNode{
				{Label: path}, {Label: "Nested", Children: []treeNode{{Label: path}}},
			}})
			assertVisualWidth(t, out.String(), width)
			plain := strings.Join(strings.Fields(ansi.Strip(out.String())), "")
			plain = strings.NewReplacer("│", "", "|", "").Replace(plain)
			if n := strings.Count(plain, path); n != 4 {
				t.Errorf("width %d unicode=%t: output holds path %d times, want 4:\n%s", width, unicode, n, out.String())
			}
		}
	}
}

func TestASCIIComponents(t *testing.T) {
	for _, width := range []int{40, 60, 80, 120} {
		var out bytes.Buffer
		p := newTest(&out, io.Discard, capabilities{Interactive: true, Width: width})
		p.Banner(BannerInfo{Version: "dev", Tagline: "SSH discovery and evidence collection"})
		p.notice("*", "Collection Summary", p.result.theme.Muted, "2 sessions stored")
		assertVisualWidth(t, out.String(), width)
		assertASCII(t, out.String())
	}
}

func TestNoticeWrap(t *testing.T) {
	path := "/evidence/" + strings.Repeat("long-directory/", 8)
	for _, width := range []int{40, 60, 80} {
		var out bytes.Buffer
		p := newTest(&out, io.Discard, capabilities{Interactive: true, Unicode: true, Width: width})
		p.notice(p.result.symbols.Key, "Result", p.result.theme.Muted, path)
		assertVisualWidth(t, out.String(), width)
		if !strings.Contains(strings.Join(strings.Fields(ansi.Strip(out.String())), ""), path) {
			t.Errorf("width %d: notice lost %q:\n%s", width, path, out.String())
		}
	}
}

func TestWrappedContinuationNarrow(t *testing.T) {
	const value = "complete-value"
	for _, got := range []string{
		wrappedLine(value, "long-label:", 8),
		wrappedContinuation(value, "    ├─ ", "    │  ", 8),
	} {
		assertVisualWidth(t, got, 8)
		plain := strings.NewReplacer(" ", "", "\n", "", "│", "").Replace(ansi.Strip(got))
		if !strings.Contains(plain, value) {
			t.Errorf("wrapped output lost %q: %q", value, got)
		}
	}
}
