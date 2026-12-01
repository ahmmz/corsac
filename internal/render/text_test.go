package render

import (
	"strings"
	"testing"
)

func TestSanitize(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"plain", "SSH-2.0-OpenSSH_9.6", "SSH-2.0-OpenSSH_9.6"},
		{"ansi escape", "host\x1b[31mred", `host\u001b[31mred`},
		{"bidi override", "safe\u202efake", `safe\u202efake`},
		{"bidi isolate", "a\u2066b\u2069c", `a\u2066b\u2069c`},
		{"zero width", "a\u200bb", `a\u200bb`},
		{"invalid utf8", "bad\xffbyte", `bad\xffbyte`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := sanitize(tt.in); got != tt.want {
				t.Errorf("sanitize(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestHelpText(t *testing.T) {
	tests := []struct {
		name  string
		text  string
		width int
		want  string
	}{
		{
			name:  "narrow flags",
			text:  "  -q, --quiet              Show only results and errors\n      --data-dir string    Data directory for evidence",
			width: 30,
			want: "  -q, --quiet\n" +
				"    Show only results and\n" +
				"    errors\n" +
				"  --data-dir string\n" +
				"    Data directory for\n" +
				"    evidence",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := HelpText(tt.text, tt.width); got != tt.want {
				t.Errorf("HelpText(%q, %d) = %q, want %q", tt.text, tt.width, got, tt.want)
			}
		})
	}
}

func TestHelpTextWidth(t *testing.T) {
	text := "Use --by-server to group hosts by shared host key within each proxy scope.\n" +
		"Pass --json to encode grouped output as JSON. JSON groups contain\n" +
		"scope, fingerprint, and hosts fields."
	for _, width := range []int{60, 80, 98} {
		got := HelpText(text, width)
		assertVisualWidth(t, got, width)
		for line := range strings.SplitSeq(got, "\n") {
			if strings.HasSuffix(line, " ") {
				t.Errorf("width %d: line has trailing space: %q", width, line)
			}
		}
	}
}
