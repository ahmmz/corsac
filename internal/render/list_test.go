package render

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestFilters(t *testing.T) {
	tests := []struct {
		name    string
		filters []Filter
		active  bool
		want    string
	}{
		{
			name:    "empty",
			filters: []Filter{{Label: "user"}},
		},
		{
			name:    "escaped",
			filters: []Filter{{Label: "user", Value: "root"}, {Label: "search", Value: "two words\x1b[2J"}},
			active:  true,
			want: `  ◈ Filter: user="root" · search="two` + "\n" +
				`            words\x1b[2J"` + "\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var output bytes.Buffer
			p := newTest(&output, io.Discard, capabilities{Interactive: true, Unicode: true, Width: 40})
			p.SetQuiet(true)
			if active := p.Filters(tt.filters...); active != tt.active {
				t.Errorf("Filters() = %v, want %v", active, tt.active)
			}
			if got := output.String(); got != tt.want {
				t.Errorf("output = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFiltersWidth(t *testing.T) {
	scope := "jump.production.region.internal.example:2222"
	for _, width := range []int{40, 60, 80} {
		var output bytes.Buffer
		p := newTest(&output, io.Discard, capabilities{Interactive: true, Unicode: true, Width: width})
		p.Filters(Filter{Label: "proxy-scope", Value: scope})
		assertVisualWidth(t, output.String(), width)
		if !strings.Contains(strings.Join(strings.Fields(output.String()), ""), scope) {
			t.Errorf("width %d: filter lost %q:\n%s", width, scope, output.String())
		}
	}
}
