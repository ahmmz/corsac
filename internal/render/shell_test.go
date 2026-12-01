package render

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/charmbracelet/x/exp/golden"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/host"
)

var shellTargets = []credential.Access{
	{Address: "[2001:db8:abcd:1234::42]:2222", ProxyScope: "jump.production.region.internal.example:2222", User: "OpsUSER", Result: "tunnel", CredType: "key", Secret: "hidden-key", LastTested: "2026-11-18"},
	{User: "root", Result: "exec", IsRoot: true, CredType: "password", Secret: "hidden-password", Record: host.Record{Address: "192.0.2.11:22", ProxyScope: "local"}},
}

func TestShellTargets(t *testing.T) {
	tests := []struct {
		name    string
		opts    testOptions
		targets []credential.Access
	}{
		{
			name:    "records",
			opts:    testOptions{Interactive: true, Unicode: true, Width: 80, Verbose: true},
			targets: shellTargets,
		},
		{
			name:    "table",
			opts:    testOptions{Interactive: true, Unicode: true, Width: 120},
			targets: []credential.Access{{User: "operator", Result: "exec", CredType: "password", Record: host.Record{Address: "192.0.2.10:22", ProxyScope: "local"}}},
		},
		{
			name:    "color table",
			opts:    testOptions{Interactive: true, Color: true, Unicode: true, Width: 120},
			targets: []credential.Access{{User: "operator", Result: "exec", CredType: "password", SudoNoPass: true, Record: host.Record{Address: "192.0.2.10:22", ProxyScope: "local"}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var output bytes.Buffer
			p := newTestTerminalWithOptions(&output, io.Discard, tt.opts)
			p.ShellTargets(tt.targets, "")
			golden.RequireEqual(t, output.String())
		})
	}
}

func TestShellTargetsWidth(t *testing.T) {
	for _, width := range []int{40, 60, 80, 100, 120} {
		for _, unicode := range []bool{false, true} {
			var output bytes.Buffer
			p := newTestTerminalWithOptions(&output, io.Discard, testOptions{Interactive: true, Unicode: unicode, Color: true, Width: width, Verbose: true})
			p.ShellTargets(shellTargets, "")
			got := ansi.Strip(output.String())
			assertVisualWidth(t, got, width)
			joined := strings.NewReplacer("│", "", "|", "").Replace(strings.Join(strings.Fields(got), ""))
			for _, want := range []string{"Available Shell Targets", "(2)", "Target #1", shellTargets[0].Address, "User: OpsUSER", "Target #2", "192.0.2.11:22", "User: root", shellTargets[0].ProxyScope, "Scope: local", "Port Forwarding", "Not Checked", "Command Execution", "Root", "Last Tested", "2026-11-18"} {
				if !strings.Contains(joined, strings.Join(strings.Fields(want), "")) {
					t.Errorf("width %d unicode=%t: lost %q:\n%s", width, unicode, want, got)
				}
			}
			if strings.Contains(got, "hidden-") {
				t.Errorf("width %d unicode=%t: shell targets show a secret:\n%s", width, unicode, got)
			}
			if !unicode {
				assertASCII(t, got)
			}
		}
	}
}
