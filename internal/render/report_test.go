package render

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/charmbracelet/x/exp/golden"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/host"
	"github.com/ahmmz/corsac/internal/report"
)

func TestAccessCapabilityLabel(t *testing.T) {
	tests := []struct{ result, want string }{
		{"exec", "Command Execution"},
		{"tunnel", "Port Forwarding"},
		{"auth", "Login Only"},
		{"future", "Unknown"},
	}
	for _, tt := range tests {
		if got := accessCapabilityLabel(tt.result); got != tt.want {
			t.Errorf("accessCapabilityLabel(%q) = %q, want %q", tt.result, got, tt.want)
		}
	}
}

func TestAccessPrivilegeLabel(t *testing.T) {
	tests := []struct {
		access credential.Access
		want   string
	}{
		{credential.Access{Result: "exec"}, "No Sudo"},
		{credential.Access{Result: "tunnel"}, "Not Checked"},
		{credential.Access{Result: "auth"}, "Not Checked"},
		{credential.Access{Result: "future"}, "Not Checked"},
		{credential.Access{Result: "exec", IsRoot: true, HasSudo: true}, "Root"},
		{credential.Access{Result: "exec", SudoNoPass: true}, "Sudo NOPASSWD"},
		{credential.Access{Result: "exec", HasSudo: true}, "Sudo"},
	}
	for _, tt := range tests {
		if got := accessPrivilegeLabel(tt.access); got != tt.want {
			t.Errorf("accessPrivilegeLabel(%+v) = %q, want %q", tt.access, got, tt.want)
		}
	}
}

var privilegeBadgeTests = []struct{ privilege, want string }{
	{"Root", "Root"},
	{"Sudo NOPASSWD", "Sudo NOPASSWD"},
	{"sudo (no password)", "Sudo NOPASSWD"},
	{"Sudo", "Sudo"},
	{"Not Checked", ""},
	{"None", ""},
	{"Unknown", ""},
}

func TestPrivilegeBadge(t *testing.T) {
	th := pickTheme(false)
	for _, tt := range privilegeBadgeTests {
		if got := privilegeBadge(th, tt.privilege); got != tt.want {
			t.Errorf("privilegeBadge(%q) = %q, want %q", tt.privilege, got, tt.want)
		}
	}
}

func TestPrivilegeBadgeColor(t *testing.T) {
	th := pickTheme(true)
	var out strings.Builder
	for _, tt := range privilegeBadgeTests {
		fmt.Fprintf(&out, "%s: %s\n", tt.privilege, privilegeBadge(th, tt.privilege))
	}
	golden.RequireEqual(t, out.String())
}

func TestAccess(t *testing.T) {
	sudoNoPass := []credential.Access{
		{User: "operator", Result: "exec", CredType: "password", SudoNoPass: true, Record: host.Record{Address: "192.0.2.10:22", ProxyScope: "local"}},
	}
	inventory := []credential.Access{
		{User: "operator", Result: "exec", CredType: "password", Address: "192.0.2.11:22", ProxyScope: "local", Record: host.Record{Address: "192.0.2.11:22", ProxyScope: "local"}},
		{User: "operator", Result: "exec", CredType: "password", Address: "192.0.2.11:22", ProxyScope: "jump", Record: host.Record{Address: "192.0.2.11:22", ProxyScope: "jump"}},
		{User: "operator", Result: "exec", CredType: "password", Address: "192.0.2.99:22", ProxyScope: "local", Record: host.Record{Address: "192.0.2.99:22", ProxyScope: "local"}},
	}
	tests := []struct {
		name   string
		opts   testOptions
		access []credential.Access
		report *report.Report
	}{
		{
			name: "records",
			opts: testOptions{Interactive: true, Unicode: true, Width: 80},
			access: []credential.Access{
				{User: "operator", Result: "exec", CredType: "password", SudoNoPass: true, Record: host.Record{Address: "192.0.2.10:22", ProxyScope: "local", Hostname: "node01"}},
				{User: "root", Result: "exec", CredType: "key", IsRoot: true, Record: host.Record{Address: "192.0.2.11:22", ProxyScope: "local"}},
			},
		},
		{
			name:   "discovered hosts",
			opts:   testOptions{Interactive: true, Unicode: true, Width: 80},
			access: inventory,
			report: &report.Report{
				DiscoveredHostCount: 2,
				DiscoveredHosts: []host.Record{
					{Address: "192.0.2.11:22", ProxyScope: "local"},
					{Address: "192.0.2.12:22", ProxyScope: "local"},
				},
				ValidCredentials: inventory,
			},
		},
		{
			name: "empty user",
			opts: testOptions{Interactive: true, Unicode: true, Width: 80},
			access: []credential.Access{
				{Result: "exec", CredType: "key", Record: host.Record{Address: "192.0.2.10:22", ProxyScope: "local"}},
			},
		},
		{
			name:   "color records",
			opts:   testOptions{Interactive: true, Color: true, Unicode: true, Width: 80},
			access: sudoNoPass,
		},
		{
			name:   "color table",
			opts:   testOptions{Interactive: true, Color: true, Unicode: true, Width: 120},
			access: sudoNoPass,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var output bytes.Buffer
			p := newTestTerminalWithOptions(&output, io.Discard, tt.opts)
			if err := p.Access(tt.access, "", false, true, tt.report); err != nil {
				t.Fatal(err)
			}
			golden.RequireEqual(t, output.String())
		})
	}
}

func TestAccessWidth(t *testing.T) {
	address := "[2001:db8:abcd:1234::42]:2222"
	scope := "jump.production.region.internal.example:2222"
	hostname := strings.Repeat("assessment-", 8) + "host"
	for _, width := range []int{40, 60, 80, 100, 120} {
		var output bytes.Buffer
		p := newTestTerminalWithOptions(&output, io.Discard, testOptions{Interactive: true, Unicode: true, Color: true, Width: width, Verbose: true})
		err := p.Access([]credential.Access{{
			Address: address, ProxyScope: scope, User: "OpsUSER", Result: "tunnel", CredType: "key",
			LastTested: "2026-11-18 12:34:56", Record: host.Record{Hostname: hostname, Version: "SSH-2.0-OpenSSH_10.0"},
		}}, "", false, true, nil)
		if err != nil {
			t.Fatal(err)
		}
		got := ansi.Strip(output.String())
		assertVisualWidth(t, got, width)
		joined := strings.NewReplacer("│", "", "|", "").Replace(strings.Join(strings.Fields(got), ""))
		for _, want := range []string{"Target #1", address, "User: OpsUSER", scope, hostname, "Port Forwarding", "Not Checked", "[REDACTED]", "Banner: SSH-2.0-OpenSSH_10.0", "Last Tested", "2026-11-18 12:34:56"} {
			if !strings.Contains(joined, strings.Join(strings.Fields(want), "")) {
				t.Errorf("width %d: lost %q:\n%s", width, want, got)
			}
		}
	}
}

func TestAccessSecrets(t *testing.T) {
	access := []credential.Access{
		{Result: "exec", User: "operator", CredType: "password", Secret: "report-password-value", LastTested: "2026-10-28", Record: host.Record{Address: "192.0.2.1:22", Version: "SSH-version-value"}},
		{Result: "auth", User: "key-user", CredType: "key", Secret: "private-key-material", LastTested: "2026-10-28", Record: host.Record{Address: "192.0.2.2:22", Version: "SSH-version-value"}},
	}
	for _, verbose := range []bool{false, true} {
		for _, include := range []bool{false, true} {
			var output bytes.Buffer
			p := newTestTerminalWithOptions(&output, io.Discard, testOptions{Verbose: verbose, Width: 80})
			if err := p.Access(access, "", include, false, nil); err != nil {
				t.Fatal(err)
			}
			got := output.String()
			for _, secret := range []string{"report-password-value", "private-key-material"} {
				if strings.Contains(got, secret) != include {
					t.Errorf("verbose=%v include=%v: secret %q shown = %v, want %v:\n%s", verbose, include, secret, !include, include, got)
				}
			}
			if verbose && !include {
				if !strings.Contains(got, "[REDACTED]") {
					t.Errorf("verbose=%v include=%v: missing placeholder [REDACTED]:\n%s", verbose, include, got)
				}
			}
			for _, metadata := range []string{"2026-10-28", "SSH-version-value"} {
				if strings.Contains(got, metadata) != verbose {
					t.Errorf("verbose=%v include=%v: metadata %q shown = %v, want %v:\n%s", verbose, include, metadata, !verbose, verbose, got)
				}
			}
		}
	}
}

func TestAccessSecretsInteractive(t *testing.T) {
	access := []credential.Access{
		{Result: "exec", User: "operator", CredType: "password", Secret: "report-password-value", Record: host.Record{Address: "192.0.2.1:22", ProxyScope: "local"}},
		{Result: "auth", User: "key-user", CredType: "key", Secret: "private-key-material", Record: host.Record{Address: "192.0.2.2:22", ProxyScope: "jump"}},
	}
	for _, verbose := range []bool{false, true} {
		for _, include := range []bool{false, true} {
			var output bytes.Buffer
			p := newTestTerminalWithOptions(&output, io.Discard, testOptions{Interactive: true, Unicode: true, Width: 120, Verbose: verbose})
			if err := p.Access(access, "", include, true, nil); err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{"report-password-value", "private-key-material"} {
				if strings.Contains(output.String(), secret) != include {
					t.Errorf("verbose=%v include=%v: secret %q shown = %v, want %v:\n%s", verbose, include, secret, !include, include, output.String())
				}
			}
		}
	}
}

func TestAuthSuccess(t *testing.T) {
	var output bytes.Buffer
	p := newTestTerminalWithOptions(&output, io.Discard, testOptions{Interactive: true, Unicode: true, Width: 80})
	p.AuthSuccess(credential.Access{User: "admin", Result: "exec", CredType: "password", SudoNoPass: true, Record: host.Record{Address: "192.0.2.11:22", Hostname: "cor01", OSRelease: "Alpine"}})
	p.AuthSuccess(credential.Access{User: "admin", Result: "exec", CredType: "password", HasSudo: true, Record: host.Record{Address: "192.0.2.12:22"}})
	golden.RequireEqual(t, output.String())
}
