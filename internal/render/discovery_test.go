package render

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/charmbracelet/x/exp/golden"

	"github.com/ahmmz/corsac/internal/discovery"
	"github.com/ahmmz/corsac/internal/host"
)

func TestHostsByKeyMetadata(t *testing.T) {
	tests := []struct {
		name   string
		first  host.Record
		second host.Record
		want   []string
	}{
		{
			name:   "matching",
			first:  host.Record{Hostname: "shared", OSRelease: "Debian"},
			second: host.Record{Hostname: "shared", OSRelease: "Debian"},
			want:   []string{"192.0.2.1:22 (shared) . Debian", "192.0.2.2:22 (shared) . Debian"},
		},
		{
			name:   "different hostnames",
			first:  host.Record{Hostname: "alpha", OSRelease: "Debian"},
			second: host.Record{Hostname: "beta", OSRelease: "Ubuntu"},
			want:   []string{"192.0.2.1:22 (alpha) . Debian", "192.0.2.2:22 (beta) . Ubuntu"},
		},
		{
			name:   "partial metadata",
			first:  host.Record{Hostname: "alpha"},
			second: host.Record{OSRelease: "Ubuntu"},
			want:   []string{"192.0.2.1:22 (alpha)", "192.0.2.2:22 . Ubuntu"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.first.Address, tt.second.Address = "192.0.2.1:22", "192.0.2.2:22"
			tt.first.Fingerprint, tt.second.Fingerprint = "shared-key", "shared-key"
			tt.first.ProxyScope, tt.second.ProxyScope = "local", "local"
			var previous string
			for _, hosts := range [][]host.Record{{tt.first, tt.second}, {tt.second, tt.first}} {
				var output bytes.Buffer
				p := NewTestTerminal(&output, io.Discard, false, false, 80)
				if err := p.HostsByKey(discovery.GroupHostsByKey(hosts)); err != nil {
					t.Fatal(err)
				}
				got := output.String()
				for _, want := range tt.want {
					if !strings.Contains(got, want) {
						t.Errorf("output lacks %q:\n%s", want, got)
					}
				}
				if previous != "" && got != previous {
					t.Errorf("output depends on host order:\n%s\nversus:\n%s", got, previous)
				}
				previous = got
			}
		})
	}
}

func TestHostsByKey(t *testing.T) {
	fingerprint := "SHA256:" + strings.Repeat("a", 43)
	tests := []struct {
		name  string
		opts  testOptions
		hosts []host.Record
		// reject is text whose presence would merge identities across scopes.
		reject string
	}{
		{
			name: "redirected",
			opts: testOptions{Width: 80},
			hosts: []host.Record{
				{Address: "192.0.2.1:22", ProxyScope: "local", Fingerprint: "shared-key", Hostname: "alpha", OSRelease: "Debian"},
				{Address: "192.0.2.2:22", ProxyScope: "jump", Fingerprint: "shared-key", Hostname: "beta", OSRelease: "Ubuntu"},
			},
			reject: "Identities vary",
		},
		{
			name: "interactive",
			opts: testOptions{Interactive: true, Unicode: true, Width: 80},
			hosts: []host.Record{
				{Address: "192.0.2.1:22", ProxyScope: "local", Fingerprint: fingerprint, Hostname: "HostCASE", OSRelease: "Debian"},
				{Address: "192.0.2.1:22", ProxyScope: "jump", Fingerprint: fingerprint, Hostname: "HostCASE", OSRelease: "Debian"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var output bytes.Buffer
			p := newTestTerminalWithOptions(&output, io.Discard, tt.opts)
			if err := p.HostsByKey(discovery.GroupHostsByKey(tt.hosts)); err != nil {
				t.Fatal(err)
			}
			got := output.String()
			if tt.reject != "" && strings.Contains(got, tt.reject) {
				t.Errorf("output contains %q:\n%s", tt.reject, got)
			}
			golden.RequireEqual(t, got)
		})
	}
}

var reconTargets = []discovery.NetworkTarget{
	{Source: "interface:eth0", Target: "192.0.2.0/24", CIDR: "192.0.2.0/24"},
	{Source: "interface:eth1", Target: "198.51.100.10", CIDR: "198.51.100.0/24"},
}

func TestReconResults(t *testing.T) {
	var result bytes.Buffer
	p := newTestTerminalWithOptions(&result, io.Discard, testOptions{Interactive: true, Unicode: true, Width: 80})
	p.ReconResults(reconTargets)
	golden.RequireEqual(t, result.String())
}

func TestReconResultsWidth(t *testing.T) {
	for _, width := range []int{40, 60, 80} {
		var result bytes.Buffer
		p := NewTestTerminal(&result, io.Discard, false, true, width)
		p.ReconResults(reconTargets)
		got := result.String()
		assertVisualWidth(t, got, width)
		for value, want := range map[string]int{"192.0.2.0/24": 1, "198.51.100.10": 1, "198.51.100.0/24": 1} {
			if n := strings.Count(got, value); n != want {
				t.Errorf("width %d: output holds %q %d times, want %d:\n%s", width, value, n, want, got)
			}
		}
	}
}

func TestHostsHoneypotHighlight(t *testing.T) {
	hosts := []host.Record{
		{Address: "192.0.2.10:22", Version: "SSH-2.0-OpenSSH_9.6", ProxyScope: "local", SeenLast: "2026-11-30 01:00:00"},
		{Address: "192.0.2.99:22", Version: "SSH-2.0-OpenSSH_6.0", ProxyScope: "local", SeenLast: "2026-11-30 01:00:00", IsHoneypot: true},
	}

	var withHoneypot bytes.Buffer
	p := newTestTerminalWithOptions(&withHoneypot, io.Discard, testOptions{Interactive: true, Color: true, Unicode: true, Width: 120})
	if err := p.Hosts(hosts, false); err != nil {
		t.Fatal(err)
	}
	got := withHoneypot.String()
	wantHighlightedAddr := p.result.theme.Warning.Bold(true).Render("192.0.2.99:22")
	if !strings.Contains(got, wantHighlightedAddr) {
		t.Errorf("mixed hosts output did not highlight honeypot address in warning style:\n%s", got)
	}
	for _, unwanted := range []string{"Status", "⚑", "192.0.2.99:22 !"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("mixed hosts output should not contain %q:\n%s", unwanted, got)
		}
	}
}
