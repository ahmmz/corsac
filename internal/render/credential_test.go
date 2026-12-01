package render

import (
	"bytes"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/charmbracelet/x/exp/golden"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/importer"
)

func TestCredentialInspection(t *testing.T) {
	fingerprint := "SHA256:" + strings.Repeat("a", 43)
	sharedIssues := []importer.Issue{
		{Path: "/evidence/credential-sources/first-key", Reason: "invalid key"},
		{Path: "/evidence/credential-sources/second-key", Reason: "invalid key"},
	}
	manyIssues := make([]importer.Issue, 6)
	for i := range manyIssues {
		manyIssues[i] = importer.Issue{Path: "/keys/bad-" + string(rune('a'+i)), Reason: "invalid key"}
	}
	tests := []struct {
		name    string
		opts    testOptions
		matches []importer.Match
		issues  []importer.Issue
	}{
		{
			name: "matches",
			opts: testOptions{Interactive: true, Unicode: true, Width: 80},
			matches: []importer.Match{
				{Path: "/evidence/keys/operator-key", KeyDetails: &credential.KeyDetails{Type: "ED25519", Fingerprint: fingerprint}},
				{Path: "/other/credentials", Credential: credential.Entry{User: "OpsUSER", Secret: "hidden-password"}},
			},
		},
		{
			name: "verbose matches",
			opts: testOptions{Width: 80, Verbose: true},
			matches: []importer.Match{
				{Path: "/keys/id_ed25519", KeyDetails: &credential.KeyDetails{Type: "ED25519", Fingerprint: fingerprint, PublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"}},
				{Path: "/keys/creds.txt", Credential: credential.Entry{User: "ops", Secret: "hidden-password"}},
			},
		},
		{name: "issues", opts: testOptions{Width: 80}, issues: sharedIssues},
		{name: "verbose issues", opts: testOptions{Width: 80, Verbose: true}, issues: sharedIssues},
		{
			name:    "omitted issues",
			opts:    testOptions{Interactive: true, Unicode: true, Width: 80},
			matches: []importer.Match{{Path: "/keys/id_ed25519", KeyDetails: &credential.KeyDetails{Type: "ED25519", Fingerprint: fingerprint}}},
			issues:  manyIssues,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var output bytes.Buffer
			p := newTestTerminalWithOptions(&output, &output, tt.opts)
			issues := slices.Clone(tt.issues)
			if err := p.CredentialInspection(tt.matches, issues, false); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(issues, tt.issues) {
				t.Errorf("CredentialInspection changed issues to %+v, want %+v", issues, tt.issues)
			}
			if strings.Contains(output.String(), "hidden-password") {
				t.Errorf("inspection shows a password:\n%s", output.String())
			}
			golden.RequireEqual(t, output.String())
		})
	}
}

func TestCredentialDeletion(t *testing.T) {
	var out bytes.Buffer
	p := newTestTerminalWithOptions(&out, io.Discard, testOptions{Width: 80})
	p.CredentialDeletion([]credential.Entry{
		{ID: 3, User: "root", CredType: "key", SourceHost: "local", KeyFingerprint: "SHA256:" + strings.Repeat("b", 43)},
		{ID: 7, CredType: "password", SourceHost: "192.0.2.10"},
	})
	golden.RequireEqual(t, out.String())
}

func TestCredentialInspectionWidth(t *testing.T) {
	path := "/evidence/" + strings.Repeat("long-directory/", 6) + "operator-key"
	fingerprint := "SHA256:" + strings.Repeat("a", 43)
	for _, width := range []int{40, 60, 80, 120} {
		for _, color := range []bool{false, true} {
			var result bytes.Buffer
			p := NewTestTerminal(&result, io.Discard, color, true, width)
			if err := p.CredentialInspection([]importer.Match{
				{Path: path, KeyDetails: &credential.KeyDetails{Type: "ED25519", Fingerprint: fingerprint}},
				{Path: "/other/credentials", Credential: credential.Entry{User: "OpsUSER", Secret: "hidden-password"}},
			}, nil, false); err != nil {
				t.Fatal(err)
			}
			assertVisualWidth(t, result.String(), width)
			plain := strings.Join(strings.Fields(ansi.Strip(result.String())), "")
			for _, value := range []string{path, fingerprint, "ED25519", "OpsUSER"} {
				if !strings.Contains(plain, value) {
					t.Errorf("width %d color=%t: lost %q:\n%s", width, color, value, result.String())
				}
			}
			if strings.Contains(plain, "hidden-password") {
				t.Errorf("width %d color=%t: inspection shows a password:\n%s", width, color, result.String())
			}
		}
	}
}
