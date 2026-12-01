package cmd

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/charmbracelet/x/exp/golden"
	"github.com/spf13/cobra"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/prompt"
	"github.com/ahmmz/corsac/internal/render"
)

func TestSelectShellTarget(t *testing.T) {
	access := []credential.Access{
		{Address: "192.0.2.10:22", ProxyScope: "local", User: "root", CredType: "password", Result: "exec"},
		{Address: "192.0.2.11:22", ProxyScope: "local", User: "admin", CredType: "key", Result: "exec"},
	}
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr error
	}{
		{name: "retry", input: "invalid\n3\n2\n", want: "192.0.2.11:22"},
		{name: "eof", wantErr: io.EOF},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			prompter := prompt.New(strings.NewReader(tt.input), &out, prompt.Options{Interactive: true})
			printer := render.NewTestTerminal(&out, &out, false, false, 80)
			selected, err := selectShellTarget(prompter, printer, access)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("selectShellTarget() error = %v, want %v", err, tt.wantErr)
			}
			if selected.Address != tt.want {
				t.Errorf("selectShellTarget() = %q, want %q", selected.Address, tt.want)
			}
			golden.RequireEqual(t, out.String())
		})
	}
}

func TestRunShellWithoutDatabase(t *testing.T) {
	useTestStore(t, nil)
	err := runShell(&cobra.Command{}, nil)
	if want := "database is not initialized"; err == nil || err.Error() != want {
		t.Errorf("runShell() error = %v, want %q", err, want)
	}
}
