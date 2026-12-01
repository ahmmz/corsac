package cmd

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/spf13/cobra"
	"mvdan.cc/sh/v3/syntax"

	"github.com/ahmmz/corsac/internal/render"
)

func TestFormatHelpCommand(t *testing.T) {
	for _, test := range []struct {
		name, source string
	}{
		{"exclude", "  corsac discover scan 192.0.2.0/24 --exclude 192.0.2.100/32"},
		{"brackets", "  corsac discover scan -p 22 'server[5-7].dc[1-2].example.com'"},
		{"pipe", `  echo -e "root:root123" | corsac credential import -`},
		{"quoted", `  corsac credential add "user name" 'secret with spaces'`},
		{"escaped", `  corsac credential import a\ file.txt --user operator`},
	} {
		for _, width := range []int{40, 60, 80} {
			t.Run(fmt.Sprintf("%s/%d", test.name, width), func(t *testing.T) {
				command := &cobra.Command{}
				printer := render.NewTestTerminal(io.Discard, io.Discard, false, true, width)
				command.SetContext(render.WithTerminal(context.Background(), printer))

				got := formatHelpCommand(command, test.source)
				for line := range strings.SplitSeq(got, "\n") {
					if lineWidth := ansi.StringWidth(line); lineWidth > width {
						t.Errorf("line width %d exceeds terminal width %d: %q", lineWidth, width, line)
					}
				}
				if gotShell, want := normalizedShell(t, got), normalizedShell(t, test.source); gotShell != want {
					t.Errorf("formatHelpCommand(%q) parses as %q, want %q; output:\n%s", test.source, gotShell, want, got)
				}
			})
		}
	}
}

func normalizedShell(t *testing.T, source string) string {
	t.Helper()
	file, err := syntax.NewParser().Parse(strings.NewReader(source), "example")
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := syntax.NewPrinter(syntax.SingleLine(true)).Print(&output, file); err != nil {
		t.Fatal(err)
	}
	return output.String()
}

func TestFormatHelpCommandRedirected(t *testing.T) {
	const source = `  echo -e "root:root123" | corsac credential import -`
	command := &cobra.Command{}
	command.SetContext(render.WithTerminal(context.Background(), render.NewTestTerminal(io.Discard, io.Discard, false, false, 40)))
	if got := formatHelpCommand(command, source); got != source {
		t.Errorf("formatHelpCommand(%q) = %q, want it unchanged", source, got)
	}
}

func TestHelpWidth(t *testing.T) {
	previousQuiet, previousNoColor := quiet, nocolor
	t.Cleanup(func() { quiet, nocolor = previousQuiet, previousNoColor })
	quiet, nocolor = false, false
	for _, source := range []*cobra.Command{discoverScanCmd, credentialImportCmd, downloadCmd} {
		for _, width := range []int{40, 60, 80} {
			t.Run(fmt.Sprintf("%s/%d", source.Name(), width), func(t *testing.T) {
				var output bytes.Buffer
				command := &cobra.Command{Use: source.UseLine(), Short: source.Short, Long: source.Long, Example: source.Example, Run: func(*cobra.Command, []string) {}}
				command.Flags().AddFlagSet(source.Flags())
				command.SetHelpTemplate(helpTemplate)
				command.SetUsageTemplate(usageTemplate)
				command.SetHelpFunc(rootCmd.HelpFunc())
				command.SetOut(&output)
				command.SetContext(render.WithTerminal(context.Background(), render.NewTestTerminal(&output, io.Discard, false, true, width)))

				if err := command.Help(); err != nil {
					t.Fatal(err)
				}
				for line := range strings.SplitSeq(output.String(), "\n") {
					if lineWidth := ansi.StringWidth(line); lineWidth > width {
						t.Errorf("%s --help line width %d exceeds terminal width %d: %q", source.CommandPath(), lineWidth, width, line)
					}
				}
			})
		}
	}
}
