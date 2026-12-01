package cmd

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/ahmmz/corsac/internal/render"
	"github.com/ahmmz/corsac/internal/workspace"
)

func useTestStore(t *testing.T, s *workspace.Store) {
	t.Helper()
	previous := dataStore
	dataStore = s
	t.Cleanup(func() { dataStore = previous })
}

// restoreListViewOptions snapshots the package-level list/report view flags and
// restores them after the test, then resets them to their default values.
func restoreListViewOptions(t *testing.T) {
	t.Helper()
	user, kind, source, query := listUserFilter, listTypeFilter, listHostFilter, listSearchQuery
	search, scope, discoverScope := searchPattern, scopeFilter, discoverScopeFilter
	age, grouped, honeypots := hostMaxAgeDays, listByServer, listHoneypots
	detailed := verbose
	t.Cleanup(func() {
		listUserFilter, listTypeFilter, listHostFilter, listSearchQuery = user, kind, source, query
		searchPattern, scopeFilter, discoverScopeFilter = search, scope, discoverScope
		hostMaxAgeDays, listByServer, listHoneypots = age, grouped, honeypots
		verbose = detailed
	})
	listUserFilter, listTypeFilter, listHostFilter, listSearchQuery = "", "", "", ""
	searchPattern, scopeFilter, discoverScopeFilter = "", "", ""
	hostMaxAgeDays, listByServer, listHoneypots = 14, false, false
	verbose = false
}

func TestCommandBanner(t *testing.T) {
	previousQuiet, previousNoColor := quiet, nocolor
	t.Cleanup(func() { quiet, nocolor = previousQuiet, previousNoColor })

	for _, test := range []struct {
		name               string
		cmd                *cobra.Command
		interactive, quiet bool
		wantBanner         bool
	}{
		{name: "discover passive", cmd: discoverCmd, interactive: true, wantBanner: true},
		{name: "discover scan", cmd: discoverScanCmd, interactive: true, wantBanner: true},
		{name: "discover grep", cmd: discoverGrepCmd, interactive: true, wantBanner: true},
		{name: "spray", cmd: sprayCmd, interactive: true, wantBanner: true},
		{name: "collect", cmd: collectCmd, interactive: true, wantBanner: true},
		{name: "collect resume", cmd: collectResumeCmd, interactive: true, wantBanner: true},
		{name: "spray non-interactive", cmd: sprayCmd, interactive: false},
		{name: "spray quiet", cmd: sprayCmd, interactive: true, quiet: true},
		{name: "discover list", cmd: discoverListCmd, interactive: true},
		{name: "credential list", cmd: credentialCmd, interactive: true},
		{name: "collect list", cmd: collectListCmd, interactive: true},
		{name: "report", cmd: reportCmd, interactive: true},
		{name: "export", cmd: exportCmd, interactive: true},
		{name: "shell", cmd: shellCmd, interactive: true},
		{name: "version", cmd: versionCmd, interactive: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			quiet, nocolor = test.quiet, false
			previousCtx := test.cmd.Context()
			t.Cleanup(func() { test.cmd.SetContext(previousCtx) })
			var output bytes.Buffer
			printer := render.NewTestTerminal(&output, io.Discard, false, test.interactive, 80)
			test.cmd.SetContext(render.WithTerminal(context.Background(), printer))
			printCommandBanner(test.cmd)
			printCommandBanner(test.cmd)
			wantCount := 0
			if test.wantBanner {
				wantCount = 1
			}
			if count := strings.Count(output.String(), bannerTagline); count != wantCount {
				t.Errorf("banner count = %d, want %d; output:\n%s", count, wantCount, output.String())
			}
		})
	}
}

func TestBareCommand(t *testing.T) {
	previousQuiet, previousVerbose := quiet, verbose
	t.Cleanup(func() { quiet, verbose = previousQuiet, previousVerbose })
	quiet, verbose = false, false
	var output bytes.Buffer
	command := &cobra.Command{
		Use:               "corsac",
		Short:             "Example command",
		PersistentPreRunE: rootCmd.PersistentPreRunE,
		Run: func(cmd *cobra.Command, args []string) {
			_ = cmd.Help()
		},
	}
	command.SetHelpFunc(rootCmd.HelpFunc())
	command.SetOut(&output)
	command.SetErr(io.Discard)
	command.SetArgs([]string{})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	if count := strings.Count(output.String(), "CORSAC"); count != 1 {
		t.Errorf("banner count = %d, want 1; output:\n%s", count, output.String())
	}
}

func TestVersionFlag(t *testing.T) {
	previousVersion, previousCommit, previousDate := version, commit, buildDate
	previousQuiet, previousVerbose := quiet, verbose
	t.Cleanup(func() {
		version, commit, buildDate = previousVersion, previousCommit, previousDate
		quiet, verbose = previousQuiet, previousVerbose
	})
	version, commit, buildDate = "1.2.3", "abc1234", "2026-01-02"
	quiet = false
	platform := runtime.GOOS + "/" + runtime.GOARCH
	for _, test := range []struct {
		name    string
		verbose bool
		want    string
	}{
		{name: "default", want: "Corsac 1.2.3\nCommit abc1234 | Built 2026-01-02 | Platform " + platform + "\n"},
		{
			name:    "verbose",
			verbose: true,
			want: "Corsac 1.2.3\nCommit abc1234 | Built 2026-01-02 | Platform " + platform +
				"\nGo " + runtime.Version() + "\n",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			verbose = test.verbose
			var output bytes.Buffer
			command := &cobra.Command{Use: "corsac", PersistentPreRunE: rootCmd.PersistentPreRunE, RunE: rootCmd.RunE}
			configureVersion(command)
			command.SetOut(&output)
			command.SetErr(io.Discard)
			command.SetArgs([]string{"--version"})

			if err := command.Execute(); err != nil {
				t.Fatal(err)
			}
			if got := output.String(); got != test.want {
				t.Errorf("corsac --version output = %q, want %q", got, test.want)
			}
		})
	}
}

func quietListCommand(output, status io.Writer) *cobra.Command {
	command := deletionTestCommand(output)
	command.SetErr(status)
	p := render.NewTestTerminal(output, status, false, false, 80)
	p.SetQuiet(true)
	command.SetContext(render.WithTerminal(command.Context(), p))
	return command
}

func TestInitDataStore(t *testing.T) {
	notDirectory := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notDirectory, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	previousDataDir := dataDir
	previousStore := dataStore
	defer func() {
		dataDir = previousDataDir
		dataStore = previousStore
	}()
	dataDir = notDirectory
	err := initDataStore()
	if err == nil {
		t.Fatal("initDataStore() succeeded for a regular file path")
	}
	wantPrefix := fmt.Sprintf("could not open data directory %q: ", notDirectory)
	if !strings.HasPrefix(err.Error(), wantPrefix) {
		t.Errorf("initDataStore() error = %q, want prefix %q", err.Error(), wantPrefix)
	}
	if runtime.GOOS != "windows" {
		want := `could not open data directory "FILE": mkdir FILE: not a directory`
		if got := strings.ReplaceAll(err.Error(), notDirectory, "FILE"); got != want {
			t.Errorf("initDataStore() error = %q, want %q", got, want)
		}
	}
}
