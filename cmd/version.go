package cmd

import (
	"fmt"
	"runtime"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ahmmz/corsac/internal/render"
)

var (
	version   = "dev"
	commit    = "unknown"
	buildDate = "unknown"
)

// versionLabel returns the banner version string: "v1.4.2" when stamped,
// "dev build" otherwise.
func versionLabel() string {
	if version != "" && version != "dev" {
		return "v" + strings.TrimPrefix(version, "v")
	}
	return "dev build"
}

var versionCmd = &cobra.Command{
	Aliases: []string{"v"},
	Use:     "version",
	Short:   "Print the Corsac version and build details",
	Example: `  corsac version
  corsac version --verbose`,
	Args: validateArgs(cobra.NoArgs),
	RunE: func(cmd *cobra.Command, args []string) error {
		return printVersion(cmd)
	},
}

// configureVersion adds --version, which the root command renders through
// printVersion. It is a plain flag rather than Cobra's built-in version flag,
// which prints a template before PersistentPreRunE configures the printer.
// Merging the persistent flags first keeps them ahead of --version in root help.
func configureVersion(command *cobra.Command) {
	command.Flags().AddFlagSet(command.PersistentFlags())
	command.Flags().Bool("version", false, "Print the Corsac version")
}

func printVersion(cmd *cobra.Command) error {
	return commandPrinter(cmd).Version(render.BuildInfo{
		Version: version, Commit: commit, Date: buildDate,
		Go: runtime.Version(), Platform: fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH),
	})
}
