package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/ahmmz/corsac/internal/files"
	"github.com/ahmmz/corsac/internal/logging"
	"github.com/ahmmz/corsac/internal/remote"
	"github.com/ahmmz/corsac/internal/render"
	"github.com/ahmmz/corsac/internal/workspace"
)

var (
	debug       bool
	verbose     bool
	quiet       bool
	nocolor     bool
	concurrency int
	dataDir     string
	dataStore   *workspace.Store

	proxyHost        string
	proxyUser        string
	proxyPass        string
	proxyKey         string
	proxyFingerprint string
)

func initDataStore() error {
	expandedPath, err := files.ExpandTildePath(dataDir)
	if err != nil {
		return fmt.Errorf("could not expand data directory %q: %w", dataDir, err)
	}

	absPath, err := filepath.Abs(expandedPath)
	if err != nil {
		return fmt.Errorf("could not resolve data directory %q: %w", expandedPath, err)
	}

	ds, err := workspace.Open(absPath)
	if err != nil {
		return fmt.Errorf("could not open data directory %q: %w", absPath, err)
	}
	dataStore = ds
	return nil
}

var rootCmd = &cobra.Command{
	Args:  validateArgs(cobra.NoArgs),
	Use:   "corsac",
	Short: "Stateful SSH spraying and post-exploitation",
	Long: `Find SSH services, spray credentials, and collect files and command output from reachable hosts.
State and collected files are stored in the local data directory, scoped by proxy.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if showVersion, _ := cmd.Flags().GetBool("version"); showVersion {
			return printVersion(cmd)
		}
		if len(args) == 0 {
			_ = cmd.Help()
		}
		return nil
	},
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		if err := validateCommandFlags(cmd); err != nil {
			return err
		}
		noColorFinal := nocolor || os.Getenv("NO_COLOR") != ""
		printer := commandPrinter(cmd)
		cmd.SetContext(render.WithTerminal(commandContext(cmd), printer))
		printer.SetQuiet(quiet)
		printer.SetVerbose(verbose)
		if noColorFinal {
			printer.SetColor(false)
		}
		logging.Configure(debug, noColorFinal || !printer.StatusColor(), printer.StatusWriter())
		if cmd == cmd.Root() || cmd == versionCmd || cmd.CommandPath() == "corsac collect profiles validate" {
			return nil
		}
		if !cmd.Root().PersistentFlags().Changed("data-dir") {
			if envDataDir := os.Getenv("CORSAC_DATA_DIR"); envDataDir != "" {
				dataDir = envDataDir
			}
		}
		if err := initDataStore(); err != nil {
			return err
		}
		if !cmd.Root().PersistentFlags().Changed("concurrency") {
			concurrency = dataStore.Config.Concurrency
		}
		return nil
	},
}

func init() {
	// Set up logging early for consistent error formatting, honoring NO_COLOR
	// and a pre-parse --no-color check.
	noColorEarly := os.Getenv("NO_COLOR") != "" || checkNoColorFlag()
	logging.Configure(false, noColorEarly || os.Getenv("TERM") == "dumb" || !term.IsTerminal(int(os.Stderr.Fd())), os.Stderr)

	// Group top-level commands by workflow phase so --help follows the workflow
	// order.
	rootCmd.AddGroup(
		&cobra.Group{ID: "discovery", Title: "Discovery Commands:"},
		&cobra.Group{ID: "access", Title: "Access Commands:"},
		&cobra.Group{ID: "collection", Title: "Collection Commands:"},
		&cobra.Group{ID: "reporting", Title: "Reporting Commands:"},
	)

	discoverCmd.GroupID = "discovery"
	credentialCmd.GroupID = "access"
	sprayCmd.GroupID = "access"
	shellCmd.GroupID = "access"
	collectCmd.GroupID = "collection"
	downloadCmd.GroupID = "collection"
	uploadCmd.GroupID = "collection"
	reportCmd.GroupID = "reporting"
	exportCmd.GroupID = "reporting"

	rootCmd.AddCommand(discoverCmd)
	rootCmd.AddCommand(credentialCmd)
	rootCmd.AddCommand(sprayCmd)
	rootCmd.AddCommand(collectCmd)
	rootCmd.AddCommand(shellCmd)
	rootCmd.AddCommand(downloadCmd)
	rootCmd.AddCommand(uploadCmd)
	rootCmd.AddCommand(exportCmd)
	rootCmd.AddCommand(reportCmd)
	rootCmd.AddCommand(versionCmd)

	rootCmd.SilenceErrors = true
	rootCmd.SilenceUsage = true
	cobra.AddTemplateFunc("helpText", formatHelp)
	cobra.AddTemplateFunc("flagUsages", formatFlagUsages)
	cobra.AddTemplateFunc("helpHeading", formatHelpHeading)
	cobra.AddTemplateFunc("helpCommand", formatHelpCommand)
	rootCmd.SetHelpTemplate(helpTemplate)
	rootCmd.SetUsageTemplate(usageTemplate)

	defaultHelp := rootCmd.HelpFunc()
	rootCmd.SetHelpFunc(func(cmd *cobra.Command, args []string) {
		if cmd == cmd.Root() {
			printBanner(cmd)
		}
		defaultHelp(cmd, args)
	})

	rootCmd.PersistentFlags().BoolVarP(&debug, "debug", "d", false, "Show diagnostic details")
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "Show additional detail")
	rootCmd.PersistentFlags().BoolVarP(&quiet, "quiet", "q", false, "Show only results and errors")
	rootCmd.PersistentFlags().BoolVar(&nocolor, "no-color", false, "Disable color")

	rootCmd.PersistentFlags().StringVar(&dataDir, "data-dir", ".corsac", "Directory for the database and collected files")
	rootCmd.PersistentFlags().IntVar(&concurrency, "concurrency", 10, "Concurrent host operations")

	_ = rootCmd.MarkPersistentFlagDirname("data-dir")

	configureVersion(rootCmd)
	rootCmd.SetFlagErrorFunc(usageFailure)

	disableAllSorting()
}

const bannerTagline = "Stateful SSH spraying and post-exploitation"

func showsOperationBanner(cmd *cobra.Command) bool {
	if cmd == nil {
		return false
	}
	switch cmd.CommandPath() {
	case "corsac discover", "corsac discover scan", "corsac discover grep", "corsac spray", "corsac collect", "corsac collect resume":
		return true
	default:
		return false
	}
}

// Non-interactive, quiet, and machine output omit the banner. Among commands,
// only active discovery, spray, and collection operations show it.
func printCommandBanner(cmd *cobra.Command) {
	if !showsOperationBanner(cmd) || wantsJSON(cmd) {
		return
	}
	if !commandPrinter(cmd).ResultInteractive() {
		return
	}
	printBanner(cmd)
}

func printBanner(cmd *cobra.Command) {
	printer := commandPrinter(cmd)
	cmd.SetContext(render.WithTerminal(commandContext(cmd), printer))
	if quiet {
		printer.SetQuiet(true)
	}
	if nocolor {
		printer.SetColor(false)
	}
	printer.Banner(render.BannerInfo{
		Tagline: bannerTagline,
		Version: versionLabel(),
	})
}

func addProxyFlags(cmd *cobra.Command) {
	cmd.Flags().StringVar(&proxyHost, "proxy", "", "Proxy jump host address (e.g. 10.42.0.14:2222)")
	cmd.Flags().StringVar(&proxyUser, "proxy-user", "root", "Proxy SSH username")
	cmd.Flags().StringVar(&proxyPass, "proxy-pass", "", "Proxy SSH password")
	cmd.Flags().StringVar(&proxyKey, "proxy-key", "", "Proxy SSH private key path")
	cmd.Flags().StringVar(&proxyFingerprint, "proxy-fingerprint", "", "Expected proxy SSH host-key SHA-256 fingerprint")
}

func closeDialer(dialer remote.Dialer) {
	if closer, ok := dialer.(interface{ Close() error }); ok {
		_ = closer.Close()
	}
}

func Execute() error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	printer := render.Auto(
		rootCmd.OutOrStdout(),
		rootCmd.ErrOrStderr(),
		quiet,
	)
	defer printer.FinishProgress()
	originalOutput := rootCmd.OutOrStdout()
	rootCmd.SetOut(printer.ResultWriter())
	defer rootCmd.SetOut(originalOutput)
	ctx = render.WithTerminal(ctx, printer)

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigChan)

	go func() {
		select {
		case <-sigChan:
			fmt.Print("\r\033[K") // Overwrite the echoed ^C on the current line.
			cancel()
		case <-ctx.Done():
		}
	}()

	rootCmd.SetContext(ctx)

	previousStore := dataStore
	executed, err := rootCmd.ExecuteC()
	if dataStore != nil && dataStore != previousStore && dataStore.DB != nil {
		err = errors.Join(err, dataStore.DB.Close())
	}
	printer.FinishProgress()
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err == nil {
		err = printer.Err()
	}
	if err != nil {
		if executed == nil {
			executed = rootCmd
		}
		if isUsageError(err.Error()) {
			err = usageFailure(executed, err)
		}
		reportExecutionError(printer, err)
	}
	return err
}

func disableAllSorting() {
	cobra.EnableCommandSorting = false
	disableSortingRecursive(rootCmd)
}

func disableSortingRecursive(cmd *cobra.Command) {
	cmd.Flags().SortFlags = false
	cmd.PersistentFlags().SortFlags = false
	cmd.InheritedFlags().SortFlags = false

	for _, subCmd := range cmd.Commands() {
		disableSortingRecursive(subCmd)
	}
}

// checkNoColorFlag detects the registered flag before Cobra parses arguments so
// startup diagnostics use the requested color mode.
func checkNoColorFlag() bool {
	disabled := false
	for _, arg := range os.Args[1:] {
		if arg == "--" {
			break
		}
		if arg == "--no-color" {
			disabled = true
		}
		if value, ok := strings.CutPrefix(arg, "--no-color="); ok {
			parsed, err := strconv.ParseBool(value)
			if err == nil {
				disabled = parsed
			}
		}
	}
	return disabled
}
