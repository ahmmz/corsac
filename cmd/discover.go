package cmd

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ahmmz/corsac/internal/discovery"
	"github.com/ahmmz/corsac/internal/host"
	"github.com/ahmmz/corsac/internal/remote"
	"github.com/ahmmz/corsac/internal/render"
	"github.com/ahmmz/corsac/internal/store"
	"github.com/ahmmz/corsac/internal/target"
)

var discoverCmd = &cobra.Command{
	Aliases: []string{"dc", "d"},
	Use:     "discover",
	Short:   "Discover SSH hosts",
	Long: `Gather candidate targets passively from local system sources, or use subcommands
to probe networks and search files.

Run without arguments to read local sources:
  - Local network interfaces
  - ARP table
  - Default gateway
  - /etc/hosts and /etc/hosts.allow
  - SSH known_hosts and config files
  - Firewall rules

Use "corsac discover scan" to probe targets for running SSH services.`,
	Example: `  corsac discover
  corsac discover scan 10.42.0.0/24
  corsac discover grep ./logs
  corsac discover list`,
	// No args means passive recon. Cobra dispatches real subcommands first, so
	// any stray arg is a typo: fail and point at 'discover scan'.
	Args: func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			return nil
		}
		return usageFailure(cmd, withRecovery(fmt.Errorf("unexpected argument %q", args[0]),
			fmt.Sprintf("Scan a network range with \"corsac discover scan %s\"", strings.Join(args, " "))))
	},
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := commandContext(cmd)
		printer := commandPrinter(cmd)
		defer printer.FinishProgress()

		dialer, _, err := remote.GetConfiguredDialer(ctx, proxyHost, proxyUser, proxyPass, proxyKey, proxyFingerprint,
			dataStore.DB.GetHighestPrivilegeCredential, concurrency)
		if err != nil {
			return fmt.Errorf("could not set up the proxy: %w", err)
		}
		defer closeDialer(dialer)

		printCommandBanner(cmd)
		if printer.ResultInteractive() {
			printer.Section("Passive Reconnaissance")
		}
		printer.Progress(render.Progress{
			Label:  "Reading System Sources",
			Detail: "Sources: interfaces, ARP table, known_hosts, firewall rules",
		})
		discovered := discovery.Passive(ctx, dialer)
		printer.FinishProgress()
		if err := ctx.Err(); err != nil {
			return err
		}

		if len(discovered) == 0 {
			printer.Empty("No targets found in local system sources")
			return nil
		}

		targets := discovery.UniqueTargets(discovered)
		printer.ReconSummary(len(targets), discovery.CountSources(discovered))
		printer.ReconResults(discovered)
		targetFile, err := dataStore.SaveReconTargets(targets)
		if err != nil {
			return err
		}
		printer.ReconSaved(targetFile)
		return printer.Err()
	},
}

var discoverScanCmd = &cobra.Command{
	Aliases: []string{"p"},
	Use:     "scan [TARGET...]",
	Short:   "Probe targets for SSH services",
	Long: `Probe IP ranges, hostnames, or saved hosts for SSH services and save their
banners and host keys.

With no targets, rescans saved hosts in the current scope on their known
ports (or --ports if set).

Supported target formats:
  - CIDR ranges: 10.42.0.0/24
  - Single IPs: 10.42.0.11
  - IP ranges: 10.42.0.11-14 (nmap-style) or 10.42.0.[11-14]
  - Hostnames: example.com
  - Hostname patterns: ns[01-44].example.com (zero-padded), web[1-5].example.com
  - Multiple ranges: server[5-7].dc[1-2].example.com expands to every combination`,
	Example: `  corsac discover scan
  corsac discover scan --ports 22,2222
  corsac discover scan 10.42.0.0/24 --exclude 10.42.0.5/32
  corsac discover scan -p 22 10.42.0.11-14
  corsac discover scan -p 22 'ns[01-44].example.com'
  corsac discover scan -p 22 'server[5-7].dc[1-2].example.com'`,
	Args: cobra.ArbitraryArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		files, _ := cmd.Flags().GetStringSlice("from-file")
		stored, _ := cmd.Flags().GetBool("stored")
		return runDiscoverScan(cmd, args, files, stored)
	},
}

func discoveryTargets(cmd *cobra.Command, arguments, files []string, stored bool, scope string) ([]string, []target.Endpoint, error) {
	values, err := discovery.ReadSources(commandContext(cmd), files, cmd.InOrStdin())
	if err != nil {
		return nil, nil, err
	}
	targets := append(append([]string(nil), arguments...), values...)
	var saved []target.Endpoint
	// An explicit source stays explicit even when it contains no targets.
	if stored || (len(arguments) == 0 && len(files) == 0 && !cmd.Flags().Changed("from-file")) {
		var err error
		saved, err = dataStore.DB.GetDiscoveryTargets(scope)
		if err != nil {
			return nil, nil, err
		}
	}
	return targets, saved, nil
}

func runDiscoverScan(cmd *cobra.Command, args, files []string, stored bool) error {
	ctx := commandContext(cmd)
	printer := commandPrinter(cmd)
	defer printer.FinishProgress()

	proxyScope := proxyHost
	if proxyScope == "" {
		proxyScope = target.LocalScopeID
	}
	targets, savedTargets, err := discoveryTargets(cmd, args, files, stored, proxyScope)
	if err != nil {
		return err
	}
	if len(targets) == 0 && len(savedTargets) == 0 {
		if len(args) == 0 && len(files) == 0 && !cmd.Flags().Changed("from-file") {
			printer.Empty(fmt.Sprintf("No saved hosts in proxy scope %s", proxyScope))
			printer.Tip("Scan targets with \"corsac discover scan 10.42.0.0/24\" or use --from-file")
		} else {
			printer.Empty("No targets provided")
		}
		return printer.Err()
	}
	printCommandBanner(cmd)
	printer.ScanStarting(len(targets), len(savedTargets))
	dialer, proxyScope, err := remote.GetConfiguredDialer(ctx, proxyHost, proxyUser, proxyPass, proxyKey, proxyFingerprint,
		dataStore.DB.GetHighestPrivilegeCredential, concurrency)
	if err != nil {
		return fmt.Errorf("could not set up the proxy: %w", err)
	}
	defer closeDialer(dialer)

	workers, rate, randomize := concurrency, discoverMaxRate, discoverRandomize
	if discoverThrottle {
		printer.Warning("Throttle mode limits discovery to one connection per second")
		workers, rate, randomize = 1, 1, true
	}

	scanConfig := discovery.Options{
		Dialer:            dialer,
		ProxyScope:        proxyScope,
		Concurrency:       workers,
		Include:           targets,
		SavedTargets:      savedTargets,
		Exclude:           exclude,
		Ports:             ports,
		Context:           ctx,
		ConnectTimeout:    discoverConnect,
		ReadTimeout:       discoverRead,
		SSHTimeout:        discoverSSH,
		MaxRate:           rate,
		MaxTargets:        discoverMaxTargets,
		Randomize:         randomize,
		HoneypotAuthProbe: discoverHoneypotProbe,
		OnDiscovery:       printer.ScanEvent,
		OnScanProgress:    printer.ScanProgress,
	}
	if cmd.Flags().Changed("ports") {
		scanConfig.SavedTargetPorts = append([]int{}, ports...)
	}
	if verbose {
		printer.ScanSettings(scanConfig)
	}

	svc := discovery.New(dataStore)
	summary, runErr := svc.Discover(scanConfig)
	printer.FinishProgress()
	printer.ScanSummary(summary, runErr)
	if writeErr := printer.Err(); writeErr != nil {
		return errors.Join(runErr, fmt.Errorf("could not write output: %w", writeErr))
	}
	if runErr != nil {
		return markReported(fmt.Errorf("discover targets: %w", runErr))
	}
	return nil
}

var discoverGrepCmd = &cobra.Command{
	Aliases: []string{"g"},
	Use:     "grep PATH [PATH...]",
	Short:   "Discover hosts by searching files or directories",
	Long: `Extract IP addresses and hostnames from text files or directories (skipping
binaries, VCS directories, and files over 5 MiB). Pass --active to probe the
extracted targets for SSH.`,
	Example: `  corsac discover grep .
  corsac discover grep logs/auth.log --active
  corsac discover grep -p 22,2222 /var/log/nginx/ --active`,
	Args: validateArgs(argCount(1, -1)),
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := commandContext(cmd)
		printer := commandPrinter(cmd)
		defer printer.FinishProgress()
		printCommandBanner(cmd)
		printer.TargetExtraction(args)
		printer.Progress(render.Progress{
			Label:  "Reading Target Sources",
			Detail: "Paths: " + strings.Join(args, ", "),
		})
		discovered, err := discovery.GrepFiles(ctx, args, discoverMaxTargets)
		printer.FinishProgress()
		if err != nil {
			return fmt.Errorf("could not search files: %w", err)
		}

		if len(discovered) == 0 {
			printer.Empty("No targets found")
			return nil
		}

		if !grepActive {
			printer.ReconSummary(len(discovery.UniqueTargets(discovered)), discovery.CountSources(discovered))
			printer.ReconResults(discovered)
			printer.Tip("Probe these targets for SSH:",
				fmt.Sprintf("corsac discover grep %s --active", strings.Join(args, " ")),
			)
			return nil
		}

		targets := discovery.UniqueTargets(discovered)

		return runDiscoverScan(cmd, targets, nil, false)
	},
}

var discoverListCmd = &cobra.Command{
	Aliases: []string{"l", "ls"},
	Args:    validateArgs(cobra.NoArgs),
	Use:     "list",
	Short:   "List discovered hosts",
	Long: `List discovered SSH hosts in the database. Pass --by-server to group hosts
that share an SSH host key within each proxy scope.`,
	Example: `  corsac discover list
  corsac discover list --by-server
  corsac discover list --search dropbear`,
	RunE: runDiscoverList,
}

var discoverDeleteCmd = &cobra.Command{
	Aliases: []string{"d", "rm"},
	Use:     "delete [HOST...]",
	Short:   "Delete discovered hosts",
	Long: `Delete hosts matching the given addresses, --banner pattern (case-insensitive,
supports % and _ wildcards), or --all. A bare hostname or IP matches all stored
ports for that host. Collected files on disk are not removed.
Pass --dry-run to preview or --yes to skip confirmation.`,
	Example: `  corsac discover delete 10.42.0.11 10.42.0.12
  corsac discover delete --banner dropbear`,
	Args: cobra.ArbitraryArgs,
	RunE: runDiscoverDelete,
}

var ports []int

var exclude []string

var hostMaxAgeDays int

var deleteBanner string

var deleteAllHosts bool

var deleteDryRun bool

var deleteAssumeYes bool

var searchPattern string

var listHoneypots bool

var listByServer bool

var grepActive bool

var (
	discoverScopeFilter   string
	discoverConnect       time.Duration
	discoverRead          time.Duration
	discoverSSH           time.Duration
	discoverMaxRate       int
	discoverMaxTargets    int
	discoverRandomize     bool
	discoverThrottle      bool
	discoverHoneypotProbe bool
)

func printHostsByKey(cmd *cobra.Command, hosts []host.Record, filters ...render.Filter) error {
	groups := discovery.GroupHostsByKey(hosts)
	if wantsJSON(cmd) {
		return commandPrinter(cmd).GroupedHostsJSON(groups)
	}

	return commandPrinter(cmd).HostsByKey(groups, filters...)
}

func addDiscoveryScanFlags(cmd *cobra.Command) {
	cmd.Flags().StringSliceVarP(&exclude, "exclude", "x", []string{}, "Subnets to exclude from discovery")
	cmd.Flags().DurationVar(&discoverConnect, "connect-timeout", 0, "TCP connection timeout (e.g. 2s)")
	cmd.Flags().DurationVar(&discoverRead, "read-timeout", 0, "Banner/data read timeout (e.g. 3s)")
	cmd.Flags().DurationVar(&discoverSSH, "ssh-timeout", 0, "SSH handshake timeout (e.g. 5s)")
	cmd.Flags().IntVar(&discoverMaxRate, "max-rate", 0, "Maximum connections per second (0 is unlimited)")
	cmd.Flags().IntVar(&discoverMaxTargets, "max-targets", target.DefaultMaxEnumeratedHosts, "Maximum number of unique hosts expanded from target patterns")
	cmd.Flags().BoolVar(&discoverRandomize, "randomize", true, "Randomize host discovery order")
	cmd.Flags().BoolVar(&discoverThrottle, "throttle", false, "Use low-and-slow pacing (1 worker, 1 conn/s, random order)")
}

func init() {
	discoverScanCmd.Flags().StringSlice("from-file", nil, "Read target expressions from files, or - for standard input")
	discoverScanCmd.Flags().Bool("stored", false, "Also scan saved hosts in the selected proxy scope")
	_ = discoverScanCmd.Flags().MarkDeprecated("stored", "saved hosts are rescanned automatically when no targets are supplied")
	_ = discoverScanCmd.Flags().MarkHidden("stored")
	discoverScanCmd.Flags().IntSliceVarP(&ports, "ports", "p", []int{22}, "Ports for supplied targets (overrides saved ports when explicitly set)")
	addDiscoveryScanFlags(discoverScanCmd)
	discoverScanCmd.Flags().BoolVar(&discoverHoneypotProbe, "honeypot-auth-probe", false, "Probe all hosts with a dummy login to detect catch-all honeypots (suspicious banners are always probed)")

	discoverGrepCmd.Flags().IntSliceVarP(&ports, "ports", "p", []int{22}, "Ports to check during active discovery")
	addDiscoveryScanFlags(discoverGrepCmd)
	discoverGrepCmd.Flags().BoolVar(&grepActive, "active", false, "Probe extracted targets for SSH services")

	addProxyFlags(discoverScanCmd)
	addProxyFlags(discoverGrepCmd)

	discoverListCmd.Flags().IntVar(&hostMaxAgeDays, "max-age-days", 14, "List hosts seen within the past N days (0 is unlimited)")
	discoverListCmd.Flags().StringVarP(&searchPattern, "search", "s", "", "Search for hosts by IP, banner, or fingerprint")
	discoverListCmd.Flags().BoolVar(&listByServer, "by-server", false, "Group hosts by shared host key within each proxy scope")
	discoverListCmd.Flags().BoolVar(&listHoneypots, "honeypots", false, "List only detected honeypots")
	discoverListCmd.Flags().StringVar(&discoverScopeFilter, "proxy-scope", "", "Filter hosts by a specific proxy scope")
	discoverDeleteCmd.Flags().BoolVar(&deleteAllHosts, "all", false, "Preview and delete all stored hosts")
	discoverDeleteCmd.Flags().StringVar(&deleteBanner, "banner", "", "Select banners by case-insensitive substring (supports SQL LIKE wildcards)")
	discoverDeleteCmd.Flags().StringVar(&discoverScopeFilter, "proxy-scope", "", "Limit deletion to a specific proxy scope")
	discoverDeleteCmd.Flags().BoolVarP(&deleteDryRun, "dry-run", "n", false, "Preview matching hosts without deleting them")
	discoverDeleteCmd.Flags().BoolVarP(&deleteAssumeYes, "yes", "y", false, "Skip the confirmation prompt")

	discoverCmd.AddCommand(discoverScanCmd)
	discoverCmd.AddCommand(discoverGrepCmd)
	discoverCmd.AddCommand(discoverListCmd)
	addJSONFlag(discoverListCmd)
	discoverCmd.AddCommand(discoverDeleteCmd)
}

func runDiscoverList(cmd *cobra.Command, args []string) error {
	if hostMaxAgeDays < 0 {
		return usageFailure(cmd, fmt.Errorf("maximum age (--max-age-days) must be zero or greater"))
	}
	// Filter once so every view (table, JSON, by-server) shows the same hosts.
	hosts, err := dataStore.DB.SearchDiscoveredHosts(searchPattern, discoverScopeFilter)
	if err != nil {
		return fmt.Errorf("could not load discovered hosts: %w", err)
	}

	var cutoff time.Time
	if hostMaxAgeDays > 0 {
		cutoff = time.Now().AddDate(0, 0, -hostMaxAgeDays)
	}
	hosts = discovery.FilterHosts(hosts, cutoff, listHoneypots)

	if listByServer {
		if len(hosts) == 0 && !wantsJSON(cmd) {
			printer := commandPrinter(cmd)
			printer.Section("Hosts By SSH Key")
			return printHostsEmpty(printer)
		}
		return printHostsByKey(cmd, hosts, discoveryListFilters()...)
	}

	if wantsJSON(cmd) {
		printer := commandPrinter(cmd)
		if hosts == nil {
			hosts = []host.Record{} // encode as "[]", not "null"
		}
		return printer.JSON(hosts)
	}

	printer := commandPrinter(cmd)
	if len(hosts) == 0 {
		printer.Section("Discovered Hosts")
		return printHostsEmpty(printer)
	}
	return printer.Hosts(hosts, listHoneypots, discoveryListFilters()...)
}

func discoveryListFilters() []render.Filter {
	filters := []render.Filter{
		{Label: "search", Value: searchPattern},
		{Label: "proxy-scope", Value: discoverScopeFilter},
	}
	if hostMaxAgeDays > 0 {
		filters = append(filters, render.Filter{Label: "max-age-days", Value: strconv.Itoa(hostMaxAgeDays)})
	}
	if listHoneypots {
		filters = append(filters, render.Filter{Label: "honeypots", Value: "true"})
	}
	return filters
}

func printHostsEmpty(printer *render.Terminal) error {
	filtered := printer.Filters(discoveryListFilters()...)
	stored := false
	if filtered {
		hosts, err := dataStore.DB.GetDiscoveredHosts("")
		if err != nil {
			return fmt.Errorf("could not load discovered hosts: %w", err)
		}
		stored = len(hosts) > 0
	}
	return printer.HostsEmpty(stored)
}

// selectedHostsToDelete resolves every selector into the set of hosts to remove.
func selectedHostsToDelete(args []string) ([]host.Record, error) {
	hosts, err := dataStore.DB.ResolveHostDeletion(args, deleteBanner, discoverScopeFilter, deleteAllHosts)
	var ambiguous *store.HostDeletionScopeError
	if errors.As(err, &ambiguous) {
		return nil, withRecovery(err, "Choose a scope with --proxy-scope")
	}
	return hosts, err
}

func runDiscoverDelete(cmd *cobra.Command, args []string) error {
	if deleteAllHosts && (len(args) > 0 || deleteBanner != "" || discoverScopeFilter != "") {
		return usageFailure(cmd, fmt.Errorf("the --all flag cannot be used with hosts, --banner, or --proxy-scope"))
	}
	printer := commandPrinter(cmd)
	if !deleteAllHosts && len(args) == 0 && deleteBanner == "" {
		return usageFailure(cmd, withRecovery(fmt.Errorf("no hosts selected"), "Name the hosts to delete, or pass --banner or --all"))
	}
	hosts, err := selectedHostsToDelete(args)
	if err != nil {
		return err
	}
	if len(hosts) == 0 {
		printer.Empty("No hosts match the selection")
		return printer.Err()
	}
	store.SortHostsByIdentity(hosts)
	printer.HostDeletion(hosts)
	proceed, err := confirmDestructive(cmd, printer, deletionConfirmation{
		DryRun: deleteDryRun,
		Yes:    deleteAssumeYes,
		Label:  "Delete selected hosts?",
		Note:   "Removing hosts also deletes their saved logins (collected files on disk are kept)",
	})
	if err != nil {
		return err
	}
	if !proceed {
		return printer.Err()
	}
	count, err := dataStore.DB.DeleteSelectedHosts(commandContext(cmd), hosts)
	if err != nil {
		return fmt.Errorf("no hosts were deleted: %w", err)
	}
	printer.Success("Deleted " + render.CountLabel(int(count), "host", "hosts"))
	return printer.Err()
}
