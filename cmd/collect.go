package cmd

import (
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/ahmmz/corsac/internal/collection"
	"github.com/ahmmz/corsac/internal/config"
	"github.com/ahmmz/corsac/internal/remote"
	"github.com/ahmmz/corsac/internal/render"
	"github.com/ahmmz/corsac/internal/store"
)

var (
	collectionInclude []string
	collectionExclude []string
	collectionFailed  bool
)

var collectCmd = &cobra.Command{
	Use:   "collect [HOST]",
	Short: "Collect files and command output from accessible hosts",
	Long: `Run a collection profile against hosts with working credentials in the current scope.
Hosts with an existing session are skipped by default. Pass --all to re-collect
them, or --failed to retry incomplete sessions.`,
	Example: `  corsac collect
  corsac collect 10.42.0.13:22
  corsac collect --include 10.42.0.0/24 --profile default`,
	Args: validateArgs(func(cmd *cobra.Command, args []string) error {
		if err := argCount(0, 1)(cmd, args); err != nil {
			return err
		}
		if manualUser, _ := cmd.Flags().GetString("user"); manualUser != "" && len(collectionInclude)+len(args) != 1 {
			return fmt.Errorf("the --user flag requires a single target host")
		}
		return nil
	}),
	RunE: runCollection,
}

var collectResumeCmd = &cobra.Command{
	Aliases: []string{"re", "res"},
	Use:     "resume SESSION_ID",
	Short:   "Resume an incomplete collection session",
	Long:    `Re-run pending and failed items from an incomplete collection session.`,
	Example: `  corsac collect resume 42
  corsac collect show 42`,
	Args: validateArgs(validateSessionIDArg),
	RunE: runCollectionResume,
}

var collectListCmd = &cobra.Command{
	Aliases: []string{"l"},
	Use:     "list",
	Short:   "List collection sessions",
	Long: `List saved collection sessions, newest first (default limit: 100, or --limit 0 for all).
Pass --summary to show aggregate counts across matching sessions.`,
	Example: `  corsac collect list
  corsac collect list --summary
  corsac collect list --json --limit 0`,
	Args: validateArgs(cobra.NoArgs),
	RunE: runCollectionList,
}

var collectShowCmd = &cobra.Command{
	Use:   "show SESSION_ID",
	Short: "Show detailed information about a collection session",
	Args:  validateArgs(validateSessionIDArg),
	RunE:  runCollectionShow,
}

const listSessionsHelp = "List saved sessions with \"corsac collect list\""

func validateSessionIDArg(cmd *cobra.Command, args []string) error {
	if err := argCount(1, 1)(cmd, args); err != nil {
		return err
	}
	if sessionID, err := strconv.ParseInt(args[0], 10, 64); err != nil || sessionID < 1 {
		return withRecovery(fmt.Errorf("invalid session ID %q", args[0]), listSessionsHelp)
	}
	return nil
}

var collectProfilesCmd = &cobra.Command{
	Use:   "profiles",
	Short: "List or read collection profiles",
	Long: `List collection profiles in the data directory, or pass --name to inspect a profile.
Validate a YAML file with "corsac collect profiles validate FILE".`,
	Example: `  corsac collect profiles
  corsac collect profiles --name default --json`,
	Args: validateArgs(cobra.NoArgs),
	RunE: func(cmd *cobra.Command, args []string) error {
		name, _ := cmd.Flags().GetString("name")
		if name != "" {
			return runCollectionProfilesShow(cmd, name)
		}
		return runCollectionProfilesList(cmd)
	},
}

var collectProfilesValidateCmd = &cobra.Command{
	Aliases: []string{"v"},
	Use:     "validate PROFILE_FILE",
	Short:   "Validate a collection profile file",
	Long:    `Check a collection profile YAML file for schema or syntax errors.`,
	Example: `  corsac collect profiles validate my-profile.yaml
  corsac collect profiles validate .corsac/profiles/my-profile.yaml`,
	Args: validateArgs(argCount(1, 1)),
	RunE: runCollectionProfilesValidate,
}

func init() {
	collectListCmd.Flags().Bool("summary", false, "Summarize matching sessions")
	collectProfilesCmd.Flags().String("name", "", "Read one installed profile")

	collectCmd.AddCommand(collectShowCmd)
	collectCmd.AddCommand(collectResumeCmd)
	collectCmd.AddCommand(collectListCmd)
	collectCmd.AddCommand(collectProfilesCmd)

	collectProfilesCmd.AddCommand(collectProfilesValidateCmd)

	collectCmd.Flags().String("profile", "default", "Collection profile to use")
	collectCmd.Flags().String("output", "", "Output directory for collected files")
	collectCmd.Flags().String("user", "", "Collect as a specific user")
	collectCmd.Flags().Int("concurrency", 5, "Concurrent operations when collecting all hosts")
	collectCmd.Flags().BoolP("all", "a", false, "Include hosts that already have a collection session")
	collectCmd.Flags().StringSliceVarP(&collectionInclude, "include", "i", []string{}, "Include targets matching these patterns")
	collectCmd.Flags().StringSliceVarP(&collectionExclude, "exclude", "x", []string{}, "Exclude targets matching these patterns")
	collectCmd.Flags().BoolVar(&collectionFailed, "failed", false, "Retry hosts whose last session was incomplete")
	for _, command := range []*cobra.Command{collectListCmd, collectShowCmd, collectProfilesCmd} {
		addJSONFlag(command)
	}
	collectListCmd.Flags().String("host", "", "Filter by host")
	collectListCmd.Flags().String("proxy-scope", "", "Filter by proxy scope")
	collectListCmd.Flags().Int("limit", 100, "Limit number of results (0 for all)")

	addProxyFlags(collectCmd)
	addProxyFlags(collectResumeCmd)
}

// loadCollectionProfile loads a named profile, attaching a Help line on failure.
func loadProfile(name string) (*config.Profile, error) {
	profile, err := dataStore.LoadCollectionProfile(name)
	if err != nil {
		return nil, withRecovery(err, "List installed profiles with \"corsac collect profiles\"")
	}
	return profile, nil
}

func runCollection(cmd *cobra.Command, args []string) error {
	ctx := commandContext(cmd)
	printer := commandPrinter(cmd)
	defer printer.FinishProgress()

	if dataStore == nil || dataStore.DB == nil {
		return fmt.Errorf("database is not initialized")
	}

	// Keep positional filters local: cobra globals can be reused by tests and
	// embedded callers.
	include := append([]string(nil), collectionInclude...)
	include = append(include, args...)

	manualUser, _ := cmd.Flags().GetString("user")

	// Without --user, use the bulk path, which supports filtering.
	if manualUser == "" {
		return runCollectionAll(cmd, include)
	}

	// --user targets a single specific host.
	if len(include) != 1 {
		return usageFailure(cmd, fmt.Errorf("the --user flag requires a single target host"))
	}

	inputAddr := include[0]

	access, err := storedCredential(inputAddr, manualUser)
	if err != nil {
		return err
	}

	profileName := collectionProfileName(cmd)

	profile, err := loadProfile(profileName)
	if err != nil {
		return err
	}

	printCommandBanner(cmd)
	printer.CollectSettings(access, profile)

	outputBase, _ := cmd.Flags().GetString("output")
	sshConfig, err := remote.SSHConfigForCredential(*access)
	if err != nil {
		return fmt.Errorf("could not set up SSH for %s@%s: %w", access.User, access.Address, err)
	}

	effectiveProxy := remote.EffectiveProxyHost(proxyHost, access.ProxyScope)
	if effectiveProxy != proxyHost {
		printer.Step(fmt.Sprintf("Routing through proxy %s", access.ProxyScope))
	}

	dialer, _, err := remote.GetConfiguredDialer(ctx, effectiveProxy, proxyUser, proxyPass, proxyKey, proxyFingerprint,
		dataStore.DB.GetHighestPrivilegeCredential, concurrency)
	if err != nil {
		return fmt.Errorf("could not set up the proxy: %w", err)
	}
	defer closeDialer(dialer)

	service := collection.New(dataStore, dialer)
	service.SetProgress(func(progress collection.Progress) {
		printer.CollectionItemProgress("Collecting", profile.Name, progress)
	})

	printer.CollectionItemProgress("Collecting", profile.Name, collection.Progress{
		Host:  access.Address,
		Total: collection.ProfileItemCount(profile),
	})
	result, err := service.CollectHost(ctx, access, profile, sshConfig, outputBase, 0)
	printer.FinishProgress()
	if result == nil {
		if err != nil {
			return fmt.Errorf("collection on %s@%s failed: %w", access.User, access.Address, err)
		}
		return fmt.Errorf("collection on %s@%s returned no result", access.User, access.Address)
	}
	if err != nil {
		err = fmt.Errorf("collection on %s@%s failed: %w", access.User, access.Address, err)
	}
	return finishCollectionResult(printer, result, false, err)
}

func runCollectionAll(cmd *cobra.Command, include []string) error {
	collectionAll, _ := cmd.Flags().GetBool("all")
	printer := commandPrinter(cmd)
	defer printer.FinishProgress()

	ctx := commandContext(cmd)

	profileName := collectionProfileName(cmd)
	collectionConcurrency, _ := cmd.Flags().GetInt("concurrency")
	if !cmd.Flags().Changed("concurrency") && dataStore != nil {
		collectionConcurrency = dataStore.Config.Collection.MaxConcurrent
	}
	outputBase, _ := cmd.Flags().GetString("output")
	if collectionConcurrency < 1 {
		return usageFailure(cmd, fmt.Errorf("collection concurrency must be at least 1"))
	}

	dialer, proxyScope, err := remote.GetConfiguredDialer(ctx, proxyHost, proxyUser, proxyPass, proxyKey, proxyFingerprint,
		dataStore.DB.GetHighestPrivilegeCredential, collectionConcurrency)
	if err != nil {
		return fmt.Errorf("could not set up the proxy: %w", err)
	}
	defer closeDialer(dialer)

	service := collection.New(dataStore, dialer)
	targets, err := service.Targets(ctx, proxyScope, collection.Selection{
		All: collectionAll, Failed: collectionFailed, Include: include, Exclude: collectionExclude,
	})
	if err != nil {
		return fmt.Errorf("could not select collection targets: %w", err)
	}

	if len(targets) == 0 {
		if collectionFailed {
			printer.Empty("No failed collection sessions found")
		} else if collectionAll {
			printer.Empty("No hosts with valid credentials found")
		} else {
			printer.Empty("No new hosts need collection")
			printer.Tip("Re-collect from all hosts with \"corsac collect --all\"")
		}
		return nil
	}

	profile, err := loadProfile(profileName)
	if err != nil {
		return err
	}

	printCommandBanner(cmd)
	printer.CollectBatchSettings(len(targets), collectionConcurrency, profile.Name, collectionFailed, collectionAll)
	profileItems := collection.ProfileItemCount(profile)
	var total, failed int
	var results []*collection.Result
	var progressMu sync.Mutex
	hostItems := make(map[string]int, len(targets))
	totalItems := len(targets) * profileItems
	sumItemsLocked := func() int {
		sum := 0
		for _, count := range hostItems {
			sum += count
		}
		return sum
	}
	if len(targets) == 1 {
		printer.CollectionItemProgress("Collecting", profile.Name, collection.Progress{
			Host:  targets[0].Address,
			Total: profileItems,
		})
		service.SetProgress(func(progress collection.Progress) {
			printer.CollectionItemProgress("Collecting", profile.Name, progress)
		})
	} else {
		printer.CollectionBatchProgress(0, totalItems, 0, len(targets), 0, targets[0].Address, profile.Name)
		service.SetProgress(func(progress collection.Progress) {
			progressMu.Lock()
			if progress.Completed > hostItems[progress.Host] {
				hostItems[progress.Host] = progress.Completed
			}
			itemsDone, hostsDone, incomplete := sumItemsLocked(), total, failed
			progressMu.Unlock()
			printer.CollectionBatchProgress(itemsDone, totalItems, hostsDone, len(targets), incomplete, progress.Host, profile.Name)
		})
	}
	started := time.Now()
	collectionErr := service.CollectHosts(ctx, targets, profile, collectionConcurrency, outputBase, func(result *collection.Result) {
		results = append(results, result)
		progressMu.Lock()
		total++
		if !result.Success {
			failed++
		}
		if len(targets) > 1 {
			hostItems[result.Host] = profileItems
			itemsDone, hostsDone, incomplete := sumItemsLocked(), total, failed
			progressMu.Unlock()
			printer.CollectionBatchProgress(itemsDone, totalItems, hostsDone, len(targets), incomplete, result.Host, profile.Name)
			return
		}
		progressMu.Unlock()
	})
	printer.FinishProgress()
	if printer.ResultInteractive() && verbose {
		printer.Blank()
	}
	return finishCollectionRun(printer, results, len(targets), time.Since(started), collectionErr)
}

func runCollectionResume(cmd *cobra.Command, args []string) error {
	ctx := commandContext(cmd)
	if dataStore == nil || dataStore.DB == nil {
		return fmt.Errorf("database is not initialized")
	}
	printer := commandPrinter(cmd)
	defer printer.FinishProgress()
	sessionID, err := strconv.ParseInt(args[0], 10, 64)
	if err != nil || sessionID < 1 {
		return usageFailure(cmd, withRecovery(fmt.Errorf("invalid session ID %q", args[0]), listSessionsHelp))
	}

	session, err := dataStore.DB.GetCollectionSession(sessionID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return withRecovery(fmt.Errorf("collection session %d not found", sessionID), listSessionsHelp)
		}
		return fmt.Errorf("could not load collection session %d: %w", sessionID, err)
	}

	if session.Status == "completed" {
		return printer.CompletedCollectionSession(session)
	}

	profile, err := loadProfile(session.Profile)
	if err != nil {
		return err
	}

	targetAccess, err := dataStore.DB.GetCollectionSessionCredential(*session)
	if err != nil {
		return err
	}

	printCommandBanner(cmd)
	printer.CollectResumeSettings(session)

	sshConfig, err := remote.SSHConfigForCredential(targetAccess)
	if err != nil {
		return fmt.Errorf("could not set up SSH for %s@%s: %w", targetAccess.User, targetAccess.Address, err)
	}

	effectiveProxy := remote.EffectiveProxyHost(proxyHost, session.ProxyScope)
	resumeConcurrency, _ := cmd.Flags().GetInt("concurrency")
	if resumeConcurrency == 0 {
		resumeConcurrency = concurrency
	}
	if resumeConcurrency < 1 {
		return usageFailure(cmd, fmt.Errorf("collection concurrency must be at least 1"))
	}
	dialer, _, err := remote.GetConfiguredDialer(ctx, effectiveProxy, proxyUser, proxyPass, proxyKey, proxyFingerprint,
		dataStore.DB.GetHighestPrivilegeCredential, resumeConcurrency)
	if err != nil {
		return fmt.Errorf("could not set up the proxy: %w", err)
	}
	defer closeDialer(dialer)

	resumeLabel := fmt.Sprintf("Resuming Session #%d", session.ID)
	service := collection.New(dataStore, dialer)
	service.SetProgress(func(progress collection.Progress) {
		printer.CollectionItemProgress(resumeLabel, profile.Name, progress)
	})
	printer.CollectionItemProgress(resumeLabel, profile.Name, collection.Progress{
		Host:  session.Address,
		Total: collection.ProfileItemCount(profile),
	})

	result, err := service.CollectHost(ctx, &targetAccess, profile, sshConfig, "", session.ID)
	printer.FinishProgress()
	if result == nil {
		if err != nil {
			return fmt.Errorf("collection session %d failed: %w", sessionID, err)
		}
		return fmt.Errorf("collection session %d returned no result", sessionID)
	}
	if result.SessionID == 0 {
		result.SessionID = session.ID
	}
	if err != nil {
		err = fmt.Errorf("collection session %d failed: %w", sessionID, err)
	}
	return finishCollectionResult(printer, result, true, err)
}

func runCollectionList(cmd *cobra.Command, args []string) error {
	if summary, _ := cmd.Flags().GetBool("summary"); summary {
		return runSessionSummary(cmd)
	}
	printer := commandPrinter(cmd)
	hostPort, _ := cmd.Flags().GetString("host")
	proxyScope, _ := cmd.Flags().GetString("proxy-scope")
	limit, _ := cmd.Flags().GetInt("limit")

	sessions, err := dataStore.DB.ListCollectionSessions(hostPort, proxyScope, limit)
	if err != nil {
		return fmt.Errorf("could not load collection sessions: %w", err)
	}
	total, err := collectionListTotal(hostPort, proxyScope, limit, len(sessions))
	if err != nil {
		return err
	}

	if wantsJSON(cmd) {
		if sessions == nil {
			sessions = []store.CollectionSession{}
		}
		printer.SessionsLimit(len(sessions), total, true)
		return printer.JSON(sessions)
	}
	stored := false
	if len(sessions) == 0 && (hostPort != "" || proxyScope != "") {
		count, err := dataStore.DB.CountCollectionSessions("", "")
		if err != nil {
			return fmt.Errorf("could not count collection sessions: %w", err)
		}
		stored = count > 0
	}
	return printer.Sessions(sessions, total, stored, render.Filter{Label: "host", Value: hostPort}, render.Filter{Label: "proxy-scope", Value: proxyScope})
}

func collectionListTotal(host, scope string, limit, shown int) (int, error) {
	if limit == 0 {
		return shown, nil
	}
	total, err := dataStore.DB.CountCollectionSessions(host, scope)
	if err != nil {
		return 0, fmt.Errorf("could not count collection sessions: %w", err)
	}
	return total, nil
}

func printSessionsEmpty(printer *render.Terminal, filtered bool) error {
	stored := false
	if filtered {
		count, err := dataStore.DB.CountCollectionSessions("", "")
		if err != nil {
			return fmt.Errorf("could not count collection sessions: %w", err)
		}
		stored = count > 0
	}
	return printer.SessionsEmpty(stored)
}

func runCollectionShow(cmd *cobra.Command, args []string) error {
	printer := commandPrinter(cmd)
	sessionID, err := strconv.ParseInt(args[0], 10, 64)
	if err != nil || sessionID < 1 {
		return usageFailure(cmd, withRecovery(fmt.Errorf("invalid session ID %q", args[0]), listSessionsHelp))
	}
	if dataStore == nil || dataStore.DB == nil {
		return fmt.Errorf("database is not initialized")
	}

	session, err := dataStore.DB.GetCollectionSession(sessionID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return withRecovery(fmt.Errorf("collection session %d not found", sessionID), listSessionsHelp)
		}
		return fmt.Errorf("could not load collection session %d: %w", sessionID, err)
	}

	items, err := dataStore.DB.GetCollectionItems(sessionID)
	if err != nil {
		return fmt.Errorf("could not load items for collection session %d: %w", sessionID, err)
	}

	if wantsJSON(cmd) {
		if items == nil {
			items = []store.CollectionItem{}
		}
		return printer.JSON(struct {
			Session store.CollectionSession `json:"session"`
			Items   []store.CollectionItem  `json:"items"`
		}{*session, items})
	}
	return printer.Session(session, items)
}

func runSessionSummary(cmd *cobra.Command) error {
	host, _ := cmd.Flags().GetString("host")
	proxyScope, _ := cmd.Flags().GetString("proxy-scope")
	limit, _ := cmd.Flags().GetInt("limit")
	if flag := cmd.Flags().Lookup("limit"); flag != nil && !flag.Changed {
		limit = 0
	}

	sessions, err := dataStore.DB.ListCollectionSessions(host, proxyScope, limit)
	if err != nil {
		return fmt.Errorf("could not load collection sessions: %w", err)
	}
	total, err := collectionListTotal(host, proxyScope, limit, len(sessions))
	if err != nil {
		return err
	}
	printer := commandPrinter(cmd)

	if wantsJSON(cmd) {
		printer.SessionsLimit(len(sessions), total, true)
		return printer.JSON(collection.SummarizeSessions(sessions))
	}
	filters := []render.Filter{{Label: "host", Value: host}, {Label: "proxy-scope", Value: proxyScope}}
	if len(sessions) == 0 {
		printer.Section("Collection Summary")
		filtered := printer.Filters(filters...)
		return printSessionsEmpty(printer, filtered)
	}

	printer.SessionSummary(sessions, filters...)
	printer.SessionsLimit(len(sessions), total, false)
	return printer.Err()
}

func runCollectionProfilesShow(cmd *cobra.Command, profileName string) error {
	printer := commandPrinter(cmd)

	profile, err := loadProfile(profileName)
	if err != nil {
		return err
	}

	if wantsJSON(cmd) {
		return printer.JSON(profile)
	}
	return printer.Profile(profile)
}

func runCollectionProfilesList(cmd *cobra.Command) error {
	printer := commandPrinter(cmd)
	profileNames, err := dataStore.ListCollectionProfiles()
	if err != nil {
		return fmt.Errorf("could not list collection profiles: %w", err)
	}

	if wantsJSON(cmd) {
		if profileNames == nil {
			profileNames = []string{}
		}
		return printer.JSON(profileNames)
	}
	profiles := make([]render.ProfileLoad, 0, len(profileNames))
	for _, name := range profileNames {
		profile, err := dataStore.LoadCollectionProfile(name)
		profiles = append(profiles, render.ProfileLoad{Name: name, Profile: profile, Error: err})
	}
	return printer.Profiles(profiles, dataStore.RootDir)
}

func runCollectionProfilesValidate(cmd *cobra.Command, args []string) error {
	profilePath := args[0]
	printer := commandPrinter(cmd)

	data, err := os.ReadFile(profilePath) //nolint:gosec // The command validates the profile path supplied by the operator.
	if err != nil {
		if pathErr, ok := errors.AsType[*fs.PathError](err); ok {
			err = pathErr.Err
		}
		return fmt.Errorf("could not read collection profile %q: %w", profilePath, err)
	}

	profile, err := config.ParseProfile(data)
	if err != nil {
		return fmt.Errorf("collection profile %q is invalid: %w", profilePath, err)
	}

	return printer.ValidProfile(profile)
}

func collectionProfileName(cmd *cobra.Command) string {
	name, _ := cmd.Flags().GetString("profile")
	if !cmd.Flags().Changed("profile") && dataStore != nil {
		return dataStore.Config.Collection.DefaultProfile
	}
	return name
}

func finishCollectionResult(printer *render.Terminal, result *collection.Result, resumed bool, runErr error) error {
	if runErr == nil {
		runErr = result.Error
	}
	printer.CollectionResult(result, resumed)
	if err := printer.Err(); err != nil {
		return errors.Join(runErr, err)
	}
	if runErr != nil {
		return markReported(runErr)
	}
	if !result.Success {
		return markReported(fmt.Errorf("collection incomplete for %s", result.Host))
	}
	return nil
}

func finishCollectionRun(printer *render.Terminal, results []*collection.Result, planned int, duration time.Duration, runErr error) error {
	writeErr := printer.CollectionRun(results, planned, duration, runErr)
	if err := errors.Join(runErr, writeErr); err != nil {
		return err
	}
	incomplete := 0
	for _, result := range results {
		if result.Status != "completed" {
			incomplete++
		}
	}
	if incomplete > 0 {
		return markReported(fmt.Errorf("collection incomplete for %s", render.CountLabel(incomplete, "host", "hosts")))
	}
	return nil
}
