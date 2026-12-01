package cmd

import (
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/remote"
	"github.com/ahmmz/corsac/internal/render"
	"github.com/ahmmz/corsac/internal/spray"
	"github.com/ahmmz/corsac/internal/target"
)

var sprayCmd = &cobra.Command{
	Use:   "spray [TARGET...]",
	Short: "Spray SSH credentials across discovered hosts",
	Long: `Test stored credentials against discovered hosts in the current scope. Filter
targets with --include and --exclude, or filter credentials with --user, --key,
--source, and --cred-id.`,
	Example: `  corsac spray
  corsac spray --include 10.42.0.0/24 --exclude 10.42.0.5
  corsac spray --user root --key SHA256:abc...
  corsac spray --user root --cred-id 5`,
	Args: cobra.ArbitraryArgs,
	RunE: runSpray,
}

var (
	stopOnFirstSuccess bool
	sprayInclude       []string
	sprayExclude       []string
	sprayHoneypots     bool
	sprayAll           bool
	retestMode         bool
	sprayKeyFilter     string
	sprayUserFilter    string
	spraySourceFilter  string
	sprayCredIDFilter  []int64

	authTimeout     time.Duration
	sprayDelay      time.Duration
	sprayMaxRate    int
	sprayMaxTargets int
	sprayRandomize  bool
	sprayThrottle   bool
)

func init() {
	sprayCmd.Flags().BoolVarP(&sprayAll, "all", "a", false, "Keep testing credentials on hosts that already have root or sudo access")
	sprayCmd.Flags().StringSliceVarP(&sprayInclude, "include", "i", []string{}, "Include targets matching these patterns")
	sprayCmd.Flags().StringSliceVarP(&sprayExclude, "exclude", "x", []string{}, "Exclude targets matching these patterns")
	sprayCmd.Flags().BoolVar(&sprayHoneypots, "honeypots", false, "Include known honeypots")
	sprayCmd.Flags().BoolVarP(&stopOnFirstSuccess, "stop-on-first-success", "c", false, "Stop testing a host after the first working login instead of continuing until root or sudo")
	sprayCmd.Flags().BoolVar(&retestMode, "retest", false, "Retest credentials that previously authenticated successfully")
	sprayCmd.Flags().StringVar(&sprayKeyFilter, "key", "", "Filter credentials by key fingerprint")
	sprayCmd.Flags().StringVar(&sprayUserFilter, "user", "", "Filter credentials by user")
	sprayCmd.Flags().StringVar(&spraySourceFilter, "source", "", "Filter credentials by source")
	sprayCmd.Flags().Int64SliceVar(&sprayCredIDFilter, "cred-id", []int64{}, "Filter credentials by ID")
	sprayCmd.Flags().DurationVar(&authTimeout, "auth-timeout", 0, "SSH authentication timeout")
	sprayCmd.Flags().DurationVar(&sprayDelay, "delay", 100*time.Millisecond, "Delay between authentication attempts on one host")
	sprayCmd.Flags().IntVar(&sprayMaxRate, "max-rate", 0, "Maximum connections per second (0 is unlimited)")
	sprayCmd.Flags().IntVar(&sprayMaxTargets, "max-targets", target.DefaultMaxEnumeratedHosts, "Maximum number of unique hosts expanded from target filters")
	sprayCmd.Flags().BoolVar(&sprayRandomize, "randomize", true, "Randomize host spraying order (Fail2Ban evasion)")
	sprayCmd.Flags().BoolVar(&sprayThrottle, "throttle", false, "Use maximum stealth settings (1 concurrent worker, 20s delay, random order)")

	addProxyFlags(sprayCmd)
}

func runSpray(cmd *cobra.Command, args []string) error {
	printer := commandPrinter(cmd)
	defer printer.FinishProgress()

	creds, err := dataStore.DB.GetAllCredentials()
	if err != nil {
		return fmt.Errorf("could not load credentials: %w", err)
	}
	if len(creds) == 0 {
		printer.Error("No credentials stored")
		printer.Help("Add one with \"corsac credential add <user> <secret-or-key>\" or import with \"corsac credential import <path>\"")
		return markReported(fmt.Errorf("no credentials available"))
	}

	ctx := commandContext(cmd)

	var sprayCredFilters []credential.Entry
	if len(sprayCredIDFilter) > 0 {
		for _, credID := range sprayCredIDFilter {
			cred, err := dataStore.DB.GetCredentialByID(credID)
			if err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return withRecovery(fmt.Errorf("credential %d not found", credID), "List stored credentials with \"corsac credential\"")
				}
				return fmt.Errorf("could not load credential %d: %w", credID, err)
			}
			sprayCredFilters = append(sprayCredFilters, cred)
		}

	}

	workers, delay, maxRate, randomize := concurrency, sprayDelay, sprayMaxRate, sprayRandomize
	printCommandBanner(cmd)
	if sprayThrottle {
		printer.Warning("Throttle mode limits the spray to one request every 20 seconds")
		workers = 1
		delay = 20 * time.Second
		maxRate = 1
		randomize = true
	}

	detail := "Scope: local"
	if proxyHost != "" {
		detail = "Proxy: " + proxyHost
	}
	printer.Progress(render.Progress{
		Label:   "Testing Credentials",
		Metrics: []render.Metric{{Label: "Credentials", Value: strconv.Itoa(len(creds))}},
		Detail:  detail,
	})
	dialer, proxyScope, err := remote.GetConfiguredDialer(ctx, proxyHost, proxyUser, proxyPass, proxyKey, proxyFingerprint,
		dataStore.DB.GetHighestPrivilegeCredential, workers)
	if err != nil {
		return fmt.Errorf("could not set up the proxy: %w", err)
	}
	defer closeDialer(dialer)

	sprayConfig := spray.Options{
		Dialer:             dialer,
		ProxyScope:         proxyScope,
		Concurrency:        workers,
		OnAuthSuccess:      printer.AuthSuccess,
		OnAttemptError:     printer.AttemptError,
		OnProgress:         printer.SprayProgress,
		Context:            ctx,
		StopOnFirstSuccess: stopOnFirstSuccess,
		Include:            sprayInclude,
		Exclude:            sprayExclude,
		SprayHoneypots:     sprayHoneypots,
		SprayAll:           sprayAll,
		KeyFilter:          sprayKeyFilter,
		UserFilter:         sprayUserFilter,
		SourceFilter:       spraySourceFilter,
		CredFilters:        sprayCredFilters,
		AuthTimeout:        authTimeout,
		Delay:              delay,
		MaxRate:            maxRate,
		MaxTargets:         sprayMaxTargets,
		Randomize:          randomize,
	}

	sprayService := spray.New(dataStore)

	if len(args) > 0 {
		sprayConfig.Include = append(sprayConfig.Include, args...)
	}

	if verbose {
		printer.SpraySettings(sprayConfig, len(creds))
	}
	summary, runErr := sprayService.Spray(retestMode, sprayConfig)
	printer.FinishProgress()
	printer.SpraySummary(summary, runErr)
	if writeErr := printer.Err(); writeErr != nil {
		return errors.Join(runErr, fmt.Errorf("could not write output: %w", writeErr))
	}
	if runErr != nil {
		return markReported(fmt.Errorf("spray hosts: %w", runErr))
	}
	if summary.Pending > 0 || summary.Errors > 0 {
		return markReported(fmt.Errorf("credential test incomplete: %s and %s",
			render.CountLabel(summary.Pending, "pending attempt", "pending attempts"),
			render.CountLabel(summary.Errors, "error", "errors")))
	}
	return nil
}
