package cmd

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/ahmmz/corsac/internal/host"
	"github.com/ahmmz/corsac/internal/render"
	"github.com/ahmmz/corsac/internal/report"
)

var (
	scopeFilter          string
	reportIncludeSecrets bool
)

var reportCmd = &cobra.Command{
	Aliases: []string{"r"},
	Args:    validateArgs(cobra.NoArgs),
	Use:     "report",
	Short:   "Review successful logins and SSH host keys",
	Long: `Show working credentials by host, or pass --view host-keys to inspect hosts that
share an SSH host key.`,
	Example: `  corsac report
  corsac report --json > report.json`,
	RunE: func(cmd *cobra.Command, args []string) error {
		reportView, _ := cmd.Flags().GetString("view")
		if reportView == "host-keys" {
			return runSharedHostKeys(cmd)
		}
		if reportView != "access" {
			return usageFailure(cmd, withRecovery(fmt.Errorf("unknown report view %q", reportView), "Use --view access or --view host-keys"))
		}
		if wantsJSON(cmd) {
			return runReportJSON(cmd)
		}
		return runReportTable(cmd)
	},
}

func runReportTable(cmd *cobra.Command) error {
	reports := report.New(dataStore)
	projection, err := reports.GetReport(scopeFilter)
	if err != nil {
		return fmt.Errorf("could not generate report: %w", err)
	}
	access := projection.ValidCredentials
	stored := false
	if len(access) == 0 && scopeFilter != "" {
		existing, err := reports.GetValidCredentials("")
		if err != nil {
			return fmt.Errorf("could not load valid credentials: %w", err)
		}
		stored = len(existing) > 0
	}
	return commandPrinter(cmd).Access(access, scopeFilter, reportIncludeSecrets, stored, &projection)
}

func runSharedHostKeys(cmd *cobra.Command) error {
	reports := report.New(dataStore)
	groups, err := reports.SharedHostKeys(scopeFilter)
	if err != nil {
		return fmt.Errorf("could not load SSH host keys: %w", err)
	}
	if groups == nil {
		groups = map[string][]host.Record{}
	}
	if wantsJSON(cmd) {
		return commandPrinter(cmd).JSON(groups)
	}
	if len(groups) == 0 {
		evidence, err := reports.HostKeyEvidence(scopeFilter)
		if err != nil {
			return fmt.Errorf("could not load SSH host keys: %w", err)
		}
		return commandPrinter(cmd).SharedHostKeysEmpty(scopeFilter, evidence)
	}
	var hosts []host.Record
	for _, group := range groups {
		hosts = append(hosts, group...)
	}
	return printHostsByKey(cmd, hosts, render.Filter{Label: "proxy-scope", Value: scopeFilter})
}

func runReportJSON(cmd *cobra.Command) error {
	report, err := report.New(dataStore).GetReport(scopeFilter)
	if err != nil {
		return fmt.Errorf("could not generate report: %w", err)
	}
	return commandPrinter(cmd).JSON(render.RedactedReport(report, reportIncludeSecrets))
}

func init() {
	reportCmd.PersistentFlags().StringVar(&scopeFilter, "proxy-scope", "", "Filter report by a specific proxy scope")
	reportCmd.PersistentFlags().BoolVar(&reportIncludeSecrets, "include-secrets", false, "Show plaintext passwords in report output")
	addJSONFlag(reportCmd)
	reportCmd.Flags().String("view", "access", "Select access or host-keys")
}
