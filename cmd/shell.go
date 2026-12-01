package cmd

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/prompt"
	"github.com/ahmmz/corsac/internal/remote"
	"github.com/ahmmz/corsac/internal/render"
	"github.com/ahmmz/corsac/internal/report"
	"github.com/ahmmz/corsac/internal/shell"
)

var shellCmd = &cobra.Command{
	Aliases: []string{"sh"},
	Use:     "shell [HOST]",
	Short:   "Open an interactive SSH shell on a host",
	Long:    `Open an interactive SSH session using a working credential from the database. Omit HOST to pick from a list.`,
	Example: `  corsac shell
  corsac shell 10.42.0.11
  corsac shell 10.42.0.11:22
  corsac shell user@10.42.0.11
  corsac shell --list`,
	Args: validateArgs(argCount(0, 1)),
	RunE: runShell,
}

var (
	shellList bool
)

func init() {
	shellCmd.Flags().BoolVar(&shellList, "list", false, "List available hosts and accounts without connecting")
	addProxyFlags(shellCmd)
}

func runShell(cmd *cobra.Command, args []string) error {
	printer := commandPrinter(cmd)
	if dataStore == nil || dataStore.DB == nil {
		return fmt.Errorf("database is not initialized")
	}

	reports := report.New(dataStore)
	targets, err := reports.GetValidCredentials(proxyHost)
	if err != nil {
		return fmt.Errorf("could not load hosts with valid credentials: %w", err)
	}

	if shellList {
		if len(targets) == 0 {
			stored := false
			if proxyHost != "" {
				existing, err := reports.GetValidCredentials("")
				if err != nil {
					return fmt.Errorf("could not load hosts with valid credentials: %w", err)
				}
				stored = len(existing) > 0
			}
			printer.ShellTargetsEmpty(proxyHost, stored)
		} else {
			printer.ShellTargets(targets, proxyHost)
			printer.Tip("Connect to a host with \"corsac shell <host>\"")
		}
		return printer.Err()
	}

	if len(targets) == 0 {
		printer.Error("No hosts with valid credentials found")
		printer.Help("Test credentials against discovered hosts with \"corsac spray\"")
		return markReported(fmt.Errorf("no hosts with valid credentials"))
	}

	var target *credential.Access
	if len(args) == 0 {
		prompter := prompt.Auto(cmd.InOrStdin(), cmd.ErrOrStderr(), printer)
		if !prompter.Interactive() {
			return fmt.Errorf("a host argument is required when input is not interactive")
		}
		targetVal, err := selectShellTarget(prompter, printer, targets)
		if err != nil {
			return fmt.Errorf("could not select a host: %w", err)
		}
		target = &targetVal
	} else {
		targetUser, targetAddr, err := shell.ParseTarget(args[0])
		if err != nil {
			return err
		}

		target, err = storedCredential(targetAddr, targetUser)
		if err != nil {
			return err
		}
	}

	effectiveProxy := remote.EffectiveProxyHost(proxyHost, target.ProxyScope)
	printer.ShellSettings(target)

	dialer, _, err := remote.GetConfiguredDialer(commandContext(cmd), effectiveProxy, proxyUser, proxyPass, proxyKey, proxyFingerprint,
		dataStore.DB.GetHighestPrivilegeCredential, concurrency)
	if err != nil {
		return fmt.Errorf("could not set up the proxy: %w", err)
	}
	defer closeDialer(dialer)

	client, err := remote.ConnectToHost(commandContext(cmd), dialer, *target)
	if err != nil {
		return fmt.Errorf("could not connect to %s@%s: %w", target.User, target.Address, err)
	}
	defer func() { _ = client.Close() }()

	printer.ShellConnected(target)

	uploadDir := dataStore.GetUploadDir()
	downloadDir := filepath.Join(dataStore.GetCollectionPath(target.Address, target.ProxyScope), "manual")

	setup, err := shell.Prepare(target, uploadDir, downloadDir)
	if err != nil {
		return err
	}
	setup.Config.OnIssue = printer.ShellIssue
	printer.ShellSetup(setup)
	if err := shell.Interactive(client, setup.Config, uploadDir, downloadDir); err != nil {
		return fmt.Errorf("shell session failed: %w", err)
	}

	printer.Blank()
	printer.Success("Shell session closed")
	if err := printer.Err(); err != nil {
		return fmt.Errorf("could not write output: %w", err)
	}
	return nil
}

func selectShellTarget(prompter prompt.Reader, printer *render.Terminal, targets []credential.Access) (credential.Access, error) {
	printer.ShellTargets(targets, proxyHost)
	for {
		value, err := prompter.Text(fmt.Sprintf("Select Target (1-%d)", len(targets)), "")
		if err != nil {
			return credential.Access{}, err
		}
		choice, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil || choice < 1 || choice > len(targets) {
			printer.Warning(fmt.Sprintf("Enter a number between 1 and %d", len(targets)))
			continue
		}

		return targets[choice-1], nil
	}
}
