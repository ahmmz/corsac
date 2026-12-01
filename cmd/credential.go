package cmd

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"sort"

	"github.com/spf13/cobra"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/importer"
	"github.com/ahmmz/corsac/internal/prompt"
	"github.com/ahmmz/corsac/internal/render"
	"github.com/ahmmz/corsac/internal/store"
)

var credentialCmd = &cobra.Command{
	Aliases: []string{"cred", "c"},
	Use:     "credential",
	Short:   "List and manage SSH credentials",
	Long:    `List stored SSH keys and passwords. Secrets are redacted unless --include-secrets is set.`,
	Example: `  corsac credential
  corsac credential --type key --json
  corsac credential --json > credentials.json`,
	Args: validateArgs(cobra.NoArgs),
	RunE: runCredentialList,
}

var credentialAddCmd = &cobra.Command{
	Aliases: []string{"a"},
	Use:     "add USER SECRET_OR_FILE",
	Short:   "Add a credential",
	Long:    `Store a password or SSH private key for a user. Key file paths are detected automatically.`,
	Example: `  corsac credential add root root123
  corsac credential add root ~/.ssh/id_rsa`,
	Args: validateArgs(argCount(2, 2)),
	RunE: runCredentialAdd,
}

var credentialInspectCmd = &cobra.Command{
	Aliases: []string{"show", "view"},
	Use:     "inspect PATH [PATH...]",
	Short:   "Inspect SSH keys and credential files without importing them",
	Example: `  corsac credential inspect ~/.ssh/id_rsa
  corsac credential inspect /root/.ssh --include-secrets`,
	Args: validateArgs(argCount(1, -1)),
	RunE: runCredentialInspect,
}

var credentialImportCmd = &cobra.Command{
	Aliases: []string{"load", "i"},
	Use:     "import PATH [PATH...]",
	Short:   "Import credentials in bulk from files or directories",
	Long: `Import SSH keys and passwords from local paths, globs, stdin (-), or remote
[user@]host:path sources. Directories are scanned recursively.`,
	Example: `  corsac credential import /root/.ssh /home/*/.ssh --user root
  corsac credential import passwords.txt
  echo -e "root:root123" | corsac credential import -
  corsac credential import 10.42.0.11:/root/.ssh --user root
  corsac credential import user@10.42.0.11:/home/user/.ssh/id_rsa`,
	Args: validateArgs(argCount(1, -1)),
	RunE: runCredentialImport,
}

var (
	credentialDeleteHost      string
	credentialDeleteID        int64
	credentialDeleteUser      string
	credentialDeleteAll       bool
	credentialDeleteDryRun    bool
	credentialDeleteAssumeYes bool
)

var credentialDeleteCmd = &cobra.Command{
	Aliases: []string{"d", "del", "rm", "remove"},
	Use:     "delete",
	Short:   "Delete credentials",
	Long: `Delete stored credentials matching --id, --user, --source-host, or --all, along
with their saved logins. Pass --dry-run to preview or --yes to skip confirmation.`,
	Example: `  corsac credential delete --id 12
  corsac credential delete --user root
  corsac credential delete --all`,
	RunE: runCredentialDelete,
}

var (
	listIncludeSecrets    bool
	inspectIncludeSecrets bool
)

var (
	credentialUsername   string
	credentialSourceHost string
	credentialNotes      string
	listUserFilter       string
	listTypeFilter       string
	listHostFilter       string
	listSearchQuery      string
)

func init() {
	credentialCmd.AddCommand(credentialAddCmd)
	credentialCmd.AddCommand(credentialImportCmd)
	credentialCmd.AddCommand(credentialInspectCmd)
	addJSONFlag(credentialInspectCmd)
	addJSONFlag(credentialCmd)
	credentialCmd.AddCommand(credentialDeleteCmd)

	credentialImportCmd.Flags().StringVar(&credentialUsername, "user", "", "Default username to use for all credentials")
	credentialImportCmd.Flags().StringVar(&credentialSourceHost, "source-host", "", "Host to save as the source of these credentials")
	credentialImportCmd.Flags().StringVar(&credentialNotes, "notes", "", "Additional notes/description for these credentials")

	credentialAddCmd.Flags().StringVar(&credentialSourceHost, "source-host", "", "Host to save as the source of this credential")
	credentialAddCmd.Flags().StringVar(&credentialNotes, "notes", "", "Additional notes/description for the credential")

	credentialCmd.Flags().StringVar(&listUserFilter, "user", "", "Filter credentials by username")
	credentialCmd.Flags().StringVar(&listTypeFilter, "type", "", "Filter credentials by type (password or key)")
	credentialCmd.Flags().StringVar(&listHostFilter, "source-host", "", "Filter credentials by source host")
	credentialCmd.Flags().StringVar(&listSearchQuery, "search", "", "Search query for user, notes, or key fingerprint")
	credentialCmd.Flags().BoolVar(&listIncludeSecrets, "include-secrets", false, "Show plaintext passwords in output")
	credentialInspectCmd.Flags().BoolVar(&inspectIncludeSecrets, "include-secrets", false, "Show password values found during inspection")

	credentialDeleteCmd.Flags().StringVar(&credentialDeleteHost, "source-host", "", "Delete credentials from this source host")
	credentialDeleteCmd.Flags().Int64Var(&credentialDeleteID, "id", 0, "Delete credential by ID")
	credentialDeleteCmd.Flags().StringVar(&credentialDeleteUser, "user", "", "Delete credentials by username")
	credentialDeleteCmd.Flags().BoolVar(&credentialDeleteAll, "all", false, "Delete all credentials")
	credentialDeleteCmd.Flags().BoolVarP(&credentialDeleteDryRun, "dry-run", "n", false, "Preview matching credentials without deleting them")
	credentialDeleteCmd.Flags().BoolVarP(&credentialDeleteAssumeYes, "yes", "y", false, "Skip the confirmation prompt")

	addProxyFlags(credentialImportCmd)
	addProxyFlags(credentialInspectCmd)
}

func runCredentialAdd(cmd *cobra.Command, args []string) error {
	prepared := importer.PrepareCredential(args[0], args[1], credentialSourceHost, credentialNotes)
	if prepared.Encrypted {
		prompter := prompt.Auto(cmd.InOrStdin(), cmd.ErrOrStderr(), commandPrinter(cmd))
		if !prompter.Interactive() {
			return fmt.Errorf("encrypted private key needs an interactive terminal to enter its passphrase")
		}
		passphrase, err := prompter.Secret("Encrypted key passphrase")
		if err != nil {
			return fmt.Errorf("could not read the passphrase: %w", err)
		}
		if err := prepared.Decrypt(passphrase); err != nil {
			return err
		}
	}
	cred := prepared.Entry

	status, err := dataStore.DB.AddCredential(cred)
	if err != nil {
		return fmt.Errorf("could not add credential: %w", err)
	}
	printer := commandPrinter(cmd)
	if err := printer.CredentialAdded(cred, status, prepared.Fingerprint); err != nil {
		return fmt.Errorf("could not write output: %w", err)
	}
	return nil
}

func runCredentialInspect(cmd *cobra.Command, args []string) error {
	ctx := commandContext(cmd)

	opts := credentialProcessorOptions(cmd)

	inspection := importer.Inspect(ctx, args, opts)
	inspected, issues := inspection.Matches, inspection.Issues

	if wantsJSON(cmd) {
		if err := commandPrinter(cmd).CredentialInspectionJSON(inspected, issues, inspectIncludeSecrets); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if len(issues) > 0 {
			return fmt.Errorf("credential inspection found %s", render.CountLabel(len(issues), "problem", "problems"))
		}
		return nil
	}
	printer := commandPrinter(cmd)
	if err := printer.CredentialInspection(inspected, issues, inspectIncludeSecrets); err != nil {
		return err
	}
	if err := printer.Err(); err != nil {
		return fmt.Errorf("could not write output: %w", err)
	}
	if ctx.Err() != nil {
		printer.Warning("Credential inspection canceled")
		return markReported(ctx.Err())
	}
	if len(issues) > 0 {
		return markReported(fmt.Errorf("credential inspection completed with %s", render.CountLabel(len(issues), "problem", "problems")))
	}
	return nil
}

func runCredentialImport(cmd *cobra.Command, args []string) error {
	ctx := commandContext(cmd)

	opts := credentialProcessorOptions(cmd)

	result, err := importer.Import(ctx, dataStore.DB, args, opts)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			printer := commandPrinter(cmd)
			printer.Warning("Credential import canceled without saving changes")
			return markReported(err)
		}
		return fmt.Errorf("no credentials were imported: %w", err)
	}

	return finishCredentialImport(cmd, result)
}

func finishCredentialImport(cmd *cobra.Command, result importer.Result) error {
	printer := commandPrinter(cmd)
	problemCount := len(result.Rejected) + len(result.Failed)

	if err := printer.CredentialImport(result); err != nil {
		return err
	}

	if problemCount > 0 {
		return markReported(fmt.Errorf("credential import completed with %s", render.CountLabel(problemCount, "problem", "problems")))
	}
	return nil
}

func runCredentialList(cmd *cobra.Command, args []string) error {
	creds, err := dataStore.DB.SearchCredentials(listUserFilter, listTypeFilter, listHostFilter, listSearchQuery)
	if err != nil {
		return fmt.Errorf("could not load credentials: %w", err)
	}
	if wantsJSON(cmd) {
		return writeCredentialRecords(cmd, creds, listIncludeSecrets)
	}
	stored := false
	if len(creds) == 0 && (listUserFilter != "" || listTypeFilter != "" || listHostFilter != "" || listSearchQuery != "") {
		existing, err := dataStore.DB.GetAllCredentials()
		if err != nil {
			return fmt.Errorf("could not load credentials: %w", err)
		}
		stored = len(existing) > 0
	}
	return commandPrinter(cmd).Credentials(creds, listIncludeSecrets, stored,
		render.Filter{Label: "user", Value: listUserFilter}, render.Filter{Label: "type", Value: listTypeFilter},
		render.Filter{Label: "source-host", Value: listHostFilter}, render.Filter{Label: "search", Value: listSearchQuery})
}

func runCredentialDelete(cmd *cobra.Command, args []string) error {
	printer := commandPrinter(cmd)

	if !credentialDeleteAll && credentialDeleteID == 0 && credentialDeleteUser == "" && credentialDeleteHost == "" {
		return usageFailure(cmd, withRecovery(fmt.Errorf("no credentials selected"), "Choose credentials with --id, --user, --source-host, or --all"))
	}

	selected, err := dataStore.DB.SelectCredentialsForDeletion(credentialDeleteID, credentialDeleteUser, credentialDeleteHost, credentialDeleteAll)
	if errors.Is(err, sql.ErrNoRows) {
		return withRecovery(fmt.Errorf("credential %d not found", credentialDeleteID), "List stored credentials with \"corsac credential\"")
	}
	if err != nil {
		return err
	}
	if len(selected) == 0 {
		printer.Empty("No credentials match the selection")
		return printer.Err()
	}

	sort.Slice(selected, func(i, j int) bool { return selected[i].ID < selected[j].ID })
	printer.CredentialDeletion(selected)
	proceed, err := confirmDestructive(cmd, printer, deletionConfirmation{
		DryRun: credentialDeleteDryRun,
		Yes:    credentialDeleteAssumeYes,
		Label:  "Delete selected credentials?",
		Note:   "Removing credentials also deletes their saved logins",
	})
	if err != nil {
		return err
	}
	if !proceed {
		return printer.Err()
	}
	count, err := dataStore.DB.DeleteSelectedCredentials(commandContext(cmd), selected)
	if err != nil {
		return fmt.Errorf("no credentials were deleted: %w", err)
	}
	printer.Success("Deleted " + render.CountLabel(int(count), "credential", "credentials"))
	return printer.Err()
}

func writeCredentialRecords(cmd *cobra.Command, credentials []credential.Entry, includeSecrets bool) error {
	encoded, err := credential.Encode(credentials, "json", includeSecrets)
	if err != nil {
		return err
	}
	_, err = commandPrinter(cmd).ResultWriter().Write(encoded)
	return err
}

func credentialProcessorOptions(cmd *cobra.Command) importer.Options {
	opts := importer.Options{
		Input:            cmd.InOrStdin(),
		DefaultUser:      credentialUsername,
		SourceHost:       credentialSourceHost,
		Notes:            credentialNotes,
		ProxyHost:        proxyHost,
		ProxyUser:        proxyUser,
		ProxyPass:        proxyPass,
		ProxyKey:         proxyKey,
		ProxyFingerprint: proxyFingerprint,
		Concurrency:      concurrency,
		Database:         dataStore.DB,
		TempDir:          filepath.Join(dataStore.RootDir, "temp"),
	}

	if opts.SourceHost == "" {
		opts.SourceHost = importer.LocalSourceHost()
	}
	return opts
}

func storedCredential(address, user string) (*credential.Access, error) {
	credential, err := dataStore.DB.ResolveCredential(address, user, proxyHost)
	if _, ok := errors.AsType[*store.AmbiguousCredentialScopeError](err); ok {
		return nil, withRecovery(err, "Choose a scope with --proxy")
	}
	if errors.Is(err, sql.ErrNoRows) {
		if user != "" {
			address = user + "@" + address
		}
		return nil, withRecovery(fmt.Errorf("no valid credential for %s", address),
			"Test credentials against discovered hosts with \"corsac spray\"")
	}
	return credential, err
}
