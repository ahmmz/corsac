package cmd

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/ahmmz/corsac/internal/remote"
	"github.com/ahmmz/corsac/internal/render"
	"github.com/ahmmz/corsac/internal/target"
	"github.com/ahmmz/corsac/internal/transfer"
	"github.com/ahmmz/corsac/internal/workspace"
)

var downloadCmd = &cobra.Command{
	Aliases: []string{"dl"},
	Use:     "download <HOST:REMOTE_PATH> [LOCAL_PATH]",
	Short:   "Download files or directories from a host",
	Long: `Download files or directories from a host over SSH using a stored credential.
Defaults to .corsac/collection/<scope>/<host>/manual/ when no destination is given.`,
	Example: `  corsac download server:/etc/passwd
  corsac download server:/etc/passwd ./passwd.txt
  corsac download server:/var/log/ --recursive --output ./logs --max-size 100
  corsac download admin@server:2222:/home/admin/.ssh/
  corsac download '[2001:db8::10]:/etc/ssh/sshd_config'`,
	Args: validateArgs(func(cmd *cobra.Command, args []string) error {
		if err := argCount(1, 2)(cmd, args); err != nil {
			return err
		}
		if len(args) == 2 && cmd.Flags().Changed("output") {
			return fmt.Errorf("a local path and --output cannot be used together")
		}
		return nil
	}),
	RunE: runDownload,
}

var (
	downloadRecursive bool
	downloadOutput    string
	downloadOverwrite bool
	downloadMaxSize   int
)

var uploadCmd = &cobra.Command{
	Aliases: []string{"up", "ul"},
	Use:     "upload <LOCAL_PATH> <HOST:REMOTE_PATH>",
	Short:   "Upload files or directories to a host",
	Long: `Upload files or directories to a host over SFTP using a stored credential
(runs as the login user without sudo escalation).`,
	Example: `  corsac upload ./tool server:/tmp/
  corsac upload ./tools/ server:/tmp/tools/ --recursive
  corsac upload ./artifact.bin admin@server:2222:/home/admin/
  corsac upload ./artifact.bin '[2001:db8::10]:/tmp/'`,
	Args: validateArgs(argCount(2, 2)),
	RunE: runUpload,
}

var uploadRecursive bool

func init() {
	downloadCmd.Flags().BoolVarP(&downloadRecursive, "recursive", "r", false, "Download directory recursively")
	downloadCmd.Flags().StringVarP(&downloadOutput, "output", "o", "", "Output file or directory (default: .corsac/collection/{scope}/{host}/manual/)")
	downloadCmd.Flags().BoolVar(&downloadOverwrite, "overwrite", false, "Overwrite existing files")
	downloadCmd.Flags().IntVar(&downloadMaxSize, "max-size", 0, "Maximum file size in MiB (0 is unlimited)")
	addProxyFlags(downloadCmd)
	uploadCmd.Flags().BoolVarP(&uploadRecursive, "recursive", "r", false, "Upload directory recursively")
	addProxyFlags(uploadCmd)
}

func runDownload(cmd *cobra.Command, args []string) error {
	printer := commandPrinter(cmd)
	defer printer.FinishProgress()
	ctx := commandContext(cmd)
	if dataStore == nil || dataStore.DB == nil {
		return fmt.Errorf("database is not initialized")
	}

	arg := args[0]
	user, host, remotePath, err := target.ParseTransferEndpoint(arg)
	if err != nil {
		return fmt.Errorf("invalid remote source %q: %w", arg, err)
	}

	target, err := storedCredential(host, user)
	if err != nil {
		return err
	}

	localPath := downloadOutput
	if len(args) > 1 {
		localPath = args[1]
	}
	localPath, err = dataStore.PrepareDownloadPath(target.Address, target.ProxyScope, remotePath, localPath, downloadOverwrite)
	if err != nil {
		if _, exists := errors.AsType[*workspace.DestinationExistsError](err); exists {
			return withRecovery(err, "Choose another output path or pass --overwrite")
		}
		return err
	}

	effectiveProxy := remote.EffectiveProxyHost(proxyHost, target.ProxyScope)
	printer.DownloadSettings(target, localPath, remotePath)

	dialer, _, err := remote.GetConfiguredDialer(ctx, effectiveProxy, proxyUser, proxyPass, proxyKey, proxyFingerprint,
		dataStore.DB.GetHighestPrivilegeCredential, concurrency)
	if err != nil {
		return fmt.Errorf("could not set up the proxy: %w", err)
	}
	defer closeDialer(dialer)

	client, err := remote.ConnectToHost(ctx, dialer, *target)
	if err != nil {
		return fmt.Errorf("could not connect to %s@%s: %w", target.User, target.Address, err)
	}
	defer func() { _ = client.Close() }()

	downloader, err := transfer.New(client, filepath.Dir(localPath))
	if err != nil {
		return err
	}
	defer func() { _ = downloader.Close() }()

	stopProgress := startTransferProgress(ctx, downloader, printer, remotePath)
	defer stopProgress()

	operation, err := downloader.Download(ctx, remotePath, localPath, transfer.DownloadOptions{
		Recursive: downloadRecursive, MaxSizeMB: downloadMaxSize, Access: target,
		OnDirectoryDetected: printer.DownloadDirectoryDetected,
	})
	stopProgress()
	if err != nil {
		if operation.Directory {
			err = printer.InterruptedDownload(operation, err)
			return fmt.Errorf("could not download %q: %w", remotePath, err)
		}
		return fmt.Errorf("could not download %q: %w", remotePath, err)
	}
	if operation.Directory {
		summary := transfer.Summarize(operation.Results)
		printer.TransferSummary("Downloaded", summary, operation.Duration, localPath, false)
		printer.DownloadResults(operation.Results)
		if err := printer.Err(); err != nil {
			return fmt.Errorf("could not write output: %w", err)
		}
		if summary.Failed > 0 {
			return markReported(fmt.Errorf("%s in %q failed to download", render.CountLabel(summary.Failed, "file", "files"), remotePath))
		}
	} else {
		result := operation.Results[0]
		if result.Skipped {
			printer.DownloadSkipped(result)
		} else {
			printer.TransferResult("Downloaded", result)
		}
	}
	if err := printer.Err(); err != nil {
		return fmt.Errorf("could not write output: %w", err)
	}
	return nil
}

func runUpload(cmd *cobra.Command, args []string) error {
	printer := commandPrinter(cmd)
	defer printer.FinishProgress()
	ctx := commandContext(cmd)

	if dataStore == nil || dataStore.DB == nil {
		return fmt.Errorf("database is not initialized")
	}

	localPath := args[0]
	remoteArg := args[1]

	localPath, info, err := dataStore.ResolveUploadSource(localPath)
	if err != nil {
		return err
	}

	if info.IsDir() && !uploadRecursive {
		return withRecovery(fmt.Errorf("local path %q is a directory", localPath), "Add --recursive to upload a directory")
	}

	user, host, remotePath, err := target.ParseTransferEndpoint(remoteArg)
	if err != nil {
		return fmt.Errorf("invalid remote destination %q: %w", remoteArg, err)
	}

	target, err := storedCredential(host, user)
	if err != nil {
		return err
	}

	effectiveProxy := remote.EffectiveProxyHost(proxyHost, target.ProxyScope)
	printer.UploadSettings(target, localPath, remotePath)

	dialer, _, err := remote.GetConfiguredDialer(ctx, effectiveProxy, proxyUser, proxyPass, proxyKey, proxyFingerprint,
		dataStore.DB.GetHighestPrivilegeCredential, concurrency)
	if err != nil {
		return fmt.Errorf("could not set up the proxy: %w", err)
	}
	defer closeDialer(dialer)

	client, err := remote.ConnectToHost(ctx, dialer, *target)
	if err != nil {
		return fmt.Errorf("could not connect to %s@%s: %w", target.User, target.Address, err)
	}
	defer func() { _ = client.Close() }()

	printer.UploadPrivilegeNotice(target)

	uploader, err := transfer.New(client, "")
	if err != nil {
		return err
	}
	defer func() { _ = uploader.Close() }()

	stopProgress := startTransferProgress(ctx, uploader, printer, remotePath)
	defer stopProgress()

	operation, err := uploader.Upload(ctx, localPath, remotePath, uploadRecursive)
	stopProgress()
	if operation.Directory {
		if err != nil && len(operation.Results) == 0 {
			return fmt.Errorf("could not upload %q: %w", localPath, err)
		}
		summary := transfer.Summarize(operation.Results)
		printer.TransferSummary("Uploaded", summary, operation.Duration, operation.Destination, err != nil)
		if writeErr := printer.Err(); writeErr != nil {
			return errors.Join(err, fmt.Errorf("could not write output: %w", writeErr))
		}
		if err != nil {
			return fmt.Errorf("could not upload %q: %w", localPath, err)
		}
		if summary.Failed > 0 {
			return fmt.Errorf("%s in %q failed to upload", render.CountLabel(summary.Failed, "file", "files"), localPath)
		}
	} else {
		if err != nil {
			return fmt.Errorf("could not upload %q: %w", localPath, err)
		}
		printer.TransferResult("Uploaded", operation.Results[0])
	}
	if err := printer.Err(); err != nil {
		return fmt.Errorf("could not write output: %w", err)
	}
	return nil
}

func startTransferProgress(ctx context.Context, transfer *transfer.Client, printer *render.Terminal, subject string) func() {
	if !printer.StatusInteractive() || printer.Quiet() {
		return func() {}
	}
	progressCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	detail := ""
	if subject != "" {
		detail = "Path: " + subject
	}
	printer.Progress(render.Progress{Label: "Preparing Transfer", Detail: detail})
	go func() {
		defer close(done)
		defer printer.FinishProgress()
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-progressCtx.Done():
				return
			case <-ticker.C:
				progress := transfer.GetProgress()
				printer.TransferProgress(progress)
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}
