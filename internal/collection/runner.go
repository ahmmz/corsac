package collection

import (
	"context"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/ahmmz/corsac/internal/config"
	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/files"
	"github.com/ahmmz/corsac/internal/remote"
	"github.com/ahmmz/corsac/internal/transfer"
)

type hostCollectionRun struct {
	service        *Service
	ctx            context.Context
	access         *credential.Access
	profile        *config.Profile
	fileTransfer   *transfer.Client
	cmdExecutor    *remote.CommandExecutor
	completedItems map[collectionItemKey]bool
	result         *Result
	outputDir      string
	addr           string
	user           string
	sessionID      int64
	itemsTotal     int
	homeDir        string
	homeDirChecked bool
}

func (run *hostCollectionRun) resolvePath(remotePath string) string {
	if remotePath != "~" && !strings.HasPrefix(remotePath, "~/") {
		return remotePath
	}
	if !run.homeDirChecked {
		run.homeDirChecked = true
		if sftpClient := run.fileTransfer.GetSFTPClient(); sftpClient != nil {
			if wd, err := sftpClient.Getwd(); err == nil && wd != "" {
				run.homeDir = wd
			}
		}
	}
	if run.homeDir == "" {
		return remotePath
	}
	if remotePath == "~" {
		return run.homeDir
	}
	return path.Join(run.homeDir, strings.TrimPrefix(remotePath, "~/"))
}

func (run *hostCollectionRun) reportProgress(completed int, item string) {
	if run.service.onProgress == nil {
		return
	}
	run.service.onProgress(Progress{
		Host:      run.addr,
		Completed: completed,
		Total:     run.itemsTotal,
		Item:      item,
	})
}

func (run *hostCollectionRun) recordItem(itemType, source, status, message string) error {
	itemID, err := run.service.ds.DB.CreateCollectionItem(run.sessionID, itemType, source)
	if err != nil {
		return fmt.Errorf("record %s %q: %w", itemType, source, err)
	}
	if err := run.updateItem(itemID, status, 0, message); err != nil {
		return err
	}
	if status == "success" || status == "skipped" {
		run.completedItems[collectionItemKey{itemType: itemType, source: source}] = true
	}
	return nil
}

func (run *hostCollectionRun) updateItem(itemID int64, status string, size int64, message string) error {
	if err := run.service.ds.DB.UpdateCollectionItem(itemID, status, size, message); err != nil {
		return fmt.Errorf("record collection item %d: %w", itemID, err)
	}
	return nil
}

func (run *hostCollectionRun) collectFiles() error {
	for i, item := range run.profile.Files {
		if err := run.ctx.Err(); err != nil {
			return err
		}
		run.reportProgress(i, item.Path)
		targetPath := run.resolvePath(item.Path)
		if run.completedItems[collectionItemKey{itemType: "file", source: targetPath}] || run.completedItems[collectionItemKey{itemType: "file", source: item.Path}] {
			log.Debug().Str("user", run.user).Str("host", run.addr).Str("path", targetPath).Msg("collection item already completed")
			continue
		}

		// Check privilege before expansion to skip early when the account lacks it.
		if !config.HasRequiredPrivilege(run.access, item.RequiredPrivilege) {
			log.Debug().Str("user", run.user).Str("host", run.addr).Str("path", targetPath).
				Str("required_privilege", string(item.RequiredPrivilege)).Msg("collection file skipped for insufficient privilege")

			if err := run.recordItem("file", targetPath, "skipped", "insufficient privileges"); err != nil {
				return err
			}
			continue
		}

		useSudo := remote.ShouldUseSudo(run.access)

		filePaths, err := run.service.expandWildcardPaths(run.ctx, targetPath, run.cmdExecutor, run.access, useSudo)
		if err != nil {
			log.Debug().Err(err).Str("host", run.addr).Str("pattern", targetPath).Msg("collection file pattern expansion failed")
			if dbErr := run.recordItem("file", targetPath, collectionItemErrorStatus(run.ctx, err), collectionItemErrorMessage(err)); dbErr != nil {
				return errors.Join(err, dbErr)
			}
			if item.AbortOnFailure {
				return fmt.Errorf("%w: file %q", ErrAbortOnFailure, item.Path)
			}
			continue
		}

		if item.MaxFiles > 0 && len(filePaths) > item.MaxFiles {
			log.Debug().Str("pattern", targetPath).Int("files", len(filePaths)).Int("limit", item.MaxFiles).Msg("collection files limited")
			filePaths = filePaths[:item.MaxFiles]
		}

		for _, filePath := range filePaths {
			if filePath == "" {
				continue
			}
			if run.completedItems[collectionItemKey{itemType: "file", source: filePath}] {
				log.Debug().Str("user", run.user).Str("host", run.addr).Str("path", filePath).Msg("collection item already completed")
				continue
			}

			itemID, err := run.service.ds.DB.CreateCollectionItem(run.sessionID, "file", filePath)
			if err != nil {
				return fmt.Errorf("record collection file: %w", err)
			}

			localPath, err := files.LocalPathForRemote(filepath.Join(run.outputDir, "files"), filePath)
			if err != nil {
				if err := run.updateItem(itemID, "failed", 0, err.Error()); err != nil {
					return err
				}
				continue
			}

			var transferResult *transfer.Result
			if useSudo {
				transferResult, err = run.fileTransfer.DownloadFileWithSudo(run.ctx, filePath, localPath, item.MaxSizeMB, run.access)
			} else {
				transferResult, err = run.fileTransfer.DownloadFile(run.ctx, filePath, localPath, item.MaxSizeMB)
			}
			if err != nil || transferResult == nil || (!transferResult.Success && !transferResult.Skipped) {
				errorMsg := ""
				status := "failed"
				if err != nil {
					errorMsg = collectionItemErrorMessage(err)
					status = collectionItemErrorStatus(run.ctx, err)
				} else if transferResult == nil {
					errorMsg = "file transfer returned no result"
				} else if transferResult.Error != nil {
					errorMsg = collectionItemErrorMessage(transferResult.Error)
					status = collectionItemErrorStatus(run.ctx, transferResult.Error)
				}
				log.Debug().Str("user", run.user).Str("host", run.addr).Str("path", filePath).Str("error", errorMsg).Msg("collection file failed")
				if err := run.updateItem(itemID, status, 0, errorMsg); err != nil {
					return err
				}
				if status == "skipped" {
					run.completedItems[collectionItemKey{itemType: "file", source: filePath}] = true
				}
				if item.AbortOnFailure {
					return fmt.Errorf("%w: file %q", ErrAbortOnFailure, filePath)
				}
				continue
			}

			if transferResult.Skipped {
				log.Debug().Str("user", run.user).Str("host", run.addr).Str("path", filePath).Str("reason", transferResult.SkipReason).Msg("collection file skipped")
				if err := run.updateItem(itemID, "skipped", 0, transferResult.SkipReason); err != nil {
					return err
				}
				run.completedItems[collectionItemKey{itemType: "file", source: filePath}] = true
				continue
			}

			log.Debug().Str("user", run.user).Str("host", run.addr).Str("path", filePath).Int64("bytes", transferResult.SizeBytes).Msg("collection file completed")
			if err := run.updateItem(itemID, "success", transferResult.SizeBytes, ""); err != nil {
				return err
			}
			run.completedItems[collectionItemKey{itemType: "file", source: filePath}] = true
			run.result.FilesCollected++
			run.result.BytesTransferred += transferResult.SizeBytes
		}
	}
	return nil
}

func (run *hostCollectionRun) collectDirectories() error {
	base := len(run.profile.Files)
	for i, item := range run.profile.Directories {
		if err := run.ctx.Err(); err != nil {
			return err
		}
		run.reportProgress(base+i, item.Path)
		targetPath := run.resolvePath(item.Path)
		if run.completedItems[collectionItemKey{itemType: "directory", source: targetPath}] || run.completedItems[collectionItemKey{itemType: "directory", source: item.Path}] {
			log.Debug().Str("user", run.user).Str("host", run.addr).Str("path", targetPath).Msg("collection item already completed")
			continue
		}

		// Check privilege before expansion to skip early when the account lacks it.
		if !config.HasRequiredPrivilege(run.access, item.RequiredPrivilege) {
			log.Debug().Str("user", run.user).Str("host", run.addr).Str("path", targetPath).
				Str("required_privilege", string(item.RequiredPrivilege)).Msg("collection directory skipped for insufficient privilege")

			if err := run.recordItem("directory", targetPath, "skipped", "insufficient privileges"); err != nil {
				return err
			}
			continue
		}

		useSudo := remote.ShouldUseSudo(run.access)

		dirPaths, err := run.service.expandWildcardPaths(run.ctx, targetPath, run.cmdExecutor, run.access, useSudo)
		if err != nil {
			log.Debug().Err(err).Str("host", run.addr).Str("pattern", targetPath).Msg("collection directory pattern expansion failed")
			if dbErr := run.recordItem("directory", targetPath, collectionItemErrorStatus(run.ctx, err), collectionItemErrorMessage(err)); dbErr != nil {
				return errors.Join(err, dbErr)
			}
			if item.AbortOnFailure {
				return fmt.Errorf("%w: directory %q", ErrAbortOnFailure, item.Path)
			}
			continue
		}

		targetFilesDownloaded := 0
		targetMaxFiles := item.MaxFiles

		for _, dirPath := range dirPaths {
			if run.completedItems[collectionItemKey{itemType: "directory", source: dirPath}] {
				log.Debug().Str("user", run.user).Str("host", run.addr).Str("path", dirPath).Msg("collection item already completed")
				continue
			}
			itemID, dbErr := run.service.ds.DB.CreateCollectionItem(run.sessionID, "directory", dirPath)
			if dbErr != nil {
				return fmt.Errorf("record collection directory: %w", dbErr)
			}

			if targetMaxFiles > 0 && targetFilesDownloaded >= targetMaxFiles {
				log.Debug().Str("host", run.addr).Str("path", dirPath).Int("limit", targetMaxFiles).Msg("collection directory skipped after file limit")
				if err := run.updateItem(itemID, "skipped", 0, "target max files limit reached"); err != nil {
					return err
				}
				run.completedItems[collectionItemKey{itemType: "directory", source: dirPath}] = true
				continue
			}

			localPath, err := files.LocalPathForRemote(filepath.Join(run.outputDir, "files"), dirPath)
			if err != nil {
				if err := run.updateItem(itemID, "failed", 0, err.Error()); err != nil {
					return err
				}
				continue
			}

			remainingFiles := 0
			if targetMaxFiles > 0 {
				remainingFiles = targetMaxFiles - targetFilesDownloaded
				if remainingFiles <= 0 {
					break
				}
			}

			// Sudo always uses compressed tar transfer. For directories, MaxSizeMB
			// is the total directory size limit.
			if useSudo {
				transferResults, err := run.fileTransfer.DownloadDirectoryWithSudo(run.ctx, dirPath, localPath, item.ExcludePatterns, item.MaxSizeMB, remainingFiles, run.access)
				if err != nil {
					status := collectionItemErrorStatus(run.ctx, err)
					log.Debug().Err(err).Str("user", run.user).Str("host", run.addr).Str("path", dirPath).Msg("collection directory failed")
					if err := run.updateItem(itemID, status, 0, collectionItemErrorMessage(err)); err != nil {
						return err
					}
					if status == "skipped" {
						run.completedItems[collectionItemKey{itemType: "directory", source: dirPath}] = true
					}
					if item.AbortOnFailure {
						return fmt.Errorf("%w: directory %q", ErrAbortOnFailure, dirPath)
					}
					continue
				}

				dirSummary := transfer.Summarize(transferResults)
				log.Debug().Str("user", run.user).Str("host", run.addr).Str("path", dirPath).Int("files", dirSummary.Succeeded).Int64("bytes", dirSummary.TotalSize).Msg("collection directory completed")
				if err := run.updateItem(itemID, "success", dirSummary.TotalSize, ""); err != nil {
					return err
				}
				run.completedItems[collectionItemKey{itemType: "directory", source: dirPath}] = true
				run.result.FilesCollected += dirSummary.Succeeded
				run.result.BytesTransferred += dirSummary.TotalSize
				targetFilesDownloaded += dirSummary.Succeeded
				continue
			}

			// Compressed transfer is faster: one transfer for the whole directory.
			if item.Compressed {
				transferResult, err := run.fileTransfer.DownloadDirectoryCompressed(run.ctx, dirPath, localPath, item.ExcludePatterns, item.MaxSizeMB, remainingFiles)
				if err != nil || transferResult == nil || !transferResult.Success {
					errorMsg := ""
					status := "failed"
					if err != nil {
						errorMsg = collectionItemErrorMessage(err)
						status = collectionItemErrorStatus(run.ctx, err)
					} else if transferResult == nil {
						errorMsg = "compressed directory transfer returned no result"
					} else if transferResult.Error != nil {
						errorMsg = collectionItemErrorMessage(transferResult.Error)
						status = collectionItemErrorStatus(run.ctx, transferResult.Error)
					}
					log.Debug().Str("user", run.user).Str("host", run.addr).Str("path", dirPath).Str("error", errorMsg).Msg("collection directory failed")
					if err := run.updateItem(itemID, status, 0, errorMsg); err != nil {
						return err
					}
					if status == "skipped" {
						run.completedItems[collectionItemKey{itemType: "directory", source: dirPath}] = true
					}
					if item.AbortOnFailure {
						return fmt.Errorf("%w: directory %q", ErrAbortOnFailure, dirPath)
					}
					continue
				}

				log.Debug().Str("user", run.user).Str("host", run.addr).Str("path", dirPath).Int64("bytes", transferResult.SizeBytes).Msg("collection directory completed")
				if err := run.updateItem(itemID, "success", transferResult.SizeBytes, ""); err != nil {
					return err
				}
				run.completedItems[collectionItemKey{itemType: "directory", source: dirPath}] = true
				run.result.FilesCollected++
				run.result.BytesTransferred += transferResult.SizeBytes
				continue
			}

			// Fall back to file-by-file transfer (exclude patterns, size and file
			// limits). For directories, MaxSizeMB is the total directory size limit.
			transferResults, err := run.fileTransfer.DownloadDirectory(run.ctx, dirPath, localPath, item.ExcludePatterns, item.MaxSizeMB, remainingFiles)
			if err != nil {
				status := collectionItemErrorStatus(run.ctx, err)
				log.Debug().Err(err).Str("user", run.user).Str("host", run.addr).Str("path", dirPath).Msg("collection directory failed")
				if err := run.updateItem(itemID, status, 0, collectionItemErrorMessage(err)); err != nil {
					return err
				}
				if status == "skipped" {
					run.completedItems[collectionItemKey{itemType: "directory", source: dirPath}] = true
				}
				if item.AbortOnFailure {
					return fmt.Errorf("%w: directory %q", ErrAbortOnFailure, dirPath)
				}
				continue
			}

			dirSummary := transfer.Summarize(transferResults)
			targetFilesDownloaded += dirSummary.Succeeded

			if dirSummary.Succeeded > 0 {
				log.Debug().Str("user", run.user).Str("host", run.addr).Str("path", dirPath).Int("files", dirSummary.Succeeded).Int64("bytes", dirSummary.TotalSize).Msg("collection directory completed")
				if err := run.updateItem(itemID, "success", dirSummary.TotalSize, ""); err != nil {
					return err
				}
				run.completedItems[collectionItemKey{itemType: "directory", source: dirPath}] = true
				run.result.FilesCollected += dirSummary.Succeeded
				run.result.BytesTransferred += dirSummary.TotalSize
			} else if (dirSummary.Skipped > 0 || len(transferResults) == 0) && dirSummary.Failed == 0 {
				reason := "all files skipped"
				if len(transferResults) == 0 {
					reason = "empty directory"
				}
				log.Debug().Str("user", run.user).Str("host", run.addr).Str("path", dirPath).Int("files", dirSummary.Skipped).Msg("collection directory skipped")
				if err := run.updateItem(itemID, "skipped", 0, reason); err != nil {
					return err
				}
				run.completedItems[collectionItemKey{itemType: "directory", source: dirPath}] = true
			} else {
				log.Debug().Str("user", run.user).Str("host", run.addr).Str("path", dirPath).Int("failed", dirSummary.Failed).Int("skipped", dirSummary.Skipped).Msg("collection directory produced no files")
				if err := run.updateItem(itemID, "failed", 0, fmt.Sprintf("no files downloaded (%d failed)", dirSummary.Failed)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (run *hostCollectionRun) collectCommands() error {
	base := len(run.profile.Files) + len(run.profile.Directories)
	for i, cmdTarget := range run.profile.Commands {
		if err := run.ctx.Err(); err != nil {
			return err
		}
		item := cmdTarget.Name
		if item == "" {
			item = cmdTarget.Command
		}
		run.reportProgress(base+i, item)
		if run.completedItems[collectionItemKey{itemType: "command", source: cmdTarget.Command}] {
			log.Debug().Str("user", run.user).Str("host", run.addr).Str("command", cmdTarget.Name).Msg("collection item already completed")
			continue
		}

		if !config.HasRequiredPrivilege(run.access, cmdTarget.RequiredPrivilege) {
			log.Debug().Str("user", run.user).Str("host", run.addr).Str("command", cmdTarget.Name).
				Str("required_privilege", string(cmdTarget.RequiredPrivilege)).Msg("collection command skipped for insufficient privilege")
			if err := run.recordItem("command", cmdTarget.Command, "skipped", "insufficient privileges"); err != nil {
				return err
			}
			continue
		}

		// Use sudo when available to maximize privilege.
		cmdToExecute := remote.Command{Text: cmdTarget.Command}
		if remote.ShouldUseSudo(run.access) {
			var canUseSudo bool
			cmdToExecute, canUseSudo = remote.BuildSudoCommand(cmdTarget.Command, run.access.CredType, run.access.Secret.Reveal(), run.access.SudoNoPass)
			if canUseSudo {
				log.Debug().Str("host", run.addr).Str("command", cmdTarget.Name).Bool("passwordless", run.access.SudoNoPass).Msg("sudo enabled for collection command")
			} else {
				log.Debug().Str("host", run.addr).Str("command", cmdTarget.Name).Msg("sudo unavailable for collection command")
			}
		}

		itemID, dbErr := run.service.ds.DB.CreateCollectionItem(run.sessionID, "command", cmdTarget.Command)
		if dbErr != nil {
			return fmt.Errorf("record collection command: %w", dbErr)
		}

		timeout := time.Duration(cmdTarget.TimeoutSeconds) * time.Second
		if timeout == 0 {
			timeout = 30 * time.Second
		}

		cmdResult, err := run.cmdExecutor.Execute(run.ctx, cmdToExecute, timeout)
		if err != nil {
			if err := run.updateItem(itemID, collectionItemErrorStatus(run.ctx, err), 0, err.Error()); err != nil {
				return err
			}
			if cmdTarget.AbortOnFailure {
				return fmt.Errorf("%w: command %q", ErrAbortOnFailure, cmdTarget.Name)
			}
			continue
		}

		if err := saveCommandResult(run.service.ds.DB, cmdResult, itemID, run.outputDir, cmdTarget.Name, cmdTarget.Description); err != nil {
			if err := run.updateItem(itemID, "failed", 0, err.Error()); err != nil {
				return err
			}
			if cmdTarget.AbortOnFailure {
				return fmt.Errorf("%w: command %q", ErrAbortOnFailure, cmdTarget.Name)
			}
			continue
		}
		if !cmdResult.Success {
			if cmdTarget.AbortOnFailure {
				return fmt.Errorf("%w: command %q", ErrAbortOnFailure, cmdTarget.Name)
			}
			continue
		}

		run.result.CommandsRun++
	}
	return nil
}
