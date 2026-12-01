package transfer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/files"
	"github.com/ahmmz/corsac/internal/remote"
)

// DownloadFile downloads a single file from the remote host. maxSizeMB is the
// maximum file size in MiB (zero disables the limit).
func (c *Client) DownloadFile(ctx context.Context, remotePath, localPath string, maxSizeMB int) (*Result, error) {
	startTime := time.Now()
	c.beginProgress(remotePath)
	result := &Result{
		SourcePath:      remotePath,
		DestinationPath: localPath,
	}

	select {
	case <-ctx.Done():
		result.Error = ctx.Err()
		return result, result.Error
	default:
	}

	if TransferIncremental {
		if exists, hash := c.fileExistsWithHash(localPath); exists {
			remoteHash, err := c.getRemoteHash(remotePath)
			if err == nil && remoteHash == hash {
				result.Skipped = true
				result.SkipReason = SkipUnchanged
				result.HashSHA256 = hash
				return result, nil
			}
		}
	}

	remoteFile, err := c.sftpClient.Open(remotePath)
	if err != nil {
		result.Error = fmt.Errorf("failed to open remote file: %w", err)
		return result, result.Error
	}
	defer func() { _ = remoteFile.Close() }()

	remoteInfo, err := remoteFile.Stat()
	if err != nil {
		result.Error = fmt.Errorf("failed to stat remote file: %w", err)
		return result, result.Error
	}

	if maxSizeMB > 0 {
		maxSizeBytes := int64(maxSizeMB) * 1024 * 1024
		if remoteInfo.Size() > maxSizeBytes {
			result.Skipped = true
			result.SkipReason = fmt.Sprintf("file size %d bytes exceeds limit of %d MiB", remoteInfo.Size(), maxSizeMB)
			log.Debug().Str("path", remotePath).Int64("bytes", remoteInfo.Size()).Int("limit_mib", maxSizeMB).Msg("file transfer skipped after size limit")
			return result, nil
		}
	}

	localFile, err := files.CreateAtomicFileWithinRoot(c.sessionDir, localPath, 0600)
	if err != nil {
		result.Error = fmt.Errorf("failed to create local file: %w", err)
		return result, result.Error
	}
	defer localFile.Abort()

	c.progress.mu.Lock()
	c.progress.TotalBytes = remoteInfo.Size()
	c.progress.mu.Unlock()

	hash := sha256.New()
	writer := io.MultiWriter(localFile, hash)

	buf := make([]byte, transferChunkSizeKB*1024)
	bytesTransferred, err := copyWithContext(ctx, writer, remoteFile, buf, func(bytes int64) {
		c.updateProgress(remotePath, bytes)
	})
	if err != nil {
		result.Error = fmt.Errorf("transfer failed: %w", err)
		return result, result.Error
	}

	result.SizeBytes = bytesTransferred
	result.HashSHA256 = hex.EncodeToString(hash.Sum(nil))

	if transferVerifyHash {
		remoteHash, err := c.getRemoteHash(remotePath)
		if err == nil && remoteHash != result.HashSHA256 {
			result.Error = fmt.Errorf("hash mismatch: local=%s remote=%s", result.HashSHA256, remoteHash)
			return result, result.Error
		}
	}

	_ = localFile.Chmod(remoteInfo.Mode().Perm())
	_ = os.Chtimes(localFile.Name(), time.Now(), remoteInfo.ModTime())
	if err := localFile.Commit(); err != nil {
		result.Error = fmt.Errorf("failed to commit local file: %w", err)
		return result, result.Error
	}

	result.Success = true
	result.DurationMs = time.Since(startTime).Milliseconds()

	return result, nil
}

// DownloadFileWithSudo downloads a file via sudo cat, for files needing elevated
// privileges.
func (c *Client) DownloadFileWithSudo(ctx context.Context, remotePath, localPath string, maxSizeMB int, access *credential.Access) (*Result, error) {
	startTime := time.Now()
	c.beginProgress(remotePath)
	result := &Result{
		SourcePath:      remotePath,
		DestinationPath: localPath,
	}

	select {
	case <-ctx.Done():
		result.Error = ctx.Err()
		return result, result.Error
	default:
	}

	session, err := c.sshClient.NewSession()
	if err != nil {
		result.Error = fmt.Errorf("failed to create SSH session: %w", err)
		return result, result.Error
	}

	statCmd, canUseSudo := remote.BuildSudoCommand(fmt.Sprintf("stat -c %%s -- %s", remote.ShellQuote(remotePath)), access.CredType, access.Secret.Reveal(), access.SudoNoPass)
	if !canUseSudo {
		_ = session.Close()
		result.Error = fmt.Errorf("cannot use sudo: key-based auth without passwordless sudo")
		return result, result.Error
	}

	statOutput, err := session.CombinedOutput(remote.ApplyCommand(session, statCmd))
	_ = session.Close()

	if err != nil {
		if strings.Contains(string(statOutput), "No such file or directory") {
			result.Error = fmt.Errorf("failed to stat file with sudo: %w", fs.ErrNotExist)
			return result, result.Error
		}
		result.Error = fmt.Errorf("failed to stat file with sudo: %w", err)
		return result, result.Error
	}

	var fileSize int64
	_, _ = fmt.Sscanf(strings.TrimSpace(string(statOutput)), "%d", &fileSize)

	if maxSizeMB > 0 {
		maxSizeBytes := int64(maxSizeMB) * 1024 * 1024
		if fileSize > maxSizeBytes {
			result.Skipped = true
			result.SkipReason = fmt.Sprintf("file size %d bytes exceeds limit of %d MiB", fileSize, maxSizeMB)
			log.Debug().Str("path", remotePath).Int64("bytes", fileSize).Int("limit_mib", maxSizeMB).Msg("file transfer skipped after size limit")
			return result, nil
		}
	}

	localFile, err := files.CreateAtomicFileWithinRoot(c.sessionDir, localPath, 0600)
	if err != nil {
		result.Error = fmt.Errorf("failed to create local file: %w", err)
		return result, result.Error
	}
	defer localFile.Abort()

	session, err = c.sshClient.NewSession()
	if err != nil {
		result.Error = fmt.Errorf("failed to create SSH session: %w", err)
		return result, result.Error
	}
	defer func() { _ = session.Close() }()

	stdout, err := session.StdoutPipe()
	if err != nil {
		result.Error = fmt.Errorf("failed to create stdout pipe: %w", err)
		return result, result.Error
	}

	catCmd, canUseSudo := remote.BuildSudoCommand("cat -- "+remote.ShellQuote(remotePath), access.CredType, access.Secret.Reveal(), access.SudoNoPass)
	if !canUseSudo {
		result.Error = fmt.Errorf("cannot use sudo: key-based auth without passwordless sudo")
		return result, result.Error
	}

	if err := session.Start(remote.ApplyCommand(session, catCmd)); err != nil {
		result.Error = fmt.Errorf("failed to start sudo cat: %w", err)
		return result, result.Error
	}

	c.progress.mu.Lock()
	c.progress.TotalBytes = fileSize
	c.progress.mu.Unlock()

	hash := sha256.New()
	writer := io.MultiWriter(localFile, hash)

	buf := make([]byte, transferChunkSizeKB*1024)
	bytesTransferred, err := copyWithContext(ctx, writer, stdout, buf, func(bytes int64) {
		c.updateProgress(remotePath, bytes)
	})

	waitErr := session.Wait()

	if err != nil {
		result.Error = fmt.Errorf("transfer failed: %w", err)
		return result, result.Error
	}

	if waitErr != nil {
		result.Error = fmt.Errorf("sudo cat command failed: %w", waitErr)
		return result, result.Error
	}

	result.SizeBytes = bytesTransferred
	result.HashSHA256 = hex.EncodeToString(hash.Sum(nil))
	if err := localFile.Commit(); err != nil {
		result.Error = fmt.Errorf("failed to commit local file: %w", err)
		return result, result.Error
	}
	result.Success = true
	result.DurationMs = time.Since(startTime).Milliseconds()

	return result, nil
}

// DownloadDirectoryWithSudo downloads a directory via sudo tar, for directories
// needing elevated privileges.
func (c *Client) DownloadDirectoryWithSudo(ctx context.Context, remotePath, localPath string, excludePatterns []string, maxSizeMB, maxFiles int, access *credential.Access) ([]*Result, error) {
	startTime := time.Now()
	c.beginProgress(remotePath)

	if maxSizeMB > 0 {
		duCmd, canUseSudo := remote.BuildSudoCommand(duSizeShellCommand(remotePath), access.CredType, access.Secret.Reveal(), access.SudoNoPass)
		if !canUseSudo {
			return nil, fmt.Errorf("cannot use sudo: key-based auth without passwordless sudo")
		}

		log.Debug().Str("path", remotePath).Msg("directory size check started")
		output, err := c.directorySizeCheck(ctx, duCmd)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if err != nil {
			log.Debug().Err(err).Str("path", remotePath).Msg("directory size check unavailable; enforcing transfer limits")
		}

		if dirSizeBytes, ok := parseDirectorySize(output); ok {
			maxBytes := int64(maxSizeMB) * 1024 * 1024
			if dirSizeBytes > maxBytes {
				return nil, fmt.Errorf("directory size (%s) exceeds limit of %d MiB", files.HumanizeBytes(dirSizeBytes), maxSizeMB)
			}
			log.Debug().Str("path", remotePath).Int64("bytes", dirSizeBytes).Int("limit_mib", maxSizeMB).Msg("directory size checked")
		}
	}

	tarFile, err := os.CreateTemp("", "corsac-*.tar.gz")
	if err != nil {
		return nil, fmt.Errorf("failed to create temp tar file: %w", err)
	}
	tmpTar := tarFile.Name()
	defer func() { _ = os.Remove(tmpTar) }()

	// BusyBox tar (Alpine) lacks --warning=no-file-changed, so use only options
	// supported by both GNU tar and BusyBox tar.
	var excludeFlags strings.Builder
	for _, pattern := range excludePatterns {
		excludeFlags.WriteString(" --exclude=")
		excludeFlags.WriteString(remote.ShellQuote(pattern))
	}

	tarCmd, canUseSudo := remote.BuildSudoCommand(fmt.Sprintf("tar czf -%s -C %s .", excludeFlags.String(), remote.ShellQuote(remotePath)), access.CredType, access.Secret.Reveal(), access.SudoNoPass)
	if !canUseSudo {
		return nil, fmt.Errorf("cannot use sudo: key-based auth without passwordless sudo")
	}

	session, err := c.sshClient.NewSession()
	if err != nil {
		return nil, fmt.Errorf("failed to create SSH session: %w", err)
	}
	defer func() { _ = session.Close() }()
	stopClose := context.AfterFunc(ctx, func() { _ = session.Close() })
	defer stopClose()

	stdout, err := session.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("failed to create stdout pipe: %w", err)
	}

	stderr, err := session.StderrPipe()
	if err != nil {
		return nil, fmt.Errorf("failed to create stderr pipe: %w", err)
	}

	if err := session.Start(remote.ApplyCommand(session, tarCmd)); err != nil {
		return nil, fmt.Errorf("failed to start sudo tar: %w", err)
	}

	var stderrBuf strings.Builder
	go func() {
		_, _ = io.Copy(&stderrBuf, stderr)
	}()

	archiveLimit := transferByteLimit(maxSizeMB)
	bytesTransferred, err := copyWithContext(ctx, tarFile, io.LimitReader(stdout, archiveLimit+1), nil, func(bytes int64) { c.updateProgress(remotePath, bytes) })
	if closeErr := tarFile.Close(); closeErr != nil && err == nil {
		err = closeErr
	}

	if err != nil {
		return nil, fmt.Errorf("failed to download tar archive: %w", err)
	}
	if bytesTransferred > archiveLimit {
		return nil, fmt.Errorf("compressed archive exceeds %s transfer limit", files.HumanizeBytes(archiveLimit))
	}

	if err := session.Wait(); err != nil {
		stderrMsg := strings.TrimSpace(stderrBuf.String())
		if strings.Contains(stderrMsg, "No such file or directory") {
			return nil, fmt.Errorf("sudo tar command failed: %w", fs.ErrNotExist)
		}
		if stderrMsg != "" {
			return nil, fmt.Errorf("sudo tar command failed: %w (stderr: %s)", err, stderrMsg)
		}
		return nil, fmt.Errorf("sudo tar command failed: %w", err)
	}

	if err := files.ExtractTarGz(tmpTar, localPath, archiveLimit, maxFiles); err != nil {
		return nil, fmt.Errorf("failed to extract tar archive: %w", err)
	}

	result := &Result{
		SourcePath:      remotePath,
		DestinationPath: localPath,
		SizeBytes:       bytesTransferred,
		Success:         true,
		DurationMs:      time.Since(startTime).Milliseconds(),
	}

	return []*Result{result}, nil
}

// directorySizeCheck bounds the optional preflight so a slow filesystem cannot
// prevent the actual transfer from starting.
func (c *Client) directorySizeCheck(ctx context.Context, command remote.Command) ([]byte, error) {
	checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := checkCtx.Err(); err != nil {
		return nil, err
	}
	session, err := c.sshClient.NewSession()
	if err != nil {
		return nil, err
	}
	defer func() { _ = session.Close() }()
	stopClose := context.AfterFunc(checkCtx, func() { _ = session.Close() })
	defer stopClose()
	output, err := session.CombinedOutput(remote.ApplyCommand(session, command))
	if ctxErr := checkCtx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	return output, err
}

// DownloadDirectory downloads a directory recursively. maxSizeMB is the maximum
// cumulative directory size in MiB and maxFiles the maximum file count (0 means
// no limit for either).
func (c *Client) DownloadDirectory(ctx context.Context, remotePath, localPath string, excludePatterns []string, maxSizeMB, maxFiles int) ([]*Result, error) {
	var results []*Result
	var filesProcessed int
	var totalBytes int64
	var limitReached bool

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	log.Debug().Str("path", remotePath).Msg("directory transfer started")
	if maxSizeMB > 0 {
		duCmd := remote.Command{Text: duSizeShellCommand(remotePath)}
		log.Debug().Str("path", remotePath).Msg("directory size check started")
		output, cmdErr := c.directorySizeCheck(ctx, duCmd)
		if err := ctx.Err(); err != nil {
			return results, err
		}
		if cmdErr != nil {
			log.Debug().Err(cmdErr).Str("path", remotePath).Msg("directory size check unavailable; enforcing transfer limits")
		}
		if dirSizeBytes, ok := parseDirectorySize(output); ok {
			maxBytes := int64(maxSizeMB) * 1024 * 1024
			if dirSizeBytes > maxBytes {
				result := &Result{
					SourcePath:      remotePath,
					DestinationPath: localPath,
					Skipped:         true,
					SkipReason:      fmt.Sprintf("directory size (%s) exceeds limit of %d MiB", files.HumanizeBytes(dirSizeBytes), maxSizeMB),
				}
				log.Debug().Str("path", remotePath).Int64("bytes", dirSizeBytes).Int("limit_mib", maxSizeMB).Msg("directory transfer skipped after size limit")
				return []*Result{result}, nil
			}
		}
	}

	if _, err := c.sftpClient.Stat(remotePath); err != nil {
		return nil, fmt.Errorf("failed to stat remote directory: %w", err)
	}

	walker := c.sftpClient.Walk(remotePath)
	for walker.Step() {
		select {
		case <-ctx.Done():
			log.Debug().Str("path", remotePath).Msg("directory transfer cancelled")
			return results, ctx.Err()
		default:
		}

		if err := walker.Err(); err != nil {
			continue
		}

		entryPath := walker.Path()
		info := walker.Stat()

		if c.shouldExclude(entryPath, excludePatterns) {
			if info.IsDir() {
				walker.SkipDir()
			}
			continue
		}

		relPath, _ := filepath.Rel(remotePath, entryPath)
		destPath := filepath.Join(localPath, relPath)

		if info.IsDir() {
			if err := os.MkdirAll(destPath, 0700); err != nil {
				continue
			}
			continue
		}

		// Opening a FIFO or device can block forever, and symlinks can escape the tree.
		if !info.Mode().IsRegular() {
			log.Debug().Str("path", entryPath).Str("mode", info.Mode().String()).Msg("directory entry skipped: not a regular file")
			results = append(results, &Result{
				SourcePath:      entryPath,
				DestinationPath: destPath,
				Skipped:         true,
				SkipReason:      "not a regular file",
			})
			continue
		}

		if maxFiles > 0 && filesProcessed >= maxFiles {
			log.Debug().Str("path", remotePath).Int("limit", maxFiles).Msg("directory file limit reached")
			limitReached = true
			break
		}

		if maxSizeMB > 0 {
			maxBytes := int64(maxSizeMB) * 1024 * 1024
			if totalBytes >= maxBytes || info.Size() > maxBytes-totalBytes {
				log.Debug().Str("path", remotePath).Int64("bytes", totalBytes).Int("limit_mib", maxSizeMB).Msg("directory size limit reached")
				limitReached = true
				break
			}
		}

		log.Debug().Str("path", entryPath).Int64("bytes", info.Size()).Msg("directory file transfer started")
		result, err := c.DownloadFile(ctx, entryPath, destPath, 0)
		if err != nil {
			if result == nil {
				result = &Result{
					Success:    false,
					Error:      err,
					SourcePath: entryPath,
				}
			}
		}
		results = append(results, result)

		if result.Success {
			totalBytes += result.SizeBytes
		}
		filesProcessed++
	}

	if limitReached {
		summaryResult := &Result{
			SourcePath:      remotePath,
			DestinationPath: localPath,
			Skipped:         true,
			SkipReason:      fmt.Sprintf("Limit reached: %d files, %s downloaded", filesProcessed, files.HumanizeBytes(totalBytes)),
		}
		results = append(results, summaryResult)
	}

	return results, ctx.Err()
}

// DownloadDirectoryCompressed downloads a directory as a compressed archive.
func (c *Client) DownloadDirectoryCompressed(ctx context.Context, remotePath, localPath string, excludePatterns []string, maxSizeMB, maxFiles int) (*Result, error) {
	c.beginProgress(remotePath)
	select {
	case <-ctx.Done():
		result := &Result{
			SourcePath:      remotePath,
			DestinationPath: localPath,
			Error:           ctx.Err(),
		}
		return result, result.Error
	default:
	}

	startTime := time.Now()
	result := &Result{
		SourcePath:      remotePath,
		DestinationPath: localPath,
	}

	if maxSizeMB > 0 {
		duCmd := remote.Command{Text: duSizeShellCommand(remotePath)}
		log.Debug().Str("path", remotePath).Msg("directory size check started")
		output, err := c.directorySizeCheck(ctx, duCmd)
		if ctxErr := ctx.Err(); ctxErr != nil {
			result.Error = ctxErr
			return result, result.Error
		}
		if err != nil {
			log.Debug().Err(err).Str("path", remotePath).Msg("directory size check unavailable; enforcing transfer limits")
		}

		if dirSizeBytes, ok := parseDirectorySize(output); ok {
			maxBytes := int64(maxSizeMB) * 1024 * 1024
			if dirSizeBytes > maxBytes {
				result.Error = fmt.Errorf("directory size (%s) exceeds limit of %d MiB", files.HumanizeBytes(dirSizeBytes), maxSizeMB)
				return result, result.Error
			}
		}
	}

	if _, err := c.sftpClient.Stat(remotePath); err != nil {
		result.Error = fmt.Errorf("failed to stat remote directory: %w", err)
		return result, result.Error
	}

	session, err := c.sshClient.NewSession()
	if err != nil {
		result.Error = fmt.Errorf("failed to create SSH session: %w", err)
		return result, result.Error
	}
	defer func() { _ = session.Close() }()

	var excludeFlags strings.Builder
	for _, pattern := range excludePatterns {
		excludeFlags.WriteString(" --exclude=")
		excludeFlags.WriteString(remote.ShellQuote(pattern))
	}

	tarCmd := fmt.Sprintf("tar czf -%s -C %s . 2>/dev/null", excludeFlags.String(), remote.ShellQuote(remotePath))
	stdout, err := session.StdoutPipe()
	if err != nil {
		result.Error = fmt.Errorf("failed to create archive stream: %w", err)
		return result, result.Error
	}

	archivePath := filepath.Join(localPath, ".archive.tar.gz")
	archiveFile, err := files.CreateAtomicFileWithinRoot(c.sessionDir, archivePath, 0600)
	if err != nil {
		result.Error = fmt.Errorf("failed to create local archive: %w", err)
		return result, result.Error
	}
	defer archiveFile.Abort()
	if err := session.Start(tarCmd); err != nil {
		result.Error = fmt.Errorf("failed to start remote archive: %w", err)
		return result, result.Error
	}
	archiveLimit := transferByteLimit(maxSizeMB)
	bytesTransferred, copyErr := copyWithContext(ctx, archiveFile, io.LimitReader(stdout, archiveLimit+1), nil, func(bytes int64) { c.updateProgress(remotePath, bytes) })
	waitErr := session.Wait()
	if copyErr != nil {
		result.Error = fmt.Errorf("failed to download archive: %w", copyErr)
		return result, result.Error
	}
	if bytesTransferred > archiveLimit {
		result.Error = fmt.Errorf("compressed archive exceeds %s transfer limit", files.HumanizeBytes(archiveLimit))
		return result, result.Error
	}
	if waitErr != nil {
		result.Error = fmt.Errorf("remote archive command failed: %w", waitErr)
		return result, result.Error
	}
	if err := archiveFile.Commit(); err != nil {
		result.Error = fmt.Errorf("failed to commit local archive: %w", err)
		return result, result.Error
	}
	defer func() { _ = os.Remove(archivePath) }()

	if err := files.ExtractTarGz(archivePath, localPath, archiveLimit, maxFiles); err != nil {
		result.Error = fmt.Errorf("failed to extract archive: %w", err)
		return result, result.Error
	}

	result.SizeBytes = bytesTransferred
	result.Success = true
	result.DurationMs = time.Since(startTime).Milliseconds()

	return result, nil
}

func (c *Client) getRemoteHash(remotePath string) (string, error) {
	session, err := c.sshClient.NewSession()
	if err != nil {
		return "", err
	}
	defer func() { _ = session.Close() }()

	quotedPath := remote.ShellQuote(remotePath)
	cmd := fmt.Sprintf("sha256sum -- %s 2>/dev/null || shasum -a 256 -- %s 2>/dev/null", quotedPath, quotedPath)
	output, err := session.Output(cmd)
	if err != nil {
		return "", err
	}

	parts := strings.Fields(string(output))
	if len(parts) > 0 {
		return parts[0], nil
	}

	return "", fmt.Errorf("failed to parse hash output")
}

func (c *Client) fileExistsWithHash(path string) (bool, string) {
	info, err := os.Lstat(path)
	if err != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return false, ""
	}

	file, err := os.Open(path) //nolint:gosec // Lstat rejected directories and symbolic links before this read.
	if err != nil {
		return false, ""
	}
	defer func() { _ = file.Close() }()

	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return false, ""
	}

	return true, hex.EncodeToString(hash.Sum(nil))
}

func (c *Client) shouldExclude(path string, patterns []string) bool {
	basename := filepath.Base(path)
	for _, pattern := range patterns {
		if matched, _ := filepath.Match(pattern, basename); matched {
			return true
		}
	}
	return false
}

// duSizeShellCommand uses "du -sk" (1024-byte blocks) because BusyBox du does
// not accept -b. Stderr is preserved so partial permission failures do not
// masquerade as small directories.
func duSizeShellCommand(path string) string {
	return fmt.Sprintf("du -sk -- %s | cut -f1", remote.ShellQuote(path))
}

// parseDirectorySize scans du's combined output for the last bare-number line
// (in KiB) and converts it to bytes.
func parseDirectorySize(output []byte) (int64, bool) {
	var sizeKiB int64
	found := false
	for line := range strings.SplitSeq(string(output), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var candidate int64
		if _, err := fmt.Sscanf(line, "%d", &candidate); err != nil {
			continue
		}
		if strconv.FormatInt(candidate, 10) != line || candidate < 0 {
			continue
		}
		sizeKiB = candidate
		found = true
	}
	if !found {
		return 0, false
	}
	return sizeKiB * 1024, true
}
