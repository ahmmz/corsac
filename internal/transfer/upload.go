package transfer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

func (c *Client) UploadFile(ctx context.Context, localPath, remotePath string) (*Result, error) {
	startTime := time.Now()
	c.beginProgress(localPath)
	result := &Result{
		SourcePath:      localPath,
		DestinationPath: remotePath,
	}

	select {
	case <-ctx.Done():
		result.Error = ctx.Err()
		return result, result.Error
	default:
	}

	localFile, err := os.Open(localPath) //nolint:gosec // The upload command reads the local path selected by the operator.
	if err != nil {
		result.Error = fmt.Errorf("failed to open local file: %w", err)
		return result, result.Error
	}
	defer func() { _ = localFile.Close() }()

	stat, err := localFile.Stat()
	if err != nil {
		result.Error = fmt.Errorf("failed to stat local file: %w", err)
		return result, result.Error
	}
	result.SizeBytes = stat.Size()

	remoteDir := remotePathDir(remotePath)
	if err := c.sftpClient.MkdirAll(remoteDir); err != nil {
		result.Error = fmt.Errorf("failed to create remote directory: %w", err)
		return result, result.Error
	}

	remoteFile, err := c.sftpClient.Create(remotePath)
	if err != nil {
		result.Error = fmt.Errorf("failed to create remote file: %w", err)
		return result, result.Error
	}
	defer func() { _ = remoteFile.Close() }()

	c.progress.mu.Lock()
	c.progress.TotalBytes = stat.Size()
	c.progress.mu.Unlock()

	hash := sha256.New()
	multiWriter := io.MultiWriter(remoteFile, hash)

	buf := make([]byte, 32*1024)
	written, err := copyWithContext(ctx, multiWriter, localFile, buf, func(bytes int64) {
		c.updateProgress(localPath, bytes)
	})
	if err != nil {
		_ = remoteFile.Close()
		_ = c.sftpClient.Remove(remotePath)
		result.Error = fmt.Errorf("upload failed: %w", err)
		return result, result.Error
	}
	if err := remoteFile.Close(); err != nil {
		result.Error = fmt.Errorf("close remote file: %w", err)
		return result, result.Error
	}

	result.HashSHA256 = hex.EncodeToString(hash.Sum(nil))
	result.DurationMs = time.Since(startTime).Milliseconds()
	result.Success = true
	result.SizeBytes = written

	return result, nil
}

func (c *Client) UploadDirectory(ctx context.Context, localPath, remotePath string) ([]*Result, error) {
	var results []*Result
	var uploadErrors []error

	err := filepath.Walk(localPath, func(path string, info os.FileInfo, err error) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		if err != nil {
			return err
		}

		relPath, err := filepath.Rel(localPath, path)
		if err != nil {
			return err
		}

		destPath := remotePathJoin(remotePath, relPath)

		if info.IsDir() {
			if err := c.sftpClient.MkdirAll(destPath); err != nil {
				uploadErrors = append(uploadErrors, fmt.Errorf("failed to create directory %s: %w", destPath, err))
			}
			return nil
		}

		result, err := c.UploadFile(ctx, path, destPath)
		results = append(results, result)
		if err != nil {
			uploadErrors = append(uploadErrors, fmt.Errorf("failed to upload %s: %w", path, err))
		}

		return nil
	})

	if err != nil {
		return results, fmt.Errorf("directory walk failed: %w", err)
	}

	if len(uploadErrors) > 0 {
		return results, fmt.Errorf("completed with %d errors: %w", len(uploadErrors), uploadErrors[0])
	}

	return results, nil
}
