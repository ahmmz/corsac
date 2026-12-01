// Package transfer uploads and downloads files through SFTP.
package transfer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"strings"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/ahmmz/corsac/internal/files"
)

const (
	transferChunkSizeKB = 1024
	transferVerifyHash  = true
	TransferIncremental = true
)

type Client struct {
	sftpClient *sftp.Client
	sshClient  *ssh.Client
	sessionDir string
	progress   *progressTracker
}

func New(sshClient *ssh.Client, sessionDir string) (*Client, error) {
	sftpClient, err := sftp.NewClient(sshClient)
	if err != nil {
		return nil, fmt.Errorf("failed to create SFTP client: %w", err)
	}

	return &Client{
		sftpClient: sftpClient,
		sshClient:  sshClient,
		sessionDir: sessionDir,
		progress:   &progressTracker{},
	}, nil
}

func (c *Client) Close() error {
	if c.sftpClient != nil {
		return c.sftpClient.Close()
	}
	return nil
}

// IsDirectory checks the remote path through the transfer's SFTP connection.
func (c *Client) IsDirectory(remotePath string) (bool, error) {
	if c.sftpClient == nil {
		return false, fmt.Errorf("sftp client is nil")
	}
	stat, err := c.sftpClient.Stat(remotePath)
	if err != nil {
		return false, err
	}
	return stat.IsDir(), nil
}

// ResolveUploadDestination adds the local basename for directory destinations.
// A failed directory check leaves the supplied remote path unchanged.
func (c *Client) ResolveUploadDestination(localPath, remotePath string) string {
	base := filepath.Base(localPath)
	if strings.HasSuffix(remotePath, "/") || strings.HasSuffix(remotePath, `\`) {
		return remotePath + base
	}
	if isDir, err := c.IsDirectory(remotePath); err == nil && isDir {
		return remotePathJoin(remotePath, base)
	}
	return remotePath
}

func isWindowsRemotePath(p string) bool {
	return strings.Contains(p, `\`) && !strings.Contains(p, "/")
}

func remotePathJoin(dir, elem string) string {
	if elem == "" || elem == "." {
		return dir
	}
	if isWindowsRemotePath(dir) {
		return strings.TrimRight(dir, `\`) + `\` + strings.ReplaceAll(elem, "/", `\`)
	}
	return path.Join(dir, filepath.ToSlash(elem))
}

func remotePathDir(p string) string {
	if isWindowsRemotePath(p) {
		return filepath.Dir(p)
	}
	return path.Dir(p)
}

func (c *Client) GetSFTPClient() *sftp.Client {
	return c.sftpClient
}

func transferByteLimit(maxSizeMB int) int64 {
	if maxSizeMB > 0 {
		return int64(maxSizeMB) * 1024 * 1024
	}
	return files.DefaultMaxExtractBytes
}

func copyWithContext(ctx context.Context, dst io.Writer, src io.Reader, buf []byte, progressCallback func(int64)) (int64, error) {
	if buf == nil {
		buf = make([]byte, 32*1024)
	}

	var written int64
	for {
		select {
		case <-ctx.Done():
			return written, ctx.Err()
		default:
		}

		nr, er := src.Read(buf)
		if nr > 0 {
			nw, ew := dst.Write(buf[0:nr])
			if nw < 0 || nr < nw {
				nw = 0
				if ew == nil {
					ew = fmt.Errorf("invalid write result")
				}
			}
			written += int64(nw)

			if progressCallback != nil && nw > 0 {
				progressCallback(int64(nw))
			}

			if ew != nil {
				return written, ew
			}
			if nr != nw {
				return written, io.ErrShortWrite
			}
		}
		if er != nil {
			if !errors.Is(er, io.EOF) {
				return written, er
			}
			break
		}
	}
	return written, nil
}
