package transfer

import (
	"context"
	"time"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/remote"
)

type Operation struct {
	Results     []*Result
	Directory   bool
	Destination string
	Duration    time.Duration
}

type DownloadOptions struct {
	Recursive           bool
	MaxSizeMB           int
	Access              *credential.Access // Required credential and privilege facts.
	OnDirectoryDetected func()
}

// Download detects directories when recursion is not explicitly requested and
// selects sudo only when the access record supports it.
func (c *Client) Download(ctx context.Context, source, destination string, opts DownloadOptions) (Operation, error) {
	operation := Operation{Directory: opts.Recursive, Destination: destination}
	if !operation.Directory {
		if isDir, err := c.IsDirectory(source); err == nil && isDir {
			operation.Directory = true
			if opts.OnDirectoryDetected != nil {
				opts.OnDirectoryDetected()
			}
		}
	}
	started := time.Now()
	useSudo := remote.ShouldUseSudo(opts.Access)
	var err error
	if operation.Directory {
		if useSudo {
			operation.Results, err = c.DownloadDirectoryWithSudo(ctx, source, destination, nil, opts.MaxSizeMB, 0, opts.Access)
		} else {
			operation.Results, err = c.DownloadDirectory(ctx, source, destination, nil, opts.MaxSizeMB, 0)
		}
	} else {
		var result *Result
		if useSudo {
			result, err = c.DownloadFileWithSudo(ctx, source, destination, opts.MaxSizeMB, opts.Access)
		} else {
			result, err = c.DownloadFile(ctx, source, destination, opts.MaxSizeMB)
		}
		if result != nil {
			operation.Results = []*Result{result}
		}
	}
	operation.Duration = time.Since(started)
	return operation, err
}

func (c *Client) Upload(ctx context.Context, source, destination string, recursive bool) (Operation, error) {
	operation := Operation{Directory: recursive, Destination: destination}
	if !recursive {
		operation.Destination = c.ResolveUploadDestination(source, destination)
	}
	started := time.Now()
	var err error
	if recursive {
		operation.Results, err = c.UploadDirectory(ctx, source, operation.Destination)
	} else {
		var result *Result
		result, err = c.UploadFile(ctx, source, operation.Destination)
		if result != nil {
			operation.Results = []*Result{result}
		}
	}
	operation.Duration = time.Since(started)
	return operation, err
}
