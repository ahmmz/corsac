package workspace

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
)

type DestinationExistsError struct{ Path string }

func (err *DestinationExistsError) Error() string {
	return fmt.Sprintf("destination %q already exists", err.Path)
}

func (s *Store) PrepareDownloadPath(address, scope, remotePath, destination string, overwrite bool) (string, error) {
	if destination == "" {
		manualDir := filepath.Join(s.GetCollectionPath(address, scope), "manual")
		if err := os.MkdirAll(manualDir, 0700); err != nil {
			return "", fmt.Errorf("could not create download directory %q: %w", manualDir, err)
		}
		destination = filepath.Join(manualDir, path.Base(remotePath))
	}
	if !overwrite {
		if _, err := os.Lstat(destination); err == nil {
			return "", &DestinationExistsError{Path: destination}
		} else if !os.IsNotExist(err) {
			return "", fmt.Errorf("could not check download destination %q: %w", destination, err)
		}
	}
	return destination, nil
}

// ResolveUploadSource falls back to the workspace upload directory only when the
// supplied local path does not exist.
func (s *Store) ResolveUploadSource(localPath string) (string, os.FileInfo, error) {
	info, err := os.Stat(localPath)
	if err == nil {
		return localPath, info, nil
	}
	if !os.IsNotExist(err) {
		if pathErr, ok := errors.AsType[*fs.PathError](err); ok {
			err = pathErr.Err
		}
		return "", nil, fmt.Errorf("could not read local path %q: %w", localPath, err)
	}
	uploadPath := filepath.Join(s.GetUploadDir(), localPath)
	uploadInfo, uploadErr := os.Stat(uploadPath)
	if uploadErr != nil {
		if pathErr, ok := errors.AsType[*fs.PathError](uploadErr); ok {
			uploadErr = pathErr.Err
		}
		if errors.Is(uploadErr, fs.ErrNotExist) {
			return "", nil, fmt.Errorf("local path %q (also checked %q): %w", localPath, uploadPath, uploadErr)
		}
		return "", nil, fmt.Errorf("could not read %q: %w", uploadPath, uploadErr)
	}
	return uploadPath, uploadInfo, nil
}
