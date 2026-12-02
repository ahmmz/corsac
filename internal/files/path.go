// Package files provides contained filesystem writes and archive operations.
package files

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode"
)

// AtomicFile writes to a private temporary file and replaces the destination
// only after the complete content has been flushed successfully.
type AtomicFile struct {
	*os.File
	rootPrefix string
	tempPath   string
	finalPath  string
	committed  bool
}

// Abort closes and removes an incomplete output file.
func (file *AtomicFile) Abort() {
	if file == nil || file.committed {
		return
	}
	_ = file.Close()
	if file.rootPrefix != "" && strings.HasPrefix(file.tempPath, file.rootPrefix) {
		_ = os.Remove(file.tempPath)
	}
}

// Commit flushes the complete file and atomically replaces the destination.
// Renaming replaces a destination symlink itself rather than following it.
func (file *AtomicFile) Commit() error {
	if file == nil {
		return fmt.Errorf("atomic file is nil")
	}
	if file.committed {
		return fmt.Errorf("atomic file is already committed")
	}
	if file.rootPrefix == "" || !strings.HasPrefix(file.tempPath, file.rootPrefix) || !strings.HasPrefix(file.finalPath, file.rootPrefix) {
		file.Abort()
		return fmt.Errorf("atomic output escapes root")
	}
	if err := file.Sync(); err != nil {
		file.Abort()
		return fmt.Errorf("sync temporary output: %w", err)
	}
	if err := file.Close(); err != nil {
		file.Abort()
		return fmt.Errorf("close temporary output: %w", err)
	}
	if err := os.Rename(file.tempPath, file.finalPath); err != nil {
		_ = os.Remove(file.tempPath)
		return fmt.Errorf("replace output: %w", err)
	}
	file.committed = true
	return nil
}

// CreateAtomicFileWithinRoot creates a temporary output below root. Existing
// symlinks in destination parent components are rejected.
func CreateAtomicFileWithinRoot(root, target string, mode os.FileMode) (*AtomicFile, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve output root: %w", err)
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return nil, fmt.Errorf("resolve output path: %w", err)
	}
	relative, err := filepath.Rel(absRoot, absTarget)
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
		return nil, fmt.Errorf("output path %q is not a file below root %q", target, root)
	}

	if err := os.MkdirAll(absRoot, 0700); err != nil {
		return nil, fmt.Errorf("create output root: %w", err)
	}
	canonicalRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, fmt.Errorf("resolve output root links: %w", err)
	}
	finalPath := filepath.Join(canonicalRoot, relative)
	rootPrefix := dirPrefix(canonicalRoot)
	if !strings.HasPrefix(finalPath, rootPrefix) {
		return nil, fmt.Errorf("output path %q is not a file below root %q", target, root)
	}
	parentDir := filepath.Dir(finalPath)
	if parentDir != canonicalRoot && !strings.HasPrefix(parentDir, rootPrefix) {
		return nil, fmt.Errorf("output path %q is not a file below root %q", target, root)
	}
	if err := createDirectoriesWithoutSymlinks(canonicalRoot, parentDir); err != nil {
		return nil, err
	}

	temporary, err := os.CreateTemp(parentDir, ".corsac-part-*")
	if err != nil {
		return nil, fmt.Errorf("create temporary output: %w", err)
	}
	tempPath := temporary.Name()
	if err := temporary.Chmod(mode); err != nil {
		_ = temporary.Close()
		if strings.HasPrefix(tempPath, rootPrefix) {
			_ = os.Remove(tempPath)
		}
		return nil, fmt.Errorf("set temporary output mode: %w", err)
	}
	return &AtomicFile{File: temporary, rootPrefix: rootPrefix, tempPath: tempPath, finalPath: finalPath}, nil
}

func createDirectoriesWithoutSymlinks(root, directory string) error {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return fmt.Errorf("resolve directory root: %w", err)
	}
	absDirectory, err := filepath.Abs(directory)
	if err != nil {
		return fmt.Errorf("resolve directory path: %w", err)
	}
	root = absRoot
	directory = absDirectory
	rootPrefix := dirPrefix(root)
	if directory != root && !strings.HasPrefix(directory, rootPrefix) {
		return fmt.Errorf("directory %q escapes output root %q", directory, root)
	}
	relative, err := filepath.Rel(root, directory)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
		return fmt.Errorf("directory %q escapes output root %q", directory, root)
	}
	current := root
	for _, component := range strings.Split(relative, string(filepath.Separator)) {
		if component == "" || component == "." {
			continue
		}
		current = filepath.Join(current, component)
		if !strings.HasPrefix(current, rootPrefix) {
			return fmt.Errorf("directory %q escapes output root %q", current, root)
		}
		info, statErr := os.Lstat(current)
		if os.IsNotExist(statErr) {
			if err := os.Mkdir(current, 0700); err != nil && !os.IsExist(err) {
				return fmt.Errorf("create output directory: %w", err)
			}
			info, statErr = os.Lstat(current)
		}
		if statErr != nil {
			return fmt.Errorf("inspect output directory: %w", statErr)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("output parent %q is not a real directory", current)
		}
	}
	return nil
}

func AtomicWriteFileWithinRoot(root, target string, data []byte, mode os.FileMode) error {
	file, err := CreateAtomicFileWithinRoot(root, target, mode)
	if err != nil {
		return err
	}
	defer file.Abort()
	if _, err := file.Write(data); err != nil {
		return fmt.Errorf("write temporary output: %w", err)
	}
	return file.Commit()
}

// JoinWithinRoot resolves an untrusted relative path below root. It rejects
// absolute paths and traversal before returning a local filesystem path.
func JoinWithinRoot(root, relative string) (string, error) {
	if strings.IndexByte(relative, 0) >= 0 {
		return "", fmt.Errorf("path contains a NUL byte")
	}

	normalized := strings.ReplaceAll(relative, `\`, "/")
	if path.IsAbs(normalized) || hasDrivePrefix(normalized) || filepath.IsAbs(filepath.FromSlash(normalized)) {
		return "", fmt.Errorf("absolute path is not allowed: %q", relative)
	}
	for _, component := range strings.Split(normalized, "/") {
		if component == ".." {
			return "", fmt.Errorf("path traversal is not allowed: %q", relative)
		}
	}

	cleaned := path.Clean(normalized)
	if cleaned == "." || cleaned == "" {
		return "", fmt.Errorf("path is empty")
	}

	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("resolve output root: %w", err)
	}
	candidate := filepath.Join(absRoot, filepath.FromSlash(cleaned))
	if !strings.HasPrefix(candidate, dirPrefix(absRoot)) {
		return "", fmt.Errorf("path escapes output root: %q", relative)
	}
	rel, err := filepath.Rel(absRoot, candidate)
	if err != nil {
		return "", fmt.Errorf("verify output path: %w", err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("path escapes output root: %q", relative)
	}

	return candidate, nil
}

func dirPrefix(dir string) string {
	clean := filepath.Clean(dir)
	if strings.HasSuffix(clean, string(filepath.Separator)) {
		return clean
	}
	return clean + string(filepath.Separator)
}

// LocalPathForRemote maps an absolute or relative remote path below a local
// output root. Remote traversal components are rejected before cleaning.
func LocalPathForRemote(root, remotePath string) (string, error) {
	normalized := strings.ReplaceAll(remotePath, `\`, "/")
	for _, component := range strings.Split(normalized, "/") {
		if component == ".." {
			return "", fmt.Errorf("remote path traversal is not allowed: %q", remotePath)
		}
	}

	if hasDrivePrefix(normalized) {
		rest := strings.TrimPrefix(normalized[2:], "/")
		if rest == "" {
			return "", fmt.Errorf("remote path is empty: %q", remotePath)
		}
		normalized = normalized[:1] + "/" + rest
	}

	relative := strings.TrimPrefix(path.Clean(normalized), "/")
	return JoinWithinRoot(root, relative)
}

func hasDrivePrefix(p string) bool {
	return len(p) >= 2 && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) && p[1] == ':'
}

// ValidateOutputName limits profile-controlled names that become filenames.
func ValidateOutputName(name string) error {
	if name == "" {
		return fmt.Errorf("name is required")
	}
	if len(name) > 128 {
		return fmt.Errorf("name exceeds 128 bytes")
	}
	if name == "." || name == ".." {
		return fmt.Errorf("name %q is not allowed", name)
	}
	for _, r := range name {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' || r == '.' {
			continue
		}
		return fmt.Errorf("name %q contains unsupported character %q", name, r)
	}
	return nil
}

// SafeHostDirName turns a host:port or scope string into a filesystem-safe directory slug.
func SafeHostDirName(addr string) string {
	sanitized := ""
	for _, ch := range addr {
		if ch == ':' {
			sanitized += "_"
		} else if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '-' || ch == '_' {
			sanitized += string(ch)
		} else {
			sanitized += "_"
		}
	}
	return sanitized
}

func ExpandTildePath(path string) (string, error) {
	if strings.HasPrefix(path, "~/") {
		homeDir, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(homeDir, path[2:]), nil
	}
	return path, nil
}

// HumanizeBytes formats a byte count using binary IEC units (KiB, MiB, ...).
func HumanizeBytes(bytes int64) string {
	const unit = 1024
	if bytes < unit {
		return fmt.Sprintf("%d B", bytes)
	}
	div, exp := int64(unit), 0
	for n := bytes / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(bytes)/float64(div), "KMGTPE"[exp])
}
