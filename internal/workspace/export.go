package workspace

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ahmmz/corsac/internal/files"
)

// ExportAvailability describes the persisted data that permits export.
type ExportAvailability struct {
	Database   bool
	Collection bool
}

// ExportOptions configures an archive export. NamePrefix and OutputDir are
// optional, and an empty OutputDir defaults to {data-dir}/temp.
type ExportOptions struct {
	NamePrefix       string
	OutputDir        string
	CompressionLevel int
}

// ExportResult reports where the archive landed and how it was produced.
type ExportResult struct {
	ArchiveName  string
	ArchivePath  string
	Source       string
	Timestamp    string
	Availability ExportAvailability
	Size         int64
	Duration     time.Duration
}

// Export writes a timestamped tar.gz of the datastore to the output directory,
// excluding transient data, configuration, uploads, and the archive itself. It
// writes to a temporary file and renames on success so a failed export never
// leaves a partial archive in place.
func (s *Store) Export(opts ExportOptions) (ExportResult, error) {
	var result ExportResult

	outputDir := opts.OutputDir
	if outputDir == "" {
		outputDir = filepath.Join(s.RootDir, "temp")
	}
	if err := os.MkdirAll(outputDir, 0700); err != nil {
		return result, fmt.Errorf("create output directory: %w", err)
	}

	timestamp := time.Now().Format("20060102-150405")
	archiveName := fmt.Sprintf("corsac-export-%s.tar.gz", timestamp)
	if opts.NamePrefix != "" {
		archiveName = fmt.Sprintf("%s-%s.tar.gz", opts.NamePrefix, timestamp)
	}
	archivePath := filepath.Join(outputDir, archiveName)

	absDataDir, err := filepath.Abs(s.RootDir)
	if err != nil {
		return result, fmt.Errorf("resolve data directory: %w", err)
	}
	if _, err := os.Stat(absDataDir); err != nil {
		if os.IsNotExist(err) {
			return result, fmt.Errorf("data directory not found: %s", absDataDir)
		}
		return result, fmt.Errorf("inspect data directory: %w", err)
	}

	available, err := s.ExportAvailability()
	if err != nil {
		return result, err
	}

	result.ArchiveName = archiveName
	result.ArchivePath = archivePath
	result.Source = absDataDir
	result.Timestamp = timestamp
	result.Availability = available

	startTime := time.Now()
	temporary, err := os.CreateTemp(outputDir, ".corsac-export-*.tar.gz")
	if err != nil {
		return result, fmt.Errorf("create temporary archive: %w", err)
	}
	temporaryPath := temporary.Name()
	if err := temporary.Close(); err != nil {
		_ = os.Remove(temporaryPath)
		return result, fmt.Errorf("close temporary archive: %w", err)
	}
	defer func() { _ = os.Remove(temporaryPath) }()

	archiveFile, err := os.Create(temporaryPath) //nolint:gosec // The caller selects the archive destination.
	if err != nil {
		return result, fmt.Errorf("create archive: %w", err)
	}
	if err := s.WriteArchive(archiveFile, opts.CompressionLevel, temporaryPath, archivePath); err != nil {
		_ = archiveFile.Close()
		return result, fmt.Errorf("create archive: %w", err)
	}
	if err := archiveFile.Close(); err != nil {
		return result, fmt.Errorf("close archive: %w", err)
	}
	if err := os.Rename(temporaryPath, archivePath); err != nil {
		return result, fmt.Errorf("commit archive: %w", err)
	}
	result.Duration = time.Since(startTime)

	archiveInfo, err := os.Stat(archivePath)
	if err != nil {
		return result, fmt.Errorf("inspect archive: %w", err)
	}
	result.Size = archiveInfo.Size()

	return result, nil
}

// ExportAvailability accepts a database or an existing collection directory,
// including an empty directory, matching the export contract.
func (s *Store) ExportAvailability() (ExportAvailability, error) {
	var available ExportAvailability
	if _, err := os.Stat(filepath.Join(s.RootDir, "corsac.db")); err == nil {
		available.Database = true
	}
	if info, err := os.Stat(filepath.Join(s.RootDir, "collection")); err == nil && info.IsDir() {
		available.Collection = true
	}
	if !available.Database && !available.Collection {
		return available, errors.New("nothing to export: no database or collection data found")
	}
	return available, nil
}

// WriteArchive archives the whole datastore except transient data,
// configuration, uploads, and the current export's output paths. Other evidence
// beside an output file remains eligible for export.
func (s *Store) WriteArchive(writer io.Writer, compressionLevel int, outputPaths ...string) error {
	source, err := filepath.Abs(s.RootDir)
	if err != nil {
		return fmt.Errorf("resolve archive source: %w", err)
	}
	sourceInfo, err := os.Stat(source)
	if err != nil {
		return fmt.Errorf("inspect archive source: %w", err)
	}
	source, err = filepath.EvalSymlinks(source)
	if err != nil {
		return fmt.Errorf("resolve archive source: %w", err)
	}
	excluded := []string{"temp", "corsac.yaml", "upload"}
	for _, output := range outputPaths {
		absolute, err := filepath.Abs(output)
		if err != nil {
			return fmt.Errorf("resolve archive output: %w", err)
		}
		// Resolve parent aliases without following an existing final-file symlink:
		// publication replaces that directory entry, not its target.
		parent, err := filepath.EvalSymlinks(filepath.Dir(absolute))
		if err != nil {
			return fmt.Errorf("resolve archive output directory: %w", err)
		}
		relative, inside, err := archiveOutputPath(source, sourceInfo, parent, filepath.Base(absolute))
		if err != nil {
			return fmt.Errorf("resolve archive output within datastore: %w", err)
		}
		if inside {
			excluded = append(excluded, relative)
		}
	}
	return files.WriteTarGz(writer, source, compressionLevel, excluded...)
}

// Directory identity and actual entry names handle case aliases that lexical
// relative paths miss on case-insensitive filesystems.
func archiveOutputPath(source string, sourceInfo os.FileInfo, parent, name string) (string, bool, error) {
	var directories []os.FileInfo
	for ancestor := parent; ; ancestor = filepath.Dir(ancestor) {
		info, err := os.Stat(ancestor)
		if err != nil {
			return "", false, err
		}
		if os.SameFile(sourceInfo, info) {
			break
		}
		if ancestor == filepath.Dir(ancestor) {
			return "", false, nil
		}
		directories = append(directories, info)
	}
	resolved, relative := source, ""
	for i := len(directories) - 1; i >= 0; i-- {
		entry, err := archiveEntryName(resolved, directories[i], "")
		if err != nil {
			return "", false, err
		}
		resolved = filepath.Join(resolved, entry)
		relative = filepath.Join(relative, entry)
	}
	// Lstat preserves an existing final symlink as the entry being replaced,
	// rather than excluding its target from archived evidence.
	if info, err := os.Lstat(filepath.Join(parent, name)); err == nil {
		name, err = archiveEntryName(resolved, info, name)
		if err != nil {
			return "", false, err
		}
	} else if !os.IsNotExist(err) {
		return "", false, err
	}
	return filepath.Join(relative, name), true, nil
}

func archiveEntryName(directory string, info os.FileInfo, preferred string) (string, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return "", err
	}
	var matched string
	for _, entry := range entries {
		entryInfo, err := entry.Info()
		if err == nil && os.SameFile(info, entryInfo) {
			if entry.Name() == preferred {
				return entry.Name(), nil
			}
			if matched == "" || strings.EqualFold(entry.Name(), preferred) {
				matched = entry.Name()
			}
		}
	}
	if matched != "" {
		return matched, nil
	}
	return "", fmt.Errorf("archive output entry no longer exists in %q", directory)
}
