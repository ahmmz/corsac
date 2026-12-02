package files

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/rs/zerolog/log"
)

// DefaultMaxExtractBytes bounds archive expansion when no profile limit is set.
const DefaultMaxExtractBytes int64 = 5 << 30

var ErrExtractionLimit = errors.New("archive extraction size limit exceeded")

// WriteTarGz walks sourceDir and streams a tar.gz archive to writer using the
// given gzip compression level. Directories named in excludeDirs (relative to
// sourceDir) are skipped along with their contents. Only regular files carry
// content. Other entries contain only a header. Pass gzip.DefaultCompression for
// the default level.
func WriteTarGz(writer io.Writer, sourceDir string, compressionLevel int, excludeDirs ...string) error {
	gzipWriter, err := gzip.NewWriterLevel(writer, compressionLevel)
	if err != nil {
		return err
	}
	tarWriter := tar.NewWriter(gzipWriter)

	excludeMap := make(map[string]bool)
	for _, dir := range excludeDirs {
		excludeMap[filepath.Join(sourceDir, dir)] = true
	}

	walkErr := filepath.Walk(sourceDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		if excludeMap[path] {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		header, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		relPath, err := filepath.Rel(sourceDir, path)
		if err != nil {
			return err
		}
		header.Name = filepath.ToSlash(relPath)

		if err := tarWriter.WriteHeader(header); err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}

		file, err := os.Open(path) //nolint:gosec // WalkDir produced this path under the selected source directory.
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(tarWriter, file)
		closeErr := file.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	})
	if walkErr != nil {
		_ = tarWriter.Close()
		_ = gzipWriter.Close()
		return walkErr
	}
	if err := tarWriter.Close(); err != nil {
		_ = gzipWriter.Close()
		return fmt.Errorf("close tar archive: %w", err)
	}
	if err := gzipWriter.Close(); err != nil {
		return fmt.Errorf("close gzip archive: %w", err)
	}
	return nil
}

func ExtractTarGzFromReader(reader io.Reader, destDir string, maxExtractBytes int64, maxFiles int) error {
	absDestDir, err := filepath.Abs(destDir)
	if err != nil {
		return fmt.Errorf("failed to resolve destination directory: %w", err)
	}
	if err := os.MkdirAll(absDestDir, 0700); err != nil {
		return fmt.Errorf("failed to create destination directory: %w", err)
	}
	destPrefix := dirPrefix(absDestDir)
	gzipReader, err := gzip.NewReader(reader)
	if err != nil {
		return fmt.Errorf("failed to create gzip reader: %w", err)
	}
	defer func() { _ = gzipReader.Close() }()

	tarReader := tar.NewReader(gzipReader)

	var extractedBytes int64
	var extractedFiles int
	for {
		header, err := tarReader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("failed to read tar header: %w", err)
		}

		if header.Name == "." || header.Name == "./" {
			continue
		}
		destPath, err := JoinWithinRoot(absDestDir, header.Name)
		if err != nil {
			return fmt.Errorf("illegal archive path %q: %w", header.Name, err)
		}
		if !strings.HasPrefix(destPath, destPrefix) {
			return fmt.Errorf("illegal archive path %q: path escapes destination", header.Name)
		}

		switch header.Typeflag {
		case tar.TypeDir:
			if err := createDirectoriesWithoutSymlinks(absDestDir, destPath); err != nil {
				return fmt.Errorf("failed to create directory: %w", err)
			}

		case tar.TypeReg:
			if maxFiles > 0 && extractedFiles >= maxFiles {
				continue
			}
			if header.Size < 0 || (maxExtractBytes > 0 && header.Size > maxExtractBytes-extractedBytes) {
				return fmt.Errorf("%w: %d bytes", ErrExtractionLimit, maxExtractBytes)
			}
			if header.Mode < 0 || header.Mode > int64(os.ModePerm) {
				return fmt.Errorf("illegal archive mode for %q: %d", header.Name, header.Mode)
			}
			fileMode := os.FileMode(header.Mode)
			outFile, err := CreateAtomicFileWithinRoot(absDestDir, destPath, fileMode.Perm())
			if err != nil {
				return fmt.Errorf("failed to create file: %w", err)
			}
			written, err := io.CopyN(outFile, tarReader, header.Size)
			if err != nil {
				outFile.Abort()
				return fmt.Errorf("failed to write file: %w", err)
			}
			if err := outFile.Commit(); err != nil {
				return fmt.Errorf("failed to commit file: %w", err)
			}
			extractedBytes += written
			extractedFiles++

		default:
			// Skip symlinks and other non-regular entries.
			log.Debug().Str("path", header.Name).Msg("unsupported archive entry skipped")
		}
	}

	return nil
}

func ExtractTarGz(archivePath, destPath string, maxExtractBytes int64, maxFiles int) error {
	archive, err := os.Open(archivePath) //nolint:gosec // The transfer code creates this temporary archive path.
	if err != nil {
		return fmt.Errorf("open archive: %w", err)
	}
	defer func() { _ = archive.Close() }()
	return ExtractTarGzFromReader(archive, destPath, maxExtractBytes, maxFiles)
}
