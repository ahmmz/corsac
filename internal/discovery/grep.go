package discovery

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/rs/zerolog/log"

	"github.com/ahmmz/corsac/internal/files"
	"github.com/ahmmz/corsac/internal/target"
)

var (
	grepIPv4Pattern     = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b`)
	grepIPv6Candidates  = regexp.MustCompile(`[0-9A-Fa-f:]{2,}`)
	grepHostnamePattern = regexp.MustCompile(
		`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b`,
	)
)

// GrepFiles extracts targets from files and directories up to maxResults.
// The bound applies before results are appended so extraction cannot consume unbounded memory.
func GrepFiles(ctx context.Context, paths []string, maxResults int) ([]NetworkTarget, error) {
	var allResults []NetworkTarget
	seen := make(map[string]bool)
	if maxResults < 1 {
		return nil, fmt.Errorf("maximum grep results must be at least 1")
	}

	// Skip files larger than 5 MiB to bound memory and processing time.
	const maxFileSize int64 = 5 * 1024 * 1024

	for _, inputPath := range paths {
		expandedPath, err := files.ExpandTildePath(inputPath)
		if err != nil {
			return allResults, fmt.Errorf("expand path %q: %w", inputPath, err)
		}

		err = filepath.WalkDir(expandedPath, func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}

			if err := ctx.Err(); err != nil {
				return err
			}

			// Skip VCS metadata while allowing useful dot-directories such as .config and .ssh.
			if entry.IsDir() {
				switch entry.Name() {
				case ".git", ".svn", ".hg", ".bzr":
					return filepath.SkipDir
				default:
					return nil
				}
			}

			info, err := entry.Info()
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() {
				return nil
			}

			if info.Size() > maxFileSize {
				log.Debug().Str("path", path).Int64("bytes", info.Size()).Int("limit_mib", 5).Msg("target extraction file skipped after size limit")
				return nil
			}

			if isBinaryFile(path) {
				log.Debug().Str("path", path).Msg("binary target extraction file skipped")
				return nil
			}

			return grepFile(ctx, path, maxResults, seen, &allResults)
		})

		if err != nil {
			return allResults, fmt.Errorf("scan path %q: %w", inputPath, err)
		}
	}

	return allResults, nil
}

func grepFile(ctx context.Context, filePath string, maxResults int, seen map[string]bool, results *[]NetworkTarget) error {
	file, err := os.Open(filePath) //nolint:gosec // The grep command reads the file selected by the operator or WalkDir.
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()

	addTarget := func(addr string) error {
		key := filePath + "\x00" + addr
		if seen[key] {
			return nil
		}
		if len(*results) >= maxResults {
			return fmt.Errorf("%w while scanning %q: maximum is %d", target.ErrLimitExceeded, filePath, maxResults)
		}
		seen[key] = true
		*results = append(*results, NetworkTarget{Target: addr, Source: filePath})
		return nil
	}

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 5*1024*1024)
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		for _, candidate := range grepIPv4Pattern.FindAllString(line, -1) {
			ip := net.ParseIP(candidate)
			if ip == nil || target.IsLocalIP(candidate) {
				continue
			}
			if err := addTarget(ip.String()); err != nil {
				return err
			}
		}

		for _, candidate := range grepIPv6Candidates.FindAllString(line, -1) {
			if !strings.Contains(candidate, ":") {
				continue
			}
			ip := net.ParseIP(candidate)
			if ip == nil || ip.To4() != nil || target.IsLocalIP(candidate) {
				continue
			}
			if err := addTarget(ip.String()); err != nil {
				return err
			}
		}

		for _, candidate := range grepHostnamePattern.FindAllString(line, -1) {
			hostname := strings.ToLower(candidate)
			if target.IsLocalHostname(hostname) || !target.IsValid(hostname) {
				continue
			}
			if err := addTarget(hostname); err != nil {
				return err
			}
		}
	}
	return scanner.Err()
}

// isBinaryFile checks if a file is non-text by scanning its first 1024 bytes for null bytes.
func isBinaryFile(filePath string) bool {
	file, err := os.Open(filePath) //nolint:gosec // The caller obtained this path from a bounded WalkDir operation.
	if err != nil {
		return false // let the caller surface the real read error
	}
	defer func() { _ = file.Close() }()

	buf := make([]byte, 1024)
	n, err := file.Read(buf)
	if err != nil && !errors.Is(err, io.EOF) {
		return false
	}

	for i := 0; i < n; i++ {
		if buf[i] == 0 {
			return true
		}
	}
	return false
}
