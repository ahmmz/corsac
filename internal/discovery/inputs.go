package discovery

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ahmmz/corsac/internal/files"
)

// ReadSources reads target expressions from files or the supplied stdin for "-".
func ReadSources(ctx context.Context, paths []string, stdin io.Reader) ([]string, error) {
	var targets []string
	for _, path := range paths {
		input := stdin
		var file *os.File
		if path != "-" {
			expanded, err := files.ExpandTildePath(path)
			if err != nil {
				return nil, err
			}
			file, err = os.Open(expanded) //nolint:gosec // Explicit operator-supplied target file.
			if err != nil {
				return nil, fmt.Errorf("open target file %q: %w", path, err)
			}
			input = file
		}
		values, err := readTargetSource(ctx, input)
		if file != nil {
			if closeErr := file.Close(); err == nil {
				err = closeErr
			}
		}
		if err != nil {
			return nil, fmt.Errorf("read target source %q: %w", path, err)
		}
		targets = append(targets, values...)
	}
	return targets, nil
}

// readTargetSource reads target lines from input, trimming blanks and skipping
// comment lines that start with "#". It honors context cancellation so a slow or
// endless reader (for example a pipe) does not block the command.
func readTargetSource(ctx context.Context, input io.Reader) ([]string, error) {
	type result struct {
		values []string
		err    error
	}
	results := make(chan result, 1)
	go func() {
		scanner := bufio.NewScanner(input)
		scanner.Buffer(make([]byte, 4096), 1024*1024)
		var values []string
		for scanner.Scan() {
			if ctx.Err() != nil {
				results <- result{err: ctx.Err()}
				return
			}
			value := strings.TrimSpace(scanner.Text())
			if value != "" && !strings.HasPrefix(value, "#") {
				values = append(values, value)
			}
		}
		results <- result{values: values, err: scanner.Err()}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case result := <-results:
		return result.values, result.err
	}
}

// UniqueTargets retains the first occurrence of each discovered target.
func UniqueTargets(results []NetworkTarget) []string {
	seen := make(map[string]bool)
	var targets []string
	for _, result := range results {
		if !seen[result.Target] {
			seen[result.Target] = true
			targets = append(targets, result.Target)
		}
	}
	return targets
}
