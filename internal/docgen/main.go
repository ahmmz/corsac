package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/ahmmz/corsac/cmd"
	"github.com/ahmmz/corsac/internal/reference"
)

func main() {
	if err := generate(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func generate() error {
	outputs := []struct {
		path  string
		write func(io.Writer) error
	}{
		{path: filepath.Join("docs", "cli-reference.md"), write: cmd.WriteCLIReference},
		{path: filepath.Join("docs", "configuration-reference.md"), write: reference.WriteConfiguration},
	}
	for _, output := range outputs {
		if err := writeReference(output.path, output.write); err != nil {
			return err
		}
	}
	return nil
}

func writeReference(path string, write func(io.Writer) error) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".reference-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary file for %s: %w", path, err)
	}
	temporaryPath := file.Name()
	defer func() { _ = os.Remove(temporaryPath) }()

	if err := write(file); err != nil {
		_ = file.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := file.Chmod(0644); err != nil {
		_ = file.Close()
		return fmt.Errorf("set permissions on %s: %w", path, err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close %s: %w", path, err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return nil
}
