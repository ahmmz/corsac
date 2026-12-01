package cmd

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/ahmmz/corsac/internal/render"
	"github.com/ahmmz/corsac/internal/workspace"
)

func TestExport(t *testing.T) {
	previousStore, previousDir := dataStore, exportOutputDir
	previousCompression, previousName := exportCompression, exportNamePrefix
	t.Cleanup(func() {
		dataStore, exportOutputDir = previousStore, previousDir
		exportCompression, exportNamePrefix = previousCompression, previousName
	})
	root := t.TempDir()
	dataStore = &workspace.Store{RootDir: root}
	exportCompression, exportNamePrefix = 6, "fixture"
	// The output directory sits inside the exported data directory.
	exportOutputDir = filepath.Join(root, "archives")
	for name, content := range map[string]string{
		"corsac.db": "database", "collection/evidence.txt": "evidence",
		"reports/report.txt": "report", "profiles/custom.yaml": "profile",
		"archives/adjacent.txt": "adjacent evidence", "temp/transient.txt": "excluded",
		"upload/incoming.txt": "excluded", "corsac.yaml": "excluded",
	} {
		filename := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(filename), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filename, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	command := &cobra.Command{}
	command.SetOut(&bytes.Buffer{})
	command.SetErr(&bytes.Buffer{})

	if err := runExport(command, nil); err != nil {
		t.Fatal(err)
	}
	archives, err := filepath.Glob(filepath.Join(exportOutputDir, "fixture-*.tar.gz"))
	if err != nil || len(archives) != 1 {
		t.Fatalf("archives = %v, %v; want one fixture-*.tar.gz", archives, err)
	}
	file, err := os.Open(archives[0])
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	compressed, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer compressed.Close()
	archive := tar.NewReader(compressed)
	got := make(map[string]string)
	for {
		header, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if header.Typeflag == tar.TypeReg {
			content, err := io.ReadAll(archive)
			if err != nil {
				t.Fatal(err)
			}
			got[header.Name] = string(content)
		}
	}
	want := map[string]string{
		"corsac.db": "database", "collection/evidence.txt": "evidence",
		"reports/report.txt": "report", "profiles/custom.yaml": "profile",
		"archives/adjacent.txt": "adjacent evidence",
	}
	if !maps.Equal(got, want) {
		t.Errorf("archive files = %v, want %v", got, want)
	}
	temporary, err := filepath.Glob(filepath.Join(exportOutputDir, ".corsac-export-*"))
	if err != nil || len(temporary) != 0 {
		t.Errorf("temporary archives = %v, %v; want none", temporary, err)
	}
}

func TestExportValidation(t *testing.T) {
	previousCompression, previousName := exportCompression, exportNamePrefix
	t.Cleanup(func() { exportCompression, exportNamePrefix = previousCompression, previousName })
	for _, test := range []struct {
		name        string
		compression int
		prefix      string
		want        string
	}{
		{name: "compression", compression: 0, want: "compression level must be between 1 and 9"},
		{name: "prefix", compression: 6, prefix: "../escape", want: `invalid filename prefix: name "../escape" contains unsupported character '/'`},
	} {
		t.Run(test.name, func(t *testing.T) {
			exportCompression, exportNamePrefix = test.compression, test.prefix
			if got := errorMessage(runExport(exportCmd, nil)); got != test.want {
				t.Errorf("runExport() error = %q, want %q", got, test.want)
			}
		})
	}
}

func TestExportProgress(t *testing.T) {
	const clearLine = "\r\x1b[2K"
	previousStore, previousOutput := dataStore, exportOutputDir
	previousName, previousCompression := exportNamePrefix, exportCompression
	t.Cleanup(func() {
		dataStore, exportOutputDir = previousStore, previousOutput
		exportNamePrefix, exportCompression = previousName, previousCompression
	})
	for _, test := range []struct {
		name         string
		interactive  bool
		quiet, fail  bool
		wantProgress bool
	}{
		{name: "interactive", interactive: true, wantProgress: true},
		{name: "failure", interactive: true, fail: true, wantProgress: true},
		{name: "quiet", interactive: true, quiet: true},
		{name: "redirected"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			if !test.fail {
				if err := os.WriteFile(filepath.Join(root, "corsac.db"), []byte("fixture"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			dataStore = &workspace.Store{RootDir: root}
			exportOutputDir, exportNamePrefix, exportCompression = t.TempDir(), "feedback", 6
			var output, status bytes.Buffer
			printer := render.NewTestTerminal(&output, &status, false, test.interactive, 80)
			printer.SetQuiet(test.quiet)
			command := &cobra.Command{}
			command.SetContext(render.WithTerminal(context.Background(), printer))

			err := runExport(command, nil)
			if (err != nil) != test.fail {
				t.Fatalf("runExport() error = %v, want error %t", err, test.fail)
			}
			if got := strings.Contains(status.String(), "Creating Archive"); got != test.wantProgress {
				t.Errorf("status shows progress = %t, want %t; status = %q", got, test.wantProgress, status.String())
			}
			if test.wantProgress && !strings.HasSuffix(status.String(), clearLine) {
				t.Errorf("status = %q, want it to end with %q", status.String(), clearLine)
			}
			if strings.Contains(output.String(), "\x1b") || strings.Contains(output.String(), "Creating Archive") {
				t.Errorf("output = %q, want no escape codes or progress", output.String())
			}
		})
	}
}

func TestExportQuiet(t *testing.T) {
	previousStore, previousOutput := dataStore, exportOutputDir
	previousName, previousCompression, previousVerbose := exportNamePrefix, exportCompression, verbose
	t.Cleanup(func() {
		dataStore, exportOutputDir = previousStore, previousOutput
		exportNamePrefix, exportCompression, verbose = previousName, previousCompression, previousVerbose
	})
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "corsac.db"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	dataStore = &workspace.Store{RootDir: root}
	exportOutputDir, exportNamePrefix, exportCompression, verbose = t.TempDir(), "quiet", 6, false
	var output bytes.Buffer
	printer := render.NewTestTerminal(&output, io.Discard, false, false, 80)
	printer.SetQuiet(true)
	command := &cobra.Command{}
	command.SetContext(render.WithTerminal(context.Background(), printer))

	if err := runExport(command, nil); err != nil {
		t.Fatal(err)
	}
	archives, err := filepath.Glob(filepath.Join(exportOutputDir, "quiet-*.tar.gz"))
	if err != nil || len(archives) != 1 {
		t.Fatalf("archives = %v, %v; want one quiet-*.tar.gz", archives, err)
	}
	// The archive name, its size, and the elapsed time vary between runs.
	got := strings.ReplaceAll(output.String(), archives[0], "ARCHIVE")
	got = regexp.MustCompile(`archive in \S+`).ReplaceAllString(got, "archive in DURATION")
	got = regexp.MustCompile(`(?m)^(  Size +).+$`).ReplaceAllString(got, "${1}SIZE")
	if want := "v Exported archive in DURATION\n  Contents  database\n  Size      SIZE\n  Output    ARCHIVE\n"; got != want {
		t.Errorf("output = %q, want %q", got, want)
	}
}
