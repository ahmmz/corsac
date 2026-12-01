package workspace

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExportAvailability(t *testing.T) {
	for _, test := range []struct {
		name       string
		database   bool
		collection bool
		wantError  bool
	}{
		{"empty", false, false, true},
		{"database", true, false, false},
		{"empty collection", false, true, false},
		{"both", true, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			if test.database {
				writeArchiveFixture(t, root, "corsac.db", "database")
			}
			if test.collection {
				if err := os.Mkdir(filepath.Join(root, "collection"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			available, err := (&Store{RootDir: root}).ExportAvailability()
			if (err != nil) != test.wantError || available.Database != test.database || available.Collection != test.collection {
				t.Fatalf("availability=%+v, err=%v", available, err)
			}
		})
	}
	root := t.TempDir()
	writeArchiveFixture(t, root, "collection", "ordinary file")
	if _, err := (&Store{RootDir: root}).ExportAvailability(); err == nil {
		t.Fatal("ordinary collection file counted as a collection directory")
	}
}

func TestWriteArchiveContentsAndCurrentOutputExclusions(t *testing.T) {
	root := t.TempDir()
	for name, content := range map[string]string{
		"corsac.db": "database", "collection/evidence": "evidence",
		"reports/report.txt": "report", "profiles/custom.yaml": "profile",
		"archives/adjacent.txt": "adjacent", "archives/older.tar.gz": "older archive",
		"archives/current.tar.gz": "current destination", "archives/.active.tar.gz": "active output",
		"temp/transient": "excluded", "upload/incoming": "excluded", "corsac.yaml": "excluded",
	} {
		writeArchiveFixture(t, root, name, content)
	}
	var output bytes.Buffer
	store := &Store{RootDir: root}
	if err := store.WriteArchive(&output, 6,
		filepath.Join(root, "archives/.active.tar.gz"), filepath.Join(root, "archives/current.tar.gz")); err != nil {
		t.Fatal(err)
	}
	contents := readArchive(t, &output)
	want := map[string]string{
		"corsac.db": "database", "collection/evidence": "evidence",
		"reports/report.txt": "report", "profiles/custom.yaml": "profile",
		"archives/adjacent.txt": "adjacent", "archives/older.tar.gz": "older archive",
	}
	if len(contents) != len(want) {
		t.Fatalf("unexpected archived contents: %v", contents)
	}
	for name, content := range want {
		if contents[name] != content {
			t.Fatalf("%s=%q, want %q", name, contents[name], content)
		}
	}
}

func TestWriteArchiveResolvesDirectoryAliases(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "engagement")
	writeArchiveFixture(t, root, "corsac.db", "database")
	writeArchiveFixture(t, root, "archives/adjacent", "evidence")
	alias := filepath.Join(parent, "alias")
	if err := os.Symlink(root, alias); err != nil {
		t.Fatal(err)
	}
	outputPath := filepath.Join(alias, "archives/current.tar.gz")
	file, err := os.Create(outputPath) //nolint:gosec // The fixture path resolves within t.TempDir.
	if err != nil {
		t.Fatal(err)
	}
	store := &Store{RootDir: alias}
	if err := store.WriteArchive(file, 6, outputPath); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	file, err = os.Open(outputPath) //nolint:gosec // Read the archive fixture created within t.TempDir.
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	contents := readArchive(t, file)
	if len(contents) != 2 || contents["corsac.db"] != "database" || contents["archives/adjacent"] != "evidence" {
		t.Fatalf("alias output changed archive contents: %v", contents)
	}
}

func TestWriteArchiveExcludesCaseAliasedOutput(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "Engagement")
	writeArchiveFixture(t, root, "corsac.db", "database")
	writeArchiveFixture(t, root, "Archives/adjacent", "evidence")
	writeArchiveFixture(t, root, "Archives/Existing.tar.gz", "current destination")
	alias := filepath.Join(parent, "engagement")
	if _, err := os.Stat(alias); os.IsNotExist(err) {
		t.Skip("filesystem distinguishes directory case")
	} else if err != nil {
		t.Fatal(err)
	}
	outputPath := filepath.Join(alias, "archives/current.tar.gz")
	file, err := os.Create(outputPath) //nolint:gosec // The case-aliased fixture path resolves within t.TempDir.
	if err != nil {
		t.Fatal(err)
	}
	if err := (&Store{RootDir: root}).WriteArchive(file, 6,
		outputPath, filepath.Join(alias, "archives/existing.tar.gz")); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	file, err = os.Open(outputPath) //nolint:gosec // Read the archive fixture created within t.TempDir.
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	contents := readArchive(t, file)
	if len(contents) != 2 || contents["corsac.db"] != "database" || contents["Archives/adjacent"] != "evidence" {
		t.Fatalf("case-aliased output changed archive contents: %v", contents)
	}
}

func TestWriteArchiveExcludesFinalEntryPreservingLinkedEvidence(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			writeArchiveFixture(t, root, "corsac.db", "database")
			writeArchiveFixture(t, root, "adjacent", "evidence")
			final := filepath.Join(root, "current.tar.gz")
			var err error
			if kind == "symlink" {
				err = os.Symlink("adjacent", final)
			} else {
				err = os.Link(filepath.Join(root, "adjacent"), final)
			}
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			if err := (&Store{RootDir: root}).WriteArchive(&output, 6, final); err != nil {
				t.Fatal(err)
			}
			contents := readArchive(t, &output)
			if len(contents) != 2 || contents["corsac.db"] != "database" || contents["adjacent"] != "evidence" {
				t.Fatalf("excluding final %s removed adjacent evidence: %v", kind, contents)
			}
		})
	}
}

func TestWriteArchiveDoesNotExcludeExternalOutputNames(t *testing.T) {
	root := t.TempDir()
	writeArchiveFixture(t, root, "corsac.db", "database")
	writeArchiveFixture(t, root, "result.tar.gz", "evidence with same basename")
	var output bytes.Buffer
	if err := (&Store{RootDir: root}).WriteArchive(&output, 6, filepath.Join(t.TempDir(), "result.tar.gz")); err != nil {
		t.Fatal(err)
	}
	if contents := readArchive(t, &output); contents["result.tar.gz"] != "evidence with same basename" {
		t.Fatalf("external output name removed source evidence: %v", contents)
	}
}

type archiveFailWriter struct {
	remaining int
	err       error
}

func (writer *archiveFailWriter) Write(data []byte) (int, error) {
	if len(data) > writer.remaining {
		written := writer.remaining
		writer.remaining = 0
		return written, writer.err
	}
	writer.remaining -= len(data)
	return len(data), nil
}

func TestWriteArchivePropagatesWriterFailures(t *testing.T) {
	root := t.TempDir()
	writeArchiveFixture(t, root, "corsac.db", "database")
	failure := errors.New("fixture write failure")
	for _, limit := range []int{0, 20} {
		err := (&Store{RootDir: root}).WriteArchive(&archiveFailWriter{remaining: limit, err: failure}, 6)
		if !errors.Is(err, failure) {
			t.Fatalf("writer limit=%d, err=%v", limit, err)
		}
	}
}

func writeArchiveFixture(t *testing.T, root, name, content string) {
	t.Helper()
	filename := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(filename), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func readArchive(t *testing.T, reader io.Reader) map[string]string {
	t.Helper()
	compressed, err := gzip.NewReader(reader)
	if err != nil {
		t.Fatal(err)
	}
	defer compressed.Close()
	archive := tar.NewReader(compressed)
	contents := make(map[string]string)
	for {
		header, err := archive.Next()
		if err == io.EOF {
			return contents
		}
		if err != nil {
			t.Fatal(err)
		}
		switch header.Typeflag {
		case tar.TypeSymlink:
			contents[header.Name] = "symlink:" + header.Linkname
		case tar.TypeReg:
			content, err := io.ReadAll(archive)
			if err != nil {
				t.Fatal(err)
			}
			contents[header.Name] = string(content)
		}
	}
}

func TestExportProducesNamedArchiveAndContents(t *testing.T) {
	root := t.TempDir()
	writeArchiveFixture(t, root, "corsac.db", "database")
	writeArchiveFixture(t, root, "collection/host/evidence", "loot")

	ds := &Store{RootDir: root}
	outputDir := t.TempDir()
	result, err := ds.Export(ExportOptions{
		NamePrefix:       "redteam",
		OutputDir:        outputDir,
		CompressionLevel: 6,
	})
	if err != nil {
		t.Fatalf("export: %v", err)
	}

	if !strings.HasPrefix(result.ArchiveName, "redteam-") || !strings.HasSuffix(result.ArchiveName, ".tar.gz") {
		t.Fatalf("unexpected archive name: %q", result.ArchiveName)
	}
	if result.ArchivePath != filepath.Join(outputDir, result.ArchiveName) {
		t.Fatalf("archive path %q not in output dir %q", result.ArchivePath, outputDir)
	}
	if !result.Availability.Database || !result.Availability.Collection {
		t.Fatalf("availability not reported: %+v", result.Availability)
	}
	if result.Size <= 0 {
		t.Fatalf("archive size not reported: %d", result.Size)
	}

	file, err := os.Open(result.ArchivePath)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	contents := readArchive(t, file)
	if contents["corsac.db"] != "database" || contents["collection/host/evidence"] != "loot" {
		t.Fatalf("archive missing expected contents: %v", contents)
	}

	// No temporary artifact left behind in the output directory.
	entries, err := os.ReadDir(outputDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != result.ArchiveName {
		t.Fatalf("unexpected output directory contents: %v", entries)
	}
}

func TestExportDefaultsNameAndOutputDir(t *testing.T) {
	root := t.TempDir()
	writeArchiveFixture(t, root, "corsac.db", "database")

	ds := &Store{RootDir: root}
	result, err := ds.Export(ExportOptions{CompressionLevel: 6})
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if !strings.HasPrefix(result.ArchiveName, "corsac-export-") {
		t.Fatalf("expected default name prefix, got %q", result.ArchiveName)
	}
	if got, want := filepath.Dir(result.ArchivePath), filepath.Join(root, "temp"); got != want {
		t.Fatalf("expected default output dir %q, got %q", want, got)
	}
}

func TestExportErrorsWhenNothingToExport(t *testing.T) {
	ds := &Store{RootDir: t.TempDir()}
	if _, err := ds.Export(ExportOptions{OutputDir: t.TempDir(), CompressionLevel: 6}); err == nil {
		t.Fatal("expected error when no database or collection exists")
	}
}
