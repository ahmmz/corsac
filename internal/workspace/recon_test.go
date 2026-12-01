package workspace

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

func TestSaveReconTargetsUsesPrivateSortedFile(t *testing.T) {
	ds := &Store{RootDir: t.TempDir()}
	targets := []string{"b.example", "a.example"}
	got, err := ds.SaveReconTargets(targets)
	if err != nil {
		t.Fatal(err)
	}
	if got != filepath.Join(ds.RootDir, "temp", "recon-targets.txt") {
		t.Fatalf("path=%s", got)
	}
	data, err := os.ReadFile(got) //nolint:gosec // This test created the private recon file.
	if err != nil || string(data) != "a.example\nb.example\n" {
		t.Fatalf("file=%q error=%v", data, err)
	}
	info, err := os.Stat(got)
	if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0600) {
		t.Fatalf("file permissions=%v error=%v", info, err)
	}
	if !reflect.DeepEqual(targets, []string{"b.example", "a.example"}) {
		t.Fatal("source order mutated")
	}
}
