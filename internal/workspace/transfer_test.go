package workspace

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestDownloadPathPreservesScopeAndProtectsExistingEntries(t *testing.T) {
	ds := &Store{RootDir: t.TempDir()}
	local, err := ds.PrepareDownloadPath("192.0.2.40:22", "local", "/remote/evidence", "", false)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(ds.GetCollectionPath("192.0.2.40:22", "local"), "manual", "evidence")
	if local != want {
		t.Fatalf("destination=%q, want %q", local, want)
	}
	proxied, err := ds.PrepareDownloadPath("192.0.2.40:22", "jump:22", "/remote/evidence", "", false)
	if err != nil || proxied == local {
		t.Fatalf("proxy scope destination=%q,error=%v", proxied, err)
	}
	if err := os.WriteFile(local, []byte("evidence"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err = ds.PrepareDownloadPath("", "", "", local, false)
	if _, ok := errors.AsType[*DestinationExistsError](err); !ok {
		t.Fatalf("existing destination error=%v", err)
	}
	if got, err := ds.PrepareDownloadPath("", "", "", local, true); err != nil || got != local {
		t.Fatalf("overwrite path=%q,error=%v", got, err)
	}
	link := filepath.Join(t.TempDir(), "dangling")
	if err := os.Symlink("missing", link); err != nil {
		t.Skip(err)
	}
	if _, err := ds.PrepareDownloadPath("", "", "", link, false); err == nil {
		t.Fatal("dangling destination symlink accepted without overwrite")
	}
}

func TestUploadSourceFallsBackOnlyForMissingLocalPath(t *testing.T) {
	ds := &Store{RootDir: t.TempDir()}
	if err := os.MkdirAll(ds.GetUploadDir(), 0700); err != nil {
		t.Fatal(err)
	}
	name := "workspace-source"
	fallback := filepath.Join(ds.GetUploadDir(), name)
	if err := os.WriteFile(fallback, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	got, info, err := ds.ResolveUploadSource(name)
	if err != nil || got != fallback || info.IsDir() {
		t.Fatalf("fallback=%q,error=%v", got, err)
	}
	absolute := filepath.Join(t.TempDir(), "source")
	if err := os.WriteFile(absolute, []byte("local"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, _, err := ds.ResolveUploadSource(absolute); err != nil || got != absolute {
		t.Fatalf("local=%q,error=%v", got, err)
	}
	if _, _, err := ds.ResolveUploadSource("missing"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing source error=%v", err)
	}
}
