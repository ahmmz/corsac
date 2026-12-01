package files

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestJoinWithinRoot(t *testing.T) {
	root := t.TempDir()

	got, err := JoinWithinRoot(root, "files/etc/hosts")
	if err != nil {
		t.Fatalf("JoinWithinRoot() error = %v", err)
	}
	want := filepath.Join(root, "files", "etc", "hosts")
	if got != want {
		t.Fatalf("JoinWithinRoot() = %q, want %q", got, want)
	}

	for _, input := range []string{"../outside", "files/../../outside", "/absolute", `..\outside`, "", "."} {
		t.Run(strings.ReplaceAll(input, "/", "_"), func(t *testing.T) {
			if got, err := JoinWithinRoot(root, input); err == nil {
				t.Fatalf("JoinWithinRoot(%q) = %q, want error", input, got)
			}
		})
	}
}

func TestLocalPathForRemote(t *testing.T) {
	root := t.TempDir()

	got, err := LocalPathForRemote(root, "/var/log/auth.log")
	if err != nil {
		t.Fatalf("LocalPathForRemote() error = %v", err)
	}
	want := filepath.Join(root, "var", "log", "auth.log")
	if got != want {
		t.Fatalf("LocalPathForRemote() = %q, want %q", got, want)
	}

	gotWin, err := LocalPathForRemote(root, `C:\Users\admin\.ssh\id_rsa`)
	if err != nil {
		t.Fatalf("LocalPathForRemote(windows) error = %v", err)
	}
	wantWin := filepath.Join(root, "C", "Users", "admin", ".ssh", "id_rsa")
	if gotWin != wantWin {
		t.Fatalf("LocalPathForRemote(windows) = %q, want %q", gotWin, wantWin)
	}

	for _, input := range []string{"../../outside", "/var/../outside", `..\outside`, "/", "C:", `C:\`} {
		if got, err := LocalPathForRemote(root, input); err == nil {
			t.Errorf("LocalPathForRemote(%q) = %q, want error", input, got)
		}
	}
}

func TestValidateOutputName(t *testing.T) {
	for _, valid := range []string{"system_info", "ssh-key.scan", "Δοκιμή-2"} {
		if err := ValidateOutputName(valid); err != nil {
			t.Errorf("ValidateOutputName(%q) error = %v", valid, err)
		}
	}

	for _, invalid := range []string{"", ".", "..", "../escape", `dir\escape`, "has space", strings.Repeat("a", 129)} {
		if err := ValidateOutputName(invalid); err == nil {
			t.Errorf("ValidateOutputName(%q) error = nil", invalid)
		}
	}
}

func TestAtomicWriteFileWithinRootRejectsParentSymlink(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "linked")); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "linked", "result.txt")
	if err := AtomicWriteFileWithinRoot(root, target, []byte("secret"), 0600); err == nil {
		t.Fatal("write through parent symlink succeeded")
	}
	if _, err := os.Stat(filepath.Join(outside, "result.txt")); !os.IsNotExist(err) {
		t.Fatalf("file escaped through symlink: %v", err)
	}
}

func TestAtomicWriteFileWithinRootReplacesDestinationSymlink(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "result.txt")
	if err := os.Symlink(outside, target); err != nil {
		t.Fatal(err)
	}
	if err := AtomicWriteFileWithinRoot(root, target, []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	outsideData, err := os.ReadFile(outside) //nolint:gosec // The test created this temporary path.
	if err != nil || string(outsideData) != "original" {
		t.Fatalf("symlink target was modified: %q, %v", outsideData, err)
	}
	targetInfo, err := os.Lstat(target)
	if err != nil || targetInfo.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("destination was not replaced by a regular file: %v, %v", targetInfo, err)
	}
	targetData, err := os.ReadFile(target) //nolint:gosec // The test created this temporary path.
	if err != nil || string(targetData) != "replacement" {
		t.Fatalf("replacement content = %q, %v", targetData, err)
	}
}
