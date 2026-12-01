package importer

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProcessPasswordReaderRejectsPublicSSHKey(t *testing.T) {
	const publicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICBrqKyRHF2wOt3q6E6NAb1UI27LC5EYjFGPGyh4mRjE audit@example"
	var matches []Match
	processPasswordReader(
		context.Background(),
		strings.NewReader(publicKey+"\n"),
		"authorized_keys",
		Options{DefaultUser: "sysadmin"},
		func(match Match) { matches = append(matches, match) },
	)

	if len(matches) != 1 {
		t.Fatalf("got %d matches, want 1", len(matches))
	}
	match := matches[0]
	if match.Kind != KindSSHKey || !match.IsMalformed || match.Error == nil {
		t.Fatalf("public key was not rejected as SSH key input: %#v", match)
	}
	if match.Credential.Secret != "" {
		t.Fatal("public key was converted to a credential secret")
	}
}

func TestProcessPathsUsesInjectedStandardInput(t *testing.T) {
	const secret = "injected-password"
	var matches []Match
	processPaths(
		context.Background(),
		[]string{"-"},
		Options{Input: strings.NewReader(secret + "\n"), DefaultUser: "sysadmin"},
		func(match Match) { matches = append(matches, match) },
	)

	if len(matches) != 1 || matches[0].Credential.Secret.Reveal() != secret {
		t.Fatalf("injected input matches = %#v", matches)
	}
}

func writeTestFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestProcessImportFileReadErrorOmitsPath(t *testing.T) {
	path := t.TempDir()
	var matches []Match
	processImportFile(context.Background(), path, false, Options{}, func(match Match) { matches = append(matches, match) })

	if len(matches) != 1 || matches[0].Error == nil {
		t.Fatalf("matches = %#v, want one read failure", matches)
	}
	const want = "failed to read file: is a directory"
	if got := matches[0].Error.Error(); got != want {
		t.Errorf("error = %q, want %q", got, want)
	}
	if matches[0].Path != path {
		t.Errorf("path = %q, want %q", matches[0].Path, path)
	}
}

func TestProcessImportFileRejectsIncompletePrivateKey(t *testing.T) {
	path := writeTestFile(t, "broken-key", "-----BEGIN OPENSSH PRIVATE KEY-----\nnot-complete\n")
	var matches []Match
	processImportFile(
		context.Background(),
		path,
		false,
		Options{DefaultUser: "sysadmin"},
		func(match Match) { matches = append(matches, match) },
	)

	if len(matches) != 1 {
		t.Fatalf("got %d matches, want 1", len(matches))
	}
	match := matches[0]
	if match.Kind != KindSSHKey || !match.IsMalformed || match.Error == nil {
		t.Fatalf("incomplete key was not rejected as SSH key input: %#v", match)
	}
	if match.Credential.Secret != "" {
		t.Fatal("incomplete key was converted to a credential secret")
	}
}
