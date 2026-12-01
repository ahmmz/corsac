package importer

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/testfixture"
)

func TestPrepareCredentialPreservesLiteralAndFirstKeySourceRules(t *testing.T) {
	directory := t.TempDir()
	keyPath := filepath.Join(directory, "keys")
	if err := os.WriteFile(keyPath, []byte(testfixture.PrivateKey+testfixture.EncryptedPrivateKey), 0600); err != nil {
		t.Fatal(err)
	}
	expectedKey := splitMultipleKeys(testfixture.PrivateKey)[0]
	for _, test := range []struct {
		name, input, secret string
		key                 bool
	}{
		{"literal", "password", "password", false},
		{"missing file", filepath.Join(directory, "missing"), filepath.Join(directory, "missing"), false},
		{"directory", directory, directory, false},
		{"first key", keyPath, expectedKey, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := PrepareCredential("operator", test.input, "source", "notes")
			if got.Entry.User != "operator" || got.Entry.Secret.Reveal() != test.secret || got.Entry.SourceHost != "source" || got.Entry.Notes != "notes" {
				t.Fatalf("prepared credential metadata or source changed")
			}
			if got.Encrypted {
				t.Fatal("unexpected encrypted key")
			}
			if (got.Fingerprint != "") != test.key {
				t.Fatalf("fingerprint presence=%t", got.Fingerprint != "")
			}
		})
	}
	ordinary := filepath.Join(directory, "ordinary")
	if err := os.WriteFile(ordinary, []byte("not a key"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := PrepareCredential("user", ordinary, "", ""); got.Entry.Secret.Reveal() != ordinary || got.Entry.SourceHost == "" {
		t.Fatal("non-key file did not retain literal input/default source")
	}
}

func TestPreparedCredentialDecryptsOnlyAfterPassphrase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "encrypted")
	if err := os.WriteFile(path, []byte(testfixture.EncryptedPrivateKey), 0600); err != nil {
		t.Fatal(err)
	}
	got := PrepareCredential("operator", path, "source", "")
	if !got.Encrypted {
		t.Fatal("encrypted source was not identified")
	}
	original := got.Entry.Secret.Reveal()
	if err := got.Decrypt(nil); err == nil || !strings.Contains(err.Error(), "passphrase is required") {
		t.Fatalf("empty passphrase error=%v", err)
	}
	if got.Entry.Secret.Reveal() != original {
		t.Fatal("failed decryption changed secret")
	}
	if err := got.Decrypt([]byte("wrong")); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	if err := got.Decrypt([]byte("testpass")); err != nil {
		t.Fatal(err)
	}
	kind, _ := credential.DetectType(got.Entry.Secret.Reveal())
	if kind != "key" || got.Encrypted || got.Fingerprint == "" {
		t.Fatal("decrypted key was not validated")
	}
}

func TestInspectionRetainsAcceptedMatchesAndIssues(t *testing.T) {
	directory := t.TempDir()
	passwords := filepath.Join(directory, "passwords")
	if err := os.WriteFile(passwords, []byte("operator:secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got := Inspect(context.Background(), []string{passwords, filepath.Join(directory, "missing")}, Options{})
	if len(got.Matches) != 1 || len(got.Issues) != 1 || got.Matches[0].Credential.User != "operator" || got.Issues[0].Reason == "" {
		t.Fatalf("inspection matches=%d issues=%+v", len(got.Matches), got.Issues)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := Inspect(ctx, []string{passwords}, Options{}); len(got.Matches) != 0 || len(got.Issues) != 0 {
		t.Fatal("cancelled inspection consumed input")
	}
}
