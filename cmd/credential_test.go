package cmd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/charmbracelet/x/exp/golden"
	"golang.org/x/crypto/ssh"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/render"
	"github.com/ahmmz/corsac/internal/workspace"
)

func errorMessage(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// recoveryHelp returns the help line an error carries, or "" when it has none.
func recoveryHelp(err error) string {
	if recovery, ok := errors.AsType[*recoveryError](err); ok {
		return recovery.help
	}
	return ""
}

// credentialDeleteTestStore sets up a store with one credential and restores the
// shared delete flags after the test.
func credentialDeleteTestStore(t *testing.T) *workspace.Store {
	t.Helper()
	store, err := workspace.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.DB.Close(); err != nil {
			t.Error(err)
		}
	})
	if _, err := store.DB.AddCredential(credential.Entry{User: "root", Secret: "secret"}); err != nil {
		t.Fatal(err)
	}

	previousStore := dataStore
	previousID := credentialDeleteID
	previousUser := credentialDeleteUser
	previousHost := credentialDeleteHost
	previousAll := credentialDeleteAll
	previousDryRun := credentialDeleteDryRun
	previousYes := credentialDeleteAssumeYes
	t.Cleanup(func() {
		dataStore = previousStore
		credentialDeleteID = previousID
		credentialDeleteUser = previousUser
		credentialDeleteHost = previousHost
		credentialDeleteAll = previousAll
		credentialDeleteDryRun = previousDryRun
		credentialDeleteAssumeYes = previousYes
	})
	dataStore = store
	credentialDeleteID = 0
	credentialDeleteUser = ""
	credentialDeleteHost = ""
	credentialDeleteAll = false
	credentialDeleteDryRun = false
	credentialDeleteAssumeYes = false
	return store
}

func credentialCount(t *testing.T, store *workspace.Store) int {
	t.Helper()
	creds, err := store.DB.GetAllCredentials()
	if err != nil {
		t.Fatal(err)
	}
	return len(creds)
}

func TestCredentialDelete(t *testing.T) {
	for _, test := range []struct {
		name        string
		user        string
		dryRun, yes bool
		wantErr     string
		wantHelp    string
		wantCount   int
	}{
		{name: "no selector", wantErr: "no credentials selected", wantHelp: "Choose credentials with --id, --user, --source-host, or --all", wantCount: 1},
		{name: "dry run", user: "root", dryRun: true, wantCount: 1},
		{name: "unattended", user: "root", wantErr: "deletion requires confirmation from an interactive terminal", wantHelp: "Pass --yes to skip confirmation, or --dry-run to preview", wantCount: 1},
		{name: "yes", user: "root", yes: true, wantCount: 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := credentialDeleteTestStore(t)
			credentialDeleteUser, credentialDeleteDryRun, credentialDeleteAssumeYes = test.user, test.dryRun, test.yes

			err := runCredentialDelete(deletionTestCommand(io.Discard), nil)
			if got := errorMessage(err); got != test.wantErr {
				t.Errorf("runCredentialDelete() error = %q, want %q", got, test.wantErr)
			}
			if got := recoveryHelp(err); got != test.wantHelp {
				t.Errorf("runCredentialDelete() help = %q, want %q", got, test.wantHelp)
			}
			if got := credentialCount(t, store); got != test.wantCount {
				t.Errorf("credential count = %d, want %d", got, test.wantCount)
			}
		})
	}
}

// credentialListTestStore resets the list flags and returns a store without
// credentials.
func credentialListTestStore(t *testing.T) *workspace.Store {
	t.Helper()
	restoreListViewOptions(t)
	previousInclude := listIncludeSecrets
	t.Cleanup(func() { listIncludeSecrets = previousInclude })
	listIncludeSecrets = false
	return discoverDeleteTestStore(t)
}

func TestCredentialList(t *testing.T) {
	const secret = "never-print-this-password"
	for _, test := range []struct {
		name   string
		stored bool
		user   string
		quiet  bool
	}{
		{name: "redacted", stored: true},
		{name: "empty", user: "missing-user", quiet: true},
		{name: "filtered", stored: true, user: "missing-user", quiet: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := credentialListTestStore(t)
			if test.stored {
				if _, err := store.DB.AddCredential(credential.Entry{User: "root", Secret: secret}); err != nil {
					t.Fatal(err)
				}
			}
			listUserFilter = test.user
			var output bytes.Buffer
			printer := render.NewTestTerminal(&output, io.Discard, false, false, 80)
			printer.SetQuiet(test.quiet)
			command := deletionTestCommand(&output)
			command.SetContext(render.WithTerminal(command.Context(), printer))

			if err := runCredentialList(command, nil); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(output.String(), secret) {
				t.Errorf("output contains secret %q:\n%s", secret, output.String())
			}
			golden.RequireEqual(t, output.String())
		})
	}
}

func TestCredentialListJSON(t *testing.T) {
	for _, test := range []struct {
		name string
		user string
		want string
	}{
		{name: "json flag", want: `[
  {
    "id": 1,
    "user": "root",
    "type": "password",
    "secret": "[REDACTED]",
    "source_host": "",
    "notes": ""
  }
]
`},
		{name: "filtered", user: "missing-user", want: "[]\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := credentialListTestStore(t)
			if _, err := store.DB.AddCredential(credential.Entry{User: "root", Secret: "private-test-secret"}); err != nil {
				t.Fatal(err)
			}
			listUserFilter = test.user
			var output bytes.Buffer
			command := deletionTestCommand(&output)
			addJSONFlag(command)
			if err := command.Flags().Set("json", "true"); err != nil {
				t.Fatal(err)
			}

			if err := runCredentialList(command, nil); err != nil {
				t.Fatal(err)
			}
			if got := output.String(); got != test.want {
				t.Errorf("output = %s, want %s", got, test.want)
			}
		})
	}
}

func setCredentialImportTestState(store *workspace.Store) func() {
	previousStore := dataStore
	previousUsername := credentialUsername
	previousSourceHost := credentialSourceHost
	previousNotes := credentialNotes
	previousVerbose := verbose
	previousNoColor := nocolor

	dataStore = store
	credentialUsername = "sysadmin"
	credentialSourceHost = "test-source"
	credentialNotes = ""
	verbose = false
	nocolor = false

	return func() {
		dataStore = previousStore
		credentialUsername = previousUsername
		credentialSourceHost = previousSourceHost
		credentialNotes = previousNotes
		verbose = previousVerbose
		nocolor = previousNoColor
	}
}

func writeTestFile(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func testPrivateKey(t *testing.T) string {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(privateKey, "")
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block))
}

func testEncryptedPrivateKey(t *testing.T, passphrase string) string {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(privateKey, "", []byte(passphrase))
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block))
}

func TestCredentialImport(t *testing.T) {
	const (
		password   = "never-print-this-password"
		passphrase = "never-print-this-passphrase"
	)
	sevenKeys := func(t *testing.T, dir string) []string {
		var keys strings.Builder
		for range 7 {
			keys.WriteString(testPrivateKey(t))
		}
		return []string{writeTestFile(t, filepath.Join(dir, "keys.txt"), keys.String())}
	}
	_, missingStatErr := os.Stat(filepath.Join(t.TempDir(), "missing.txt"))
	if pathErr, ok := errors.AsType[*os.PathError](missingStatErr); ok {
		missingStatErr = pathErr.Err
	}
	for _, test := range []struct {
		name        string
		files       func(t *testing.T, dir string) []string
		interactive bool
		reimport    bool
		wantErr     string
		wantStatus  string // DIR stands for the input directory
		wantTypes   []string
	}{
		{name: "ssh keys", files: sevenKeys, wantTypes: slices.Repeat([]string{"key"}, 7)},
		{name: "reimport", files: sevenKeys, reimport: true, wantTypes: slices.Repeat([]string{"key"}, 7)},
		{
			name: "interactive",
			files: func(t *testing.T, dir string) []string {
				return []string{writeTestFile(t, filepath.Join(dir, "key.pem"), testPrivateKey(t))}
			},
			interactive: true,
			wantTypes:   []string{"key"},
		},
		{
			name: "partial",
			files: func(t *testing.T, dir string) []string {
				return []string{
					writeTestFile(t, filepath.Join(dir, "passwords.txt"), password+"\n"),
					filepath.Join(dir, "missing.txt"),
				}
			},
			wantErr:    "credential import completed with 1 problem",
			wantStatus: fmt.Sprintf("! DIR/missing.txt: failed to stat: %v\n", missingStatErr),
			wantTypes:  []string{"password"},
		},
		{
			name: "encrypted key",
			files: func(t *testing.T, dir string) []string {
				return []string{writeTestFile(t, filepath.Join(dir, "encrypted-key.pem"), testEncryptedPrivateKey(t, passphrase))}
			},
			wantErr:    "credential import completed with 1 problem",
			wantStatus: "! DIR/encrypted-key.pem: encrypted SSH key needs a passphrase\n",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			store, err := workspace.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer store.DB.Close()
			t.Cleanup(setCredentialImportTestState(store))
			dir := t.TempDir()
			args := test.files(t, dir)
			if test.reimport {
				command := deletionTestCommand(io.Discard)
				if err := runCredentialImport(command, args); err != nil {
					t.Fatal(err)
				}
			}

			var output, status bytes.Buffer
			printer := render.NewTestTerminal(&output, &status, false, test.interactive, 80)
			command := deletionTestCommand(io.Discard)
			command.SetContext(render.WithTerminal(context.Background(), printer))
			err = runCredentialImport(command, args)

			if got := errorMessage(err); got != test.wantErr {
				t.Errorf("runCredentialImport() error = %q, want %q", got, test.wantErr)
			}
			if err != nil && !isReported(err) {
				t.Errorf("runCredentialImport() error %q is not marked as reported", err)
			}
			gotStatus := strings.ReplaceAll(status.String(), dir, "DIR")
			gotStatus = strings.ReplaceAll(gotStatus, `DIR\`, "DIR/")
			if gotStatus != test.wantStatus {
				t.Errorf("status = %q, want %q", gotStatus, test.wantStatus)
			}
			for _, secret := range []string{password, passphrase} {
				if strings.Contains(output.String()+status.String(), secret) {
					t.Errorf("output contains secret %q:\n%s%s", secret, output.String(), status.String())
				}
			}
			golden.RequireEqual(t, output.String())

			credentials, err := store.DB.SearchCredentials("sysadmin", "", "", "")
			if err != nil {
				t.Fatal(err)
			}
			var types []string
			for _, credential := range credentials {
				types = append(types, credential.CredType)
			}
			if !slices.Equal(types, test.wantTypes) {
				t.Errorf("stored credential types = %q, want %q", types, test.wantTypes)
			}
		})
	}
}

func TestCredentialImportCanceled(t *testing.T) {
	store, err := workspace.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.DB.Close()
	t.Cleanup(setCredentialImportTestState(store))
	path := writeTestFile(t, filepath.Join(t.TempDir(), "passwords.txt"), "secret\n")

	var output, status bytes.Buffer
	printer := render.NewTestTerminal(&output, &status, false, false, 80)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	command := deletionTestCommand(io.Discard)
	command.SetContext(render.WithTerminal(ctx, printer))

	err = runCredentialImport(command, []string{path})
	if !errors.Is(err, context.Canceled) || !isReported(err) {
		t.Errorf("runCredentialImport() error = %v, want reported %v", err, context.Canceled)
	}
	if got, want := output.String(), ""; got != want {
		t.Errorf("output = %q, want %q", got, want)
	}
	if got, want := status.String(), "! Credential import canceled without saving changes\n"; got != want {
		t.Errorf("status = %q, want %q", got, want)
	}
	if got := credentialCount(t, store); got != 0 {
		t.Errorf("credential count = %d, want 0", got)
	}
}

func TestStoredCredential(t *testing.T) {
	const address = "192.0.2.40:22"
	for _, test := range []struct {
		name        string
		address     string
		scopes      []string // extra proxy scopes that also hold address
		user, proxy string
		wantUser    string
		wantScope   string
		wantErr     string
		wantHelp    string
	}{
		{name: "explicit user", address: address, user: "operator", wantUser: "operator", wantScope: "local"},
		{name: "highest privilege", address: address, wantUser: "root", wantScope: "local"},
		{name: "local preferred", address: address, scopes: []string{"jump:22"}, user: "operator", wantUser: "operator", wantScope: "local"},
		{name: "explicit scope", address: address, scopes: []string{"jump:22"}, user: "operator", proxy: "local", wantUser: "operator", wantScope: "local"},
		{
			name:     "ambiguous scope",
			address:  "192.0.2.99:22",
			scopes:   []string{"edge-a", "edge-b"},
			wantErr:  "target 192.0.2.99:22 exists in multiple proxy scopes: edge-a, edge-b",
			wantHelp: "Choose a scope with --proxy",
		},
		{
			name:     "no valid credential",
			address:  "192.0.2.77:22",
			user:     "operator",
			wantErr:  "no valid credential for operator@192.0.2.77:22",
			wantHelp: "Test credentials against discovered hosts with \"corsac spray\"",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := discoverDeleteTestStore(t)
			previousProxy := proxyHost
			t.Cleanup(func() { proxyHost = previousProxy })
			proxyHost = test.proxy
			for _, user := range []string{"root", "operator"} {
				if _, err := store.DB.Exec(`INSERT INTO host_creds
				(address, proxy_scope, user, secret, cred_type, result, last_tested, is_root)
				VALUES (?, 'local', ?, 'fixture-secret', 'password', 'exec', datetime('now'), ?)`, address, user, user == "root"); err != nil {
					t.Fatal(err)
				}
			}
			for _, scope := range test.scopes {
				addDeletionTestHost(t, store, test.address, scope, "OpenSSH", "fixture")
			}

			got, err := storedCredential(test.address, test.user)
			if errorMessage(err) != test.wantErr {
				t.Fatalf("storedCredential(%q, %q) error = %q, want %q", test.address, test.user, errorMessage(err), test.wantErr)
			}
			if got := recoveryHelp(err); got != test.wantHelp {
				t.Errorf("storedCredential(%q, %q) help = %q, want %q", test.address, test.user, got, test.wantHelp)
			}
			if err != nil {
				return
			}
			if got.User != test.wantUser || got.ProxyScope != test.wantScope {
				t.Errorf("storedCredential(%q, %q) = %s in scope %q, want %s in scope %q",
					test.address, test.user, got.User, got.ProxyScope, test.wantUser, test.wantScope)
			}
		})
	}
}

func TestCredentialDeleteConcurrentAdd(t *testing.T) {
	for _, selector := range []string{"user", "source", "all"} {
		t.Run(selector, func(t *testing.T) {
			store := credentialDeleteTestStore(t)
			credentialDeleteAssumeYes = true
			if _, err := store.DB.Exec("UPDATE credentials SET source_host = 'seed'"); err != nil {
				t.Fatal(err)
			}
			switch selector {
			case "user":
				credentialDeleteUser = "root"
			case "source":
				credentialDeleteHost = "seed"
			case "all":
				credentialDeleteAll = true
			}
			// The credential is added once the preview starts writing.
			output := &deletionPreviewWriter{once: func() {
				if _, err := store.DB.AddCredential(credential.Entry{User: "root", Secret: "new-secret", SourceHost: "seed"}); err != nil {
					t.Fatal(err)
				}
			}}

			if err := runCredentialDelete(deletionTestCommand(output), nil); err != nil {
				t.Fatal(err)
			}
			credentials, err := store.DB.GetAllCredentials()
			if err != nil {
				t.Fatal(err)
			}
			var remaining []string
			for _, credential := range credentials {
				remaining = append(remaining, credential.Secret.Reveal())
			}
			if want := []string{"new-secret"}; !slices.Equal(remaining, want) {
				t.Errorf("remaining secrets = %q, want %q", remaining, want)
			}
			for _, secret := range []string{"new-secret", " secret "} {
				if strings.Contains(output.String(), secret) {
					t.Errorf("preview contains secret %q:\n%s", secret, output.String())
				}
			}
		})
	}
}
