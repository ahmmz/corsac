package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/exp/golden"

	"github.com/ahmmz/corsac/internal/collection"
	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/workspace"
)

// binaryPath is the corsac binary built once by TestMain; empty under -short.
var binaryPath string

func TestMain(m *testing.M) {
	os.Exit(runMain(m))
}

func runMain(m *testing.M) int {
	flag.Parse()
	if testing.Short() {
		return m.Run()
	}
	directory, err := os.MkdirTemp("", "corsac-cli-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer func() { _ = os.RemoveAll(directory) }()
	binaryPath, err = buildBinary(directory)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return m.Run()
}

// buildBinary compiles the CLI with fixed version metadata injected through -ldflags.
func buildBinary(directory string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	root, err := findRepoRoot()
	if err != nil {
		return "", err
	}
	moduleCommand := exec.CommandContext(ctx, "go", "list", "-m", "-f", "{{.Path}}")
	moduleCommand.Dir = root
	module, err := moduleCommand.Output()
	if err != nil {
		return "", err
	}
	packagePath := strings.TrimSpace(string(module)) + "/cmd"
	binary := filepath.Join(directory, "corsac")
	if os.PathSeparator == '\\' {
		binary += ".exe"
	}
	flags := "-X " + packagePath + ".version=9.8.7 -X " + packagePath + ".commit=contract-test -X " + packagePath + ".buildDate=2026-10-10"
	build := exec.CommandContext(ctx, "go", "build", "-ldflags", flags, "-o", binary, ".") //nolint:gosec // Fixed Go build, branch module path, and temporary output under test control.
	build.Dir = root
	if output, err := build.CombinedOutput(); err != nil {
		return "", fmt.Errorf("build: %w\n%s", err, output)
	}
	return binary, nil
}

func findRepoRoot() (string, error) {
	directory, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(directory, "go.mod")); err == nil {
			return directory, nil
		}
		parent := filepath.Dir(directory)
		if parent == directory {
			return "", errors.New("go.mod not found above test directory")
		}
		directory = parent
	}
}

// run executes the binary with color off and a fixed width, requires the exit
// code, and returns stdout and stderr.
func run(t *testing.T, wantCode int, args ...string) (string, string) {
	t.Helper()
	if binaryPath == "" {
		t.Skip("binary integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binaryPath, args...) //nolint:gosec // The test just built this binary and supplies its fixed argument cases.
	command.Env = append(os.Environ(), "NO_COLOR=1", "COLUMNS=100")
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	code := 0
	if err := command.Run(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatal(err)
		}
		code = exit.ExitCode()
	}
	if code != wantCode {
		t.Fatalf("%v: exit code %d, want %d\nstdout=%s\nstderr=%s", args, code, wantCode, stdout.String(), stderr.String())
	}
	return stdout.String(), stderr.String()
}

var (
	buildInfoLine     = regexp.MustCompile(`(?m)^(Go|Platform)\s+.*$`)
	inlinePlatformTag = regexp.MustCompile(`Platform [a-z0-9_]+/[a-z0-9_]+`)
)

// scrub replaces machine-specific paths and values with fixed placeholders.
func scrub(text string, paths map[string]string) string {
	for path, placeholder := range paths {
		text = strings.ReplaceAll(text, path, placeholder)
	}
	text = buildInfoLine.ReplaceAllString(text, "$1 <value>")
	return inlinePlatformTag.ReplaceAllString(text, "Platform <value>")
}

func requireNotExist(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("%s exists after a datastore-free command: stat error %v", path, err)
	}
}

// seedStore opens a datastore at directory, runs fill, and closes it.
func seedStore(t *testing.T, directory string, fill func(*workspace.Store)) {
	t.Helper()
	store, err := workspace.Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	fill(store)
	if err := store.DB.Close(); err != nil {
		t.Fatal(err)
	}
}

func execSQL(t *testing.T, store *workspace.Store, query string, args ...any) {
	t.Helper()
	if _, err := store.DB.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

func TestVersion(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
	}{
		{"flag", []string{"--version"}},
		{"flag_verbose", []string{"--version", "--verbose"}},
		{"command", []string{"version"}},
		{"command_verbose", []string{"version", "--verbose"}},
		{"alias_verbose", []string{"v", "--verbose"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := filepath.Join(t.TempDir(), "unused")
			stdout, stderr := run(t, 0, append([]string{"--data-dir", directory}, test.args...)...)
			if stderr != "" {
				t.Errorf("stderr %q, want empty", stderr)
			}
			golden.RequireEqual(t, []byte(scrub(stdout, nil)))
			requireNotExist(t, directory)
		})
	}
}

func TestUsageErrors(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
	}{
		{"unknown_flag", []string{"--unknown"}},
		{"extra_credential_argument", []string{"credential", "extra"}},
		{"extra_collect_argument", []string{"collect", "list", "extra"}},
		{"quiet_with_verbose", []string{"--quiet", "--verbose", "credential"}},
		{"negative_limit", []string{"collect", "list", "--limit", "-1"}},
		{"zero_concurrency", []string{"collect", "--concurrency", "0"}},
		{"download_two_destinations", []string{"download", "server:/remote", "./local", "--output", "./other"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			stdout, stderr := run(t, 2, test.args...)
			if stdout != "" {
				t.Errorf("stdout %q, want empty", stdout)
			}
			golden.RequireEqual(t, []byte(stderr))
		})
	}
}

func TestJSONOutputEmptyStore(t *testing.T) {
	directory := t.TempDir()
	for _, test := range []struct {
		name string
		args []string
	}{
		{"credential", []string{"credential", "--json"}},
		{"discover_list", []string{"discover", "list", "--json"}},
		{"discover_list_by_server", []string{"discover", "list", "--by-server", "--json"}},
		{"collect_list", []string{"collect", "list", "--json"}},
		{"collect_list_summary", []string{"collect", "list", "--summary", "--json"}},
		{"collect_profiles", []string{"collect", "profiles", "--json"}},
		{"report_host_keys", []string{"report", "--view", "host-keys", "--json"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			stdout, stderr := run(t, 0, append([]string{"--data-dir", directory, "--quiet"}, test.args...)...)
			if stderr != "" {
				t.Errorf("stderr %q, want empty", stderr)
			}
			golden.RequireEqual(t, []byte(stdout))
		})
	}
}

func TestCollectProfilesDefault(t *testing.T) {
	stdout, _ := run(t, 0, "--data-dir", t.TempDir(), "--quiet", "collect", "profiles", "--name", "default", "--json")
	var profile struct{ Name string }
	if err := json.Unmarshal([]byte(stdout), &profile); err != nil {
		t.Fatal(err)
	}
	if profile.Name != "default" {
		t.Errorf("got profile %q, want %q", profile.Name, "default")
	}
}

func TestVerboseDataDirectory(t *testing.T) {
	base := t.TempDir()
	environment := filepath.Join(base, "environment")
	t.Setenv("CORSAC_DATA_DIR", environment)
	workingDirectory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	relative, err := filepath.Rel(workingDirectory, filepath.Join(base, "explicit"))
	if err != nil {
		t.Fatal(err)
	}
	homeDirectory, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	fromHome, err := filepath.Rel(homeDirectory, filepath.Join(base, "tilde"))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		args []string
		want string
	}{
		{"environment", nil, environment},
		{"relative_flag", []string{"--data-dir", relative}, filepath.Join(base, "explicit")},
		{"tilde_flag", []string{"--data-dir", "~/" + filepath.ToSlash(fromHome)}, filepath.Join(base, "tilde")},
	} {
		t.Run(test.name, func(t *testing.T) {
			stdout, stderr := run(t, 0, append(test.args, "credential", "--verbose")...)
			if stderr != "" || strings.Contains(stdout, "Data directory:") {
				t.Errorf("stdout %q stderr %q, want no data directory line", stdout, stderr)
			}
			if _, err := os.Stat(test.want); err != nil {
				t.Errorf("expected data directory %q to exist: %v", test.want, err)
			}
		})
	}
}

func TestDataDirectoryWithoutVerbose(t *testing.T) {
	t.Setenv("CORSAC_DATA_DIR", filepath.Join(t.TempDir(), "environment"))
	for _, test := range []struct {
		name string
		args []string
	}{
		{"default", []string{"credential"}},
		{"quiet", []string{"credential", "--quiet"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			stdout, stderr := run(t, 0, test.args...)
			if stderr != "" || strings.Contains(stdout, "Data directory:") {
				t.Errorf("stdout %q stderr %q, want no data directory line", stdout, stderr)
			}
		})
	}
}

func TestVerboseDataDirectoryFormats(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "environment")
	t.Setenv("CORSAC_DATA_DIR", directory)
	seedStore(t, directory, func(store *workspace.Store) {
		addHost(t, store, "192.0.2.20:22", "local", "OpenSSH", "dataset-key")
		execSQL(t, store, `INSERT INTO host_creds (address,proxy_scope,user,secret,cred_type,result,last_tested)
			VALUES ('192.0.2.20:22','local','operator','dataset-fixture-value','password','exec',datetime('now'))`)
	})

	t.Run("text_commands", func(t *testing.T) {
		for _, args := range [][]string{{"discover", "list"}, {"report"}, {"shell", "--list"}, {"collect", "list"}} {
			_, stderr := run(t, 0, append(args, "--verbose")...)
			if stderr != "" {
				t.Errorf("%v: stderr %q, want empty", args, stderr)
			}
		}
	})
	t.Run("json", func(t *testing.T) {
		stdout, stderr := run(t, 0, "discover", "list", "--verbose", "--json")
		if stderr != "" {
			t.Errorf("stderr %q, want empty", stderr)
		}
		if !json.Valid([]byte(stdout)) {
			t.Errorf("stdout is not valid JSON: %q", stdout)
		}
	})
	t.Run("discover_grep", func(t *testing.T) {
		source := filepath.Join(t.TempDir(), "targets.log")
		if err := os.WriteFile(source, []byte("connected to 192.0.2.50\n"), 0600); err != nil {
			t.Fatal(err)
		}
		ordinary, _ := run(t, 0, "discover", "grep", source)
		stdout, stderr := run(t, 0, "discover", "grep", source, "--verbose")
		if stderr != "" {
			t.Errorf("stderr %q, want empty", stderr)
		}
		if stdout != ordinary {
			t.Errorf("verbose stdout %q, want %q", stdout, ordinary)
		}
	})
}

func TestDatastoreFreeCommands(t *testing.T) {
	base := t.TempDir()
	profile := filepath.Join(base, "profile.yaml")
	if err := os.WriteFile(profile, []byte("name: dataset-fixture\nfiles:\n  - path: /etc/hosts\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		args []string
	}{
		{"discover_help", []string{"discover", "--help"}},
		{"version", []string{"version"}},
		{"profiles_validate", []string{"collect", "profiles", "validate", profile}},
	} {
		t.Run(test.name, func(t *testing.T) {
			unused := filepath.Join(t.TempDir(), "unused")
			stdout, stderr := run(t, 0, append([]string{"--data-dir", unused, "--verbose"}, test.args...)...)
			if stderr != "" || strings.Contains(stdout, "Data directory:") {
				t.Errorf("stdout %q stderr %q, want no data directory line", stdout, stderr)
			}
			requireNotExist(t, unused)
		})
	}
}

func TestShell(t *testing.T) {
	directory := t.TempDir()
	paths := map[string]string{directory: "<data>"}

	t.Run("list_empty", func(t *testing.T) {
		stdout, stderr := run(t, 0, "--data-dir", directory, "shell", "--list")
		if stderr != "" {
			t.Errorf("stderr %q, want empty", stderr)
		}
		golden.RequireEqual(t, []byte(scrub(stdout, paths)))
	})
	t.Run("connect_without_credentials", func(t *testing.T) {
		_, stderr := run(t, 1, "--data-dir", directory, "shell", "192.0.2.10")
		golden.RequireEqual(t, []byte(scrub(stderr, paths)))
	})

	seedStore(t, directory, func(store *workspace.Store) {
		addHost(t, store, "192.0.2.10:22", "local", "OpenSSH", "key")
		execSQL(t, store, `INSERT INTO host_creds (address,proxy_scope,user,secret,cred_type,result,last_tested)
			VALUES ('192.0.2.10:22','local','operator','report-requested-password','password','exec',datetime('now')),
			('192.0.2.10:22','local','restricted','report-requested-key','key','tunnel',datetime('now'))`)
	})

	t.Run("list_filtered_without_match", func(t *testing.T) {
		stdout, stderr := run(t, 0, "--data-dir", directory, "shell", "--list", "--proxy", "missing.example:22")
		if stderr != "" {
			t.Errorf("stderr %q, want empty", stderr)
		}
		golden.RequireEqual(t, []byte(scrub(stdout, paths)))
	})
	t.Run("list", func(t *testing.T) {
		stdout, stderr := run(t, 0, "--data-dir", directory, "shell", "--list")
		if stderr != "" {
			t.Errorf("stderr %q, want empty", stderr)
		}
		golden.RequireEqual(t, []byte(scrub(stdout, paths)))
	})
}

func TestReportSecrets(t *testing.T) {
	directory := t.TempDir()
	seedStore(t, directory, func(store *workspace.Store) {
		execSQL(t, store, `INSERT INTO hosts (address, proxy_scope, version, fingerprint, seen_first, seen_last)
			VALUES ('192.0.2.10:22','local','OpenSSH','key','2026-01-02 03:04:05','2026-01-02 03:04:05')`)
		execSQL(t, store, `INSERT INTO host_creds (address,proxy_scope,user,secret,cred_type,result,last_tested)
			VALUES ('192.0.2.10:22','local','operator','report-requested-password','password','exec','2026-01-02 03:04:05'),
			('192.0.2.10:22','local','restricted','report-requested-key','key','tunnel','2026-01-02 03:04:05')`)
	})
	for _, format := range []string{"table", "json"} {
		for _, include := range []bool{false, true} {
			name := format + "_hidden"
			args := []string{"--data-dir", directory, "report"}
			if format == "json" {
				args = append(args, "--json")
			}
			if include {
				name = format + "_included"
				args = append(args, "--include-secrets")
			}
			t.Run(name, func(t *testing.T) {
				stdout, stderr := run(t, 0, args...)
				if stderr != "" {
					t.Errorf("stderr %q, want empty", stderr)
				}
				for _, secret := range []string{"report-requested-password", "report-requested-key"} {
					if got := strings.Contains(stdout, secret); got != include {
						t.Errorf("output contains %q = %v, want %v with --include-secrets=%v", secret, got, include, include)
					}
				}
				if format == "json" && !json.Valid([]byte(stdout)) {
					t.Errorf("stdout is not valid JSON: %q", stdout)
				}
				golden.RequireEqual(t, []byte(scrub(stdout, map[string]string{directory: "<data>"})))
			})
		}
	}
}

func TestDiscoverScan(t *testing.T) {
	newTarget := func(t *testing.T) (string, <-chan struct{}) {
		t.Helper()
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		accepted := make(chan struct{})
		go func() {
			connection, err := listener.Accept()
			if err == nil {
				_ = connection.Close()
				close(accepted)
			}
		}()
		return listener.Addr().String(), accepted
	}
	savedAddress, savedAccepted := newTarget(t)
	overrideAddress, overrideAccepted := newTarget(t)
	_, overridePort, err := net.SplitHostPort(overrideAddress)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	seedStore(t, directory, func(store *workspace.Store) {
		execSQL(t, store, `INSERT INTO hosts (address, proxy_scope) VALUES (?, 'local')`, savedAddress)
	})
	for _, test := range []struct {
		name     string
		args     []string
		accepted <-chan struct{}
	}{
		{"saved_port", nil, savedAccepted},
		{"ports_override", []string{"--ports", overridePort}, overrideAccepted},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := []string{"--data-dir", directory, "discover", "scan", "--connect-timeout", "100ms", "--read-timeout", "100ms"}
			stdout, _ := run(t, 0, append(args, test.args...)...)
			select {
			case <-test.accepted:
			case <-time.After(time.Second):
				t.Fatalf("fixture port never accepted a connection\nstdout=%s", stdout)
			}
		})
	}
}

func TestCollectProfiles(t *testing.T) {
	_, stderr := run(t, 1, "--data-dir", t.TempDir(), "collect", "profiles", "--name", "password")
	golden.RequireEqual(t, []byte(stderr))
}

// populatedStore holds two hosts across two scopes, one credential, and 24
// collection sessions alternating between the scopes.
func populatedStore(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	seedStore(t, directory, func(store *workspace.Store) {
		execSQL(t, store, `INSERT INTO hosts (address, proxy_scope, version, fingerprint, seen_first, seen_last)
			VALUES ('192.0.2.10:22','local','OpenSSH','key','2026-01-02 03:04:05','2026-01-02 03:04:05'),
			('192.0.2.10:22','jump.example:22','OpenSSH','key','2026-01-02 03:04:05','2026-01-02 03:04:05')`)
		if _, err := store.DB.AddCredential(credential.Entry{User: "operator", Secret: "binary-test-secret", CredType: "password"}); err != nil {
			t.Fatal(err)
		}
		for index := range 24 {
			scope := "local"
			if index%2 == 0 {
				scope = "jump.example:22"
			}
			if _, err := store.DB.CreateCollectionSession("192.0.2.10:22", scope, "operator", "default"); err != nil {
				t.Fatal(err)
			}
		}
		execSQL(t, store, "UPDATE collection_sessions SET status='partial' WHERE id=1")
		execSQL(t, store, "UPDATE collection_sessions SET status='cancelled' WHERE id=2")
	})
	return directory
}

func TestCollectList(t *testing.T) {
	directory := populatedStore(t)
	invoke := func(t *testing.T, args ...string) string {
		t.Helper()
		stdout, _ := run(t, 0, append([]string{"--data-dir", directory}, args...)...)
		return stdout
	}

	for _, test := range []struct {
		name string
		args []string
		want int
	}{
		{"all", []string{"collect", "list", "--json"}, 24},
		{"limit_zero", []string{"collect", "list", "--json", "--limit", "0"}, 24},
		{"proxy_scope", []string{"collect", "list", "--json", "--proxy-scope", "local"}, 12},
	} {
		t.Run(test.name, func(t *testing.T) {
			var sessions []json.RawMessage
			if err := json.Unmarshal([]byte(invoke(t, test.args...)), &sessions); err != nil {
				t.Fatal(err)
			}
			if len(sessions) != test.want {
				t.Errorf("got %d sessions, want %d", len(sessions), test.want)
			}
		})
	}
	t.Run("summary", func(t *testing.T) {
		var summary collection.Summary
		if err := json.Unmarshal([]byte(invoke(t, "collect", "list", "--summary", "--json")), &summary); err != nil {
			t.Fatal(err)
		}
		if summary.Totals.Sessions != 24 {
			t.Errorf("got %d sessions, want 24", summary.Totals.Sessions)
		}
		want := map[string]int{"partial": 1, "cancelled": 1}
		for status, count := range want {
			if summary.Statuses[status] != count {
				t.Errorf("got %d %q sessions, want %d", summary.Statuses[status], status, count)
			}
		}
		for _, status := range []string{"incomplete", "stopped"} {
			if summary.Statuses[status] != 0 {
				t.Errorf("got %d %q sessions, want 0: summaries keep stored statuses", summary.Statuses[status], status)
			}
		}
	})
	t.Run("summary_limit", func(t *testing.T) {
		var summary collection.Summary
		if err := json.Unmarshal([]byte(invoke(t, "collect", "list", "--summary", "--json", "--limit", "3")), &summary); err != nil {
			t.Fatal(err)
		}
		if summary.Totals.Sessions != 3 {
			t.Errorf("got %d sessions, want 3", summary.Totals.Sessions)
		}
	})
}

func TestCredential(t *testing.T) {
	directory := populatedStore(t)
	stdout, _ := run(t, 0, "--data-dir", directory, "credential", "--json")
	var entries []struct {
		User string `json:"user"`
	}
	if err := json.Unmarshal([]byte(stdout), &entries); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].User != "operator" {
		t.Errorf("got entries %+v, want one entry for operator", entries)
	}
	if strings.Contains(stdout, "binary-test-secret") {
		t.Errorf("credential JSON %q exposes the secret without --include-secrets", stdout)
	}
}

func TestDiscoverList(t *testing.T) {
	directory := populatedStore(t)
	paths := map[string]string{directory: "<data>"}
	for _, test := range []struct {
		name string
		args []string
	}{
		{"default", []string{"discover", "list", "--max-age-days", "0"}},
		{"verbose", []string{"discover", "list", "--max-age-days", "0", "--verbose"}},
		{"by_server_local_json", []string{"discover", "list", "--max-age-days", "0", "--json", "--by-server", "--proxy-scope", "local"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			stdout, _ := run(t, 0, append([]string{"--data-dir", directory}, test.args...)...)
			golden.RequireEqual(t, []byte(scrub(stdout, paths)))
		})
	}
}

func TestHelp(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
	}{
		{"root", []string{"--help"}},
		{"discover", []string{"discover", "--help"}},
		{"discover_scan", []string{"discover", "scan", "--help"}},
		{"credential", []string{"credential", "--help"}},
		{"credential_import", []string{"credential", "import", "--help"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			stdout, stderr := run(t, 0, test.args...)
			if stderr != "" {
				t.Errorf("stderr %q, want empty", stderr)
			}
			golden.RequireEqual(t, []byte(stdout))
		})
	}
}

func TestQuiet(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "targets.log")
	if err := os.WriteFile(path, []byte("connected to 192.0.2.50\n"), 0600); err != nil {
		t.Fatal(err)
	}
	stdout, _ := run(t, 0, "--data-dir", filepath.Join(directory, "engagement"), "--quiet", "discover", "grep", path)
	golden.RequireEqual(t, []byte(scrub(stdout, map[string]string{directory: "<data>"})))
}
