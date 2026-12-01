package cmd

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/charmbracelet/x/exp/golden"

	"github.com/ahmmz/corsac/internal/host"
	"github.com/ahmmz/corsac/internal/render"
	"github.com/ahmmz/corsac/internal/workspace"
)

// discoverTestSeen is a fixed seen time older than the default --max-age-days
// window, so listings that show it need --max-age-days 0.
const discoverTestSeen = "2026-01-02 03:04:05"

var discoverTestAddressPattern = regexp.MustCompile(`192\.0\.2\.\d+:\d+`)

// discoverDeleteTestStore sets up a store with one host and restores the shared
// delete flags after the test.
func discoverDeleteTestStore(t *testing.T) *workspace.Store {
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
	if _, err := store.DB.Exec(`INSERT INTO hosts
		(address, proxy_scope, version, fingerprint, seen_first, seen_last)
		VALUES ('192.0.2.40:22', 'local', 'OpenSSH_9.8', 'SHA256:a', datetime('now'), datetime('now'))`); err != nil {
		t.Fatal(err)
	}

	previousStore := dataStore
	previousAll := deleteAllHosts
	previousBanner := deleteBanner
	previousScope := discoverScopeFilter
	previousDryRun := deleteDryRun
	previousYes := deleteAssumeYes
	t.Cleanup(func() {
		dataStore = previousStore
		deleteAllHosts = previousAll
		deleteBanner = previousBanner
		discoverScopeFilter = previousScope
		deleteDryRun = previousDryRun
		deleteAssumeYes = previousYes
	})
	dataStore = store
	deleteAllHosts = false
	deleteBanner = ""
	discoverScopeFilter = ""
	deleteDryRun = false
	deleteAssumeYes = false
	return store
}

func hostCount(t *testing.T, store *workspace.Store) int {
	t.Helper()
	hosts, err := store.DB.GetHosts()
	if err != nil {
		t.Fatal(err)
	}
	return len(hosts)
}

func setDiscoverTestSeen(t *testing.T, store *workspace.Store) {
	t.Helper()
	if _, err := store.DB.Exec("UPDATE hosts SET seen_first = ?, seen_last = ?", discoverTestSeen, discoverTestSeen); err != nil {
		t.Fatal(err)
	}
}

// discoverTestAddresses returns every documentation-range address in out, in
// output order and with repeats.
func discoverTestAddresses(out string) []string {
	return discoverTestAddressPattern.FindAllString(out, -1)
}

// discoverTestRemaining returns the stored hosts as sorted "address scope" pairs.
func discoverTestRemaining(t *testing.T, store *workspace.Store) []string {
	t.Helper()
	hosts, err := store.DB.GetHosts()
	if err != nil {
		t.Fatal(err)
	}
	var remaining []string
	for _, h := range hosts {
		remaining = append(remaining, h.Address+" "+h.ProxyScope)
	}
	sort.Strings(remaining)
	return remaining
}

func TestRunDiscoverListFormats(t *testing.T) {
	tests := []struct {
		name     string
		byServer bool
		search   string
		want     string
	}{
		{
			name: "json",
			want: `[
  {
    "Address": "192.0.2.40:22",
    "ProxyScope": "local",
    "Version": "SSH,test",
    "Fingerprint": "SHA256:a",
    "Hostname": "",
    "OSRelease": "",
    "SeenFirst": "2026-01-02 03:04:05",
    "SeenLast": "2026-01-02 03:04:05",
    "IsHoneypot": false,
    "DiscoverySources": ""
  }
]
`,
		},
		{
			name:     "json by server",
			byServer: true,
			want: `[
  {
    "scope": "local",
    "fingerprint": "SHA256:a",
    "hosts": [
      {
        "Address": "192.0.2.40:22",
        "ProxyScope": "local",
        "Version": "SSH,test",
        "Fingerprint": "SHA256:a",
        "Hostname": "",
        "OSRelease": "",
        "SeenFirst": "2026-01-02 03:04:05",
        "SeenLast": "2026-01-02 03:04:05",
        "IsHoneypot": false,
        "DiscoverySources": ""
      }
    ]
  }
]
`,
		},
		{name: "json no match", search: "dropbear", want: "[]\n"},
		{name: "json by server no match", byServer: true, search: "dropbear", want: "[]\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := discoverDeleteTestStore(t)
			restoreListViewOptions(t)
			// The same host in another scope must not leak through --proxy-scope.
			addDeletionTestHost(t, store, "192.0.2.40:22", "jump", "SSH,test", "SHA256:a")
			if _, err := store.DB.Exec("UPDATE hosts SET version = 'SSH,test'"); err != nil {
				t.Fatal(err)
			}
			setDiscoverTestSeen(t, store)
			listByServer, searchPattern = tt.byServer, tt.search
			discoverScopeFilter, hostMaxAgeDays = "local", 0

			var out bytes.Buffer
			command := deletionTestCommand(&out)
			addJSONFlag(command)
			if err := command.Flags().Set("json", "true"); err != nil {
				t.Fatal(err)
			}
			if err := runDiscoverList(command, nil); err != nil {
				t.Fatal(err)
			}
			if got := out.String(); got != tt.want {
				t.Errorf("output mismatch\ngot:\n%s\nwant:\n%s", got, tt.want)
			}
		})
	}
}

func TestRunDiscoverListTable(t *testing.T) {
	tests := []struct {
		name     string
		byServer bool
		maxAge   int
		scope    string
		noHosts  bool
	}{
		{name: "hosts"},
		{name: "by server", byServer: true, scope: "local"},
		{name: "default age", maxAge: 14},
		{name: "default age by server", byServer: true, maxAge: 14},
		{name: "no hosts", maxAge: 14, noHosts: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := discoverDeleteTestStore(t)
			restoreListViewOptions(t)
			addDeletionTestHost(t, store, "192.0.2.41:2222", "jump", "SSH-2.0-dropbear", "SHA256:b")
			if _, err := store.DB.Exec("UPDATE hosts SET is_honeypot = 1 WHERE address = '192.0.2.41:2222'"); err != nil {
				t.Fatal(err)
			}
			setDiscoverTestSeen(t, store)
			if tt.noHosts {
				if _, err := store.DB.Exec("DELETE FROM hosts"); err != nil {
					t.Fatal(err)
				}
			}
			listByServer, hostMaxAgeDays, discoverScopeFilter = tt.byServer, tt.maxAge, tt.scope

			var out bytes.Buffer
			if err := runDiscoverList(deletionTestCommand(&out), nil); err != nil {
				t.Fatal(err)
			}
			golden.RequireEqual(t, out.String())
		})
	}
}

func TestRunDiscoverListSelection(t *testing.T) {
	tests := []struct {
		name      string
		maxAge    int
		honeypots bool
		json      bool
		want      []string
	}{
		{name: "max age", maxAge: 1, json: true, want: []string{"192.0.2.40:22", "192.0.2.53:22"}},
		{name: "honeypots table", maxAge: 1, honeypots: true, want: []string{"192.0.2.53:22"}},
		{name: "honeypots json", maxAge: 1, honeypots: true, json: true, want: []string{"192.0.2.53:22"}},
		{name: "no max age", honeypots: true, json: true, want: []string{"192.0.2.50:22", "192.0.2.51:22", "192.0.2.52:22", "192.0.2.53:22"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// 192.0.2.40:22 was seen now. The honeypots were seen on a fixed old
			// date written in each supported layout, except the malformed
			// timestamp, which the age filter keeps.
			store := discoverDeleteTestStore(t)
			restoreListViewOptions(t)
			for _, h := range []struct{ address, seen string }{
				{"192.0.2.50:22", "2026-01-02 03:04:05"},
				{"192.0.2.51:22", "2026-01-02T03:04:05+02:00"},
				{"192.0.2.52:22", "2026-01-02T03:04:05"},
				{"192.0.2.53:22", "malformed"},
			} {
				addDeletionTestHost(t, store, h.address, "local", "OpenSSH", "key")
				if _, err := store.DB.Exec("UPDATE hosts SET seen_last = ?, is_honeypot = 1 WHERE address = ?", h.seen, h.address); err != nil {
					t.Fatal(err)
				}
			}
			hostMaxAgeDays, listHoneypots = tt.maxAge, tt.honeypots

			var out bytes.Buffer
			command := deletionTestCommand(&out)
			if tt.json {
				addJSONFlag(command)
				if err := command.Flags().Set("json", "true"); err != nil {
					t.Fatal(err)
				}
			}
			if err := runDiscoverList(command, nil); err != nil {
				t.Fatal(err)
			}
			if got := discoverTestAddresses(out.String()); !slices.Equal(got, tt.want) {
				t.Errorf("listed addresses = %v, want %v\noutput:\n%s", got, tt.want, out.String())
			}
		})
	}
}

func TestPrintHostsByKey(t *testing.T) {
	jump1 := host.Record{Address: "192.0.2.1:22", ProxyScope: "jump", Fingerprint: "shared"}
	local1 := host.Record{Address: "192.0.2.1:22", ProxyScope: "local", Fingerprint: "shared"}
	local2 := host.Record{Address: "192.0.2.2:22", ProxyScope: "local"}
	local3 := host.Record{Address: "192.0.2.3:22", ProxyScope: "local", Fingerprint: "shared"}
	local4 := host.Record{Address: "192.0.2.4:22", ProxyScope: "local"}
	// A placeholder fingerprint is a key like any other, not an unknown key.
	local5 := host.Record{Address: "192.0.2.5:22", ProxyScope: "local", Fingerprint: "UNKNOWN_192.0.2.3:22"}
	hosts := []host.Record{local3, local2, jump1, local1, local4, local5}

	t.Run("json", func(t *testing.T) {
		var out bytes.Buffer
		command := deletionTestCommand(&out)
		addJSONFlag(command)
		if err := command.Flags().Set("json", "true"); err != nil {
			t.Fatal(err)
		}
		if err := printHostsByKey(command, hosts); err != nil {
			t.Fatal(err)
		}
		var got []render.GroupedHosts
		if err := json.Unmarshal(out.Bytes(), &got); err != nil {
			t.Fatalf("decode %q: %v", out.String(), err)
		}
		want := []render.GroupedHosts{
			{Scope: "jump", Fingerprint: "shared", Hosts: []host.Record{jump1}},
			{Scope: "local", Hosts: []host.Record{local2}},
			{Scope: "local", Hosts: []host.Record{local4}},
			{Scope: "local", Fingerprint: "UNKNOWN_192.0.2.3:22", Hosts: []host.Record{local5}},
			{Scope: "local", Fingerprint: "shared", Hosts: []host.Record{local1, local3}},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("groups = %+v\nwant %+v", got, want)
		}
	})
	t.Run("json empty", func(t *testing.T) {
		var out bytes.Buffer
		command := deletionTestCommand(&out)
		addJSONFlag(command)
		if err := command.Flags().Set("json", "true"); err != nil {
			t.Fatal(err)
		}
		if err := printHostsByKey(command, nil); err != nil {
			t.Fatal(err)
		}
		if got, want := out.String(), "[]\n"; got != want {
			t.Errorf("output = %q, want %q", got, want)
		}
	})
	for _, tt := range []struct {
		name  string
		hosts []host.Record
	}{
		{name: "table", hosts: hosts},
		{name: "table empty"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			if err := printHostsByKey(deletionTestCommand(&out), tt.hosts); err != nil {
				t.Fatal(err)
			}
			golden.RequireEqual(t, out.String())
		})
	}
}

func TestDiscoveryTargets(t *testing.T) {
	emptyFile := filepath.Join(t.TempDir(), "empty.txt")
	if err := os.WriteFile(emptyFile, []byte("# no inputs\n"), 0600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name        string
		args, files []string
		fromFileSet bool
		stored      bool
		scope       string
		wantInputs  []string
		wantSaved   []string
	}{
		{name: "saved local", scope: "local", wantSaved: []string{"192.0.2.40:22", "192.0.2.40:2222", "[2001:db8::1]:2200"}},
		{name: "saved remote", scope: "jump", wantSaved: []string{"192.0.2.40:2222"}},
		{name: "unknown scope", scope: "missing"},
		{name: "positional", args: []string{"192.0.2.9"}, scope: "local", wantInputs: []string{"192.0.2.9"}},
		{name: "empty file", files: []string{emptyFile}, scope: "local"},
		{name: "empty stdin", files: []string{"-"}, scope: "local"},
		{name: "empty from-file flag", fromFileSet: true, scope: "local"},
		{
			name: "stored flag", args: []string{"192.0.2.9"}, stored: true, scope: "local",
			wantInputs: []string{"192.0.2.9"},
			wantSaved:  []string{"192.0.2.40:22", "192.0.2.40:2222", "[2001:db8::1]:2200"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := discoverDeleteTestStore(t)
			addDeletionTestHost(t, store, "192.0.2.40:2222", "local", "", "")
			addDeletionTestHost(t, store, "[2001:db8::1]:2200", "local", "", "")
			addDeletionTestHost(t, store, "192.0.2.40:2222", "jump", "", "")
			command := deletionTestCommand(io.Discard)
			command.SetIn(strings.NewReader("# no inputs\n"))
			command.Flags().StringSlice("from-file", nil, "")
			if tt.fromFileSet {
				if err := command.Flags().Set("from-file", ""); err != nil {
					t.Fatal(err)
				}
			}

			inputs, saved, err := discoveryTargets(command, tt.args, tt.files, tt.stored, tt.scope)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(inputs, tt.wantInputs) {
				t.Errorf("inputs = %q, want %q", inputs, tt.wantInputs)
			}
			var endpoints []string
			for _, target := range saved {
				endpoints = append(endpoints, target.HostPort())
				if target.ScopeID != tt.scope {
					t.Errorf("saved %s has scope %q, want %q", target.HostPort(), target.ScopeID, tt.scope)
				}
			}
			if !slices.Equal(endpoints, tt.wantSaved) {
				t.Errorf("saved endpoints = %q, want %q", endpoints, tt.wantSaved)
			}
		})
	}
}

func TestDiscoverScanArgs(t *testing.T) {
	if err := discoverScanCmd.Args(discoverScanCmd, nil); err != nil {
		t.Errorf("discover scan with no arguments: got error %v, want nil", err)
	}
}

func TestDiscoverScanStoredFlag(t *testing.T) {
	flag := discoverScanCmd.Flags().Lookup("stored")
	if flag == nil {
		t.Fatal("discover scan has no --stored flag")
	}
	if !flag.Hidden {
		t.Error("--stored is listed in help, want hidden")
	}
	const want = "saved hosts are rescanned automatically when no targets are supplied"
	if flag.Deprecated != want {
		t.Errorf("--stored deprecation = %q, want %q", flag.Deprecated, want)
	}
}

func TestDiscoverScanPortsFlag(t *testing.T) {
	flag := discoverScanCmd.Flags().Lookup("ports")
	previousPorts, previousChanged := ports, flag.Changed
	t.Cleanup(func() { ports, flag.Changed = previousPorts, previousChanged })

	if err := discoverScanCmd.Flags().Set("ports", ""); err == nil {
		t.Errorf(`--ports "": got nil error, want a parse error (ports = %v)`, ports)
	}
}

func TestRunDiscoverScanEmptyInput(t *testing.T) {
	// The saved host must not be scanned when the explicit input is empty.
	discoverDeleteTestStore(t)
	var out bytes.Buffer
	command := deletionTestCommand(&out)
	command.SetIn(strings.NewReader("# no targets\n"))
	if err := runDiscoverScan(command, nil, []string{"-"}, false); err != nil {
		t.Fatal(err)
	}
	if got, want := out.String(), ". No targets provided\n"; got != want {
		t.Errorf("output = %q, want %q", got, want)
	}
}

func TestRunDiscoverDelete(t *testing.T) {
	type fixture struct{ address, scope, version, fingerprint string }
	bannerHosts := []fixture{
		{"192.0.2.41:22", "local", "openssh_9.9", ""},
		{"192.0.2.42:22", "jump", "OpenSSH_9.8", "key"},
	}
	tests := []struct {
		name          string
		hosts         []fixture
		args          []string
		banner, scope string
		dryRun, yes   bool
		wantPreview   []string
		wantRemaining []string
	}{
		{
			name: "dry run", args: []string{"192.0.2.40:22"}, dryRun: true,
			wantPreview:   []string{"192.0.2.40:22"},
			wantRemaining: []string{"192.0.2.40:22 local"},
		},
		{
			name: "yes", args: []string{"192.0.2.40:22"}, yes: true,
			wantPreview:   []string{"192.0.2.40:22"},
			wantRemaining: []string{},
		},
		{
			name:  "bare host",
			hosts: []fixture{{"192.0.2.40:2222", "local", "OpenSSH_9.8", ""}},
			args:  []string{"192.0.2.40", "192.0.2.40:22"}, banner: "OpenSSH", yes: true,
			wantPreview:   []string{"192.0.2.40:22", "192.0.2.40:2222"},
			wantRemaining: []string{},
		},
		{
			name: "banner", hosts: bannerHosts, banner: "openssh", scope: "local", yes: true,
			wantPreview:   []string{"192.0.2.40:22", "192.0.2.41:22"},
			wantRemaining: []string{"192.0.2.42:22 jump"},
		},
		{
			name: "banner underscore", hosts: bannerHosts, banner: "OpenSSH_", scope: "local", yes: true,
			wantPreview:   []string{"192.0.2.40:22", "192.0.2.41:22"},
			wantRemaining: []string{"192.0.2.42:22 jump"},
		},
		{
			name: "banner percent", hosts: bannerHosts, banner: "%", scope: "local", yes: true,
			wantPreview:   []string{"192.0.2.40:22", "192.0.2.41:22"},
			wantRemaining: []string{"192.0.2.42:22 jump"},
		},
		{
			name: "no match", args: []string{"192.0.2.99"}, yes: true,
			wantRemaining: []string{"192.0.2.40:22 local"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := discoverDeleteTestStore(t)
			for _, h := range tt.hosts {
				addDeletionTestHost(t, store, h.address, h.scope, h.version, h.fingerprint)
			}
			deleteBanner, discoverScopeFilter = tt.banner, tt.scope
			deleteDryRun, deleteAssumeYes = tt.dryRun, tt.yes

			var out bytes.Buffer
			if err := runDiscoverDelete(deletionTestCommand(&out), tt.args); err != nil {
				t.Fatal(err)
			}
			if got := discoverTestAddresses(out.String()); !slices.Equal(got, tt.wantPreview) {
				t.Errorf("previewed addresses = %v, want %v\noutput:\n%s", got, tt.wantPreview, out.String())
			}
			if got := discoverTestRemaining(t, store); !slices.Equal(got, tt.wantRemaining) {
				t.Errorf("remaining hosts = %q, want %q", got, tt.wantRemaining)
			}
		})
	}
}

func TestRunDiscoverDeleteOutput(t *testing.T) {
	tests := []struct {
		name        string
		args        []string
		dryRun, yes bool
	}{
		{name: "dry run", args: []string{"192.0.2.40"}, dryRun: true},
		{name: "yes", args: []string{"192.0.2.40"}, yes: true},
		{name: "no match", args: []string{"192.0.2.99"}, yes: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := discoverDeleteTestStore(t)
			addDeletionTestHost(t, store, "192.0.2.40:2222", "local", "", "")
			if _, err := store.DB.Exec("UPDATE hosts SET hostname = 'web01', os_release = 'Debian 12' WHERE address = '192.0.2.40:22'"); err != nil {
				t.Fatal(err)
			}
			setDiscoverTestSeen(t, store)
			deleteDryRun, deleteAssumeYes = tt.dryRun, tt.yes

			var out bytes.Buffer
			if err := runDiscoverDelete(deletionTestCommand(&out), tt.args); err != nil {
				t.Fatal(err)
			}
			golden.RequireEqual(t, out.String())
		})
	}
}

func TestRunDiscoverDeleteErrors(t *testing.T) {
	tests := []struct {
		name      string
		jumpTwin  bool
		args      []string
		yes       bool
		wantErr   string
		wantHelp  string
		wantUsage bool
	}{
		{
			name:      "no selection",
			wantErr:   "no hosts selected",
			wantHelp:  "Name the hosts to delete, or pass --banner or --all",
			wantUsage: true,
		},
		{
			name:     "unattended",
			args:     []string{"192.0.2.40:22"},
			wantErr:  "deletion requires confirmation from an interactive terminal",
			wantHelp: "Pass --yes to skip confirmation, or --dry-run to preview",
		},
		{
			name:     "ambiguous scope",
			jumpTwin: true,
			args:     []string{"192.0.2.40"},
			yes:      true,
			wantErr:  "host 192.0.2.40 exists in multiple scopes: jump, local",
			wantHelp: "Choose a scope with --proxy-scope",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := discoverDeleteTestStore(t)
			if tt.jumpTwin {
				addDeletionTestHost(t, store, "192.0.2.40:22", "jump", "OpenSSH", "key")
			}
			want := discoverTestRemaining(t, store)
			deleteAssumeYes = tt.yes

			err := runDiscoverDelete(deletionTestCommand(io.Discard), tt.args)
			if err == nil || err.Error() != tt.wantErr {
				t.Fatalf("error = %v, want %q", err, tt.wantErr)
			}
			if got := recoveryHelp(err); got != tt.wantHelp {
				t.Errorf("help = %q, want %q", got, tt.wantHelp)
			}
			if got := ExitCode(err) == 2; got != tt.wantUsage {
				t.Errorf("usage error = %t, want %t", got, tt.wantUsage)
			}
			if got := discoverTestRemaining(t, store); !slices.Equal(got, want) {
				t.Errorf("rejected deletion changed hosts: got %q, want %q", got, want)
			}
		})
	}
}

func TestRunDiscoverDeleteKeepsHostsAddedAfterPreview(t *testing.T) {
	for _, all := range []bool{false, true} {
		name := "banner"
		if all {
			name = "all"
		}
		t.Run(name, func(t *testing.T) {
			store := discoverDeleteTestStore(t)
			deleteAssumeYes = true
			if all {
				deleteAllHosts = true
			} else {
				deleteBanner = "OpenSSH"
			}
			// The writer inserts a matching host while the preview is printed.
			output := &deletionPreviewWriter{once: func() {
				addDeletionTestHost(t, store, "192.0.2.41:22", "local", "OpenSSH_9.9", "key")
			}}
			if err := runDiscoverDelete(deletionTestCommand(output), nil); err != nil {
				t.Fatal(err)
			}
			want := []string{"192.0.2.41:22 local"}
			if got := discoverTestRemaining(t, store); !slices.Equal(got, want) {
				t.Errorf("remaining hosts = %q, want %q", got, want)
			}
		})
	}
}
