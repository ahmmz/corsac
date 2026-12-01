package cmd

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/charmbracelet/x/exp/golden"

	"github.com/ahmmz/corsac/internal/host"
	"github.com/ahmmz/corsac/internal/workspace"
)

const (
	reportTestSecret = "report-fixture-secret"
	fixtureTime      = "2026-01-02 03:04:05"
)

// useReportTestStore stores one local host with one successful password login
// and selects the local scope.
func useReportTestStore(t *testing.T, includeSecrets bool) {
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
		(address, proxy_scope, version, seen_first, seen_last)
		VALUES ('192.0.2.10:22', 'local', 'SSH-2.0-test', ?, ?)`, fixtureTime, fixtureTime); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB.Exec(`INSERT INTO host_creds
		(address, proxy_scope, user, secret, cred_type, last_tested, result)
		VALUES ('192.0.2.10:22', 'local', 'root', ?, 'password', ?, 'exec')`, reportTestSecret, fixtureTime); err != nil {
		t.Fatal(err)
	}
	useTestStore(t, store)
	previousScope, previousInclude := scopeFilter, reportIncludeSecrets
	t.Cleanup(func() { scopeFilter, reportIncludeSecrets = previousScope, previousInclude })
	scopeFilter, reportIncludeSecrets = "local", includeSecrets
}

func TestReportJSON(t *testing.T) {
	type validCredential struct{ Address, User, Secret string }
	type reportJSON struct {
		ValidCredentials               []validCredential `json:"valid_credentials"`
		ValidCredentialCount           int               `json:"valid_credential_count"`
		HostsWithValidCredentialsCount int               `json:"hosts_with_valid_credentials_count"`
	}
	for _, test := range []struct {
		name           string
		includeSecrets bool
		wantSecret     string
	}{
		{name: "redacted", wantSecret: "[REDACTED]"},
		{name: "include secrets", includeSecrets: true, wantSecret: reportTestSecret},
	} {
		t.Run(test.name, func(t *testing.T) {
			useReportTestStore(t, test.includeSecrets)
			var output bytes.Buffer

			if err := runReportJSON(deletionTestCommand(&output)); err != nil {
				t.Fatal(err)
			}
			var got reportJSON
			if err := json.Unmarshal(output.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			want := reportJSON{
				ValidCredentials:               []validCredential{{Address: "192.0.2.10:22", User: "root", Secret: test.wantSecret}},
				ValidCredentialCount:           1,
				HostsWithValidCredentialsCount: 1,
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("report = %+v, want %+v", got, want)
			}
			if !test.includeSecrets && strings.Contains(output.String(), reportTestSecret) {
				t.Errorf("output contains secret %q:\n%s", reportTestSecret, output.String())
			}
		})
	}
}

func TestReportTable(t *testing.T) {
	for _, test := range []struct {
		name   string
		logins bool
	}{
		{name: "empty"},
		{name: "filtered", logins: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			restoreListViewOptions(t)
			store := discoverDeleteTestStore(t)
			scopeFilter = "missing-scope"
			if test.logins {
				if _, err := store.DB.Exec(`INSERT INTO host_creds (address,proxy_scope,user,secret,cred_type,result,last_tested)
				VALUES ('192.0.2.40:22','local','root','report-secret','password','exec',datetime('now'))`); err != nil {
					t.Fatal(err)
				}
			}
			var output bytes.Buffer

			if err := runReportTable(quietListCommand(&output, io.Discard)); err != nil {
				t.Fatal(err)
			}
			golden.RequireEqual(t, output.String())
		})
	}
}

func TestReportTableError(t *testing.T) {
	restoreListViewOptions(t)
	store := discoverDeleteTestStore(t)
	scopeFilter = "local"
	if _, err := store.DB.Exec(`INSERT INTO host_creds (address,proxy_scope,user,secret,cred_type,result,last_tested)
	VALUES ('192.0.2.40:22','local','root','test','password','exec',datetime('now'))`); err != nil {
		t.Fatal(err)
	}
	// The access projection reads explicit columns. The inventory also decodes this nullable metadata.
	if _, err := store.DB.Exec("UPDATE hosts SET is_honeypot=NULL WHERE address='192.0.2.40:22'"); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer

	err := runReportTable(quietListCommand(&output, io.Discard))
	if want := "could not generate report: "; !strings.HasPrefix(errorMessage(err), want) {
		t.Errorf("runReportTable() error = %q, want prefix %q", errorMessage(err), want)
	}
	if output.Len() != 0 {
		t.Errorf("output = %q, want empty", output.String())
	}
}

// useHostKeyTestStore stores two local hosts that share an SSH host key and a
// successful login on one of them.
func useHostKeyTestStore(t *testing.T) {
	t.Helper()
	restoreListViewOptions(t)
	store := discoverDeleteTestStore(t)
	addDeletionTestHost(t, store, "192.0.2.41:22", "local", "OpenSSH", "SHA256:a")
	if _, err := store.DB.Exec(`UPDATE hosts SET seen_first = ?, seen_last = ?`, fixtureTime, fixtureTime); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB.Exec(`INSERT INTO host_creds (address,proxy_scope,user,secret,cred_type,result,last_tested)
		VALUES ('192.0.2.40:22','local','root',?,'password','exec',datetime('now'))`, reportTestSecret); err != nil {
		t.Fatal(err)
	}
}

func TestReportHostKeys(t *testing.T) {
	for _, test := range []struct {
		name  string
		scope string
	}{
		{name: "filtered", scope: "missing-scope"},
		{name: "shared", scope: "local"},
	} {
		t.Run(test.name, func(t *testing.T) {
			useHostKeyTestStore(t)
			scopeFilter = test.scope
			var output bytes.Buffer

			if err := runSharedHostKeys(quietListCommand(&output, io.Discard)); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(output.String(), reportTestSecret) {
				t.Errorf("output contains secret %q:\n%s", reportTestSecret, output.String())
			}
			golden.RequireEqual(t, output.String())
		})
	}
}

func TestReportHostKeysJSON(t *testing.T) {
	member := func(address, version string) host.Record {
		return host.Record{Address: address, ProxyScope: "local", Version: version, Fingerprint: "SHA256:a", SeenFirst: fixtureTime, SeenLast: fixtureTime}
	}
	want := map[string][]host.Record{"SHA256:a": {member("192.0.2.40:22", "OpenSSH_9.8"), member("192.0.2.41:22", "OpenSSH")}}
	useHostKeyTestStore(t)
	scopeFilter = "local"
	var output bytes.Buffer
	command := quietListCommand(&output, io.Discard)
	addJSONFlag(command)
	if err := command.Flags().Set("json", "true"); err != nil {
		t.Fatal(err)
	}

	if err := runSharedHostKeys(command); err != nil {
		t.Fatal(err)
	}
	var got map[string][]host.Record
	if err := json.Unmarshal(output.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("shared host keys = %+v, want %+v", got, want)
	}
}
