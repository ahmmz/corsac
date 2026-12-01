package report

import (
	"math"
	"reflect"
	"testing"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/host"
	"github.com/ahmmz/corsac/internal/store/storetest"
	"github.com/ahmmz/corsac/internal/target"
	"github.com/ahmmz/corsac/internal/workspace"
)

func TestReportCredentialCoverageRate(t *testing.T) {
	local := host.Record{Address: "192.0.2.1:22", ProxyScope: "local"}
	jump := host.Record{Address: "192.0.2.1:22", ProxyScope: "jump"}
	other := host.Record{Address: "192.0.2.2:22", ProxyScope: "local"}
	for _, test := range []struct {
		name       string
		discovered []host.Record
		access     []credential.Access
		covered    int
		want       float64
	}{
		{name: "empty"},
		{name: "no discovered hosts", access: []credential.Access{{Address: local.Address, ProxyScope: local.ProxyScope}}},
		{name: "no valid access", discovered: []host.Record{local, jump}},
		{name: "multiple accounts count once", discovered: []host.Record{local, jump}, access: []credential.Access{{Address: local.Address, ProxyScope: local.ProxyScope, User: "one"}, {Address: local.Address, ProxyScope: local.ProxyScope, User: "two"}}, covered: 1, want: 50},
		{name: "same address in two scopes", discovered: []host.Record{local, jump}, access: []credential.Access{{Address: local.Address, ProxyScope: local.ProxyScope}, {Address: jump.Address, ProxyScope: jump.ProxyScope}}, covered: 2, want: 100},
		{name: "undiscovered access cannot inflate coverage", discovered: []host.Record{local}, access: []credential.Access{{Address: local.Address, ProxyScope: local.ProxyScope}, {Address: jump.Address, ProxyScope: jump.ProxyScope}, {Address: other.Address, ProxyScope: other.ProxyScope}}, covered: 1, want: 100},
	} {
		t.Run(test.name, func(t *testing.T) {
			report := Report{DiscoveredHosts: test.discovered, DiscoveredHostCount: len(test.discovered), ValidCredentials: test.access, ValidCredentialCount: len(test.access)}
			if got := report.DiscoveredHostsWithValidCredentialsCount(); got != test.covered {
				t.Fatalf("covered=%d,want%d", got, test.covered)
			}
			if got := report.CredentialCoverageRate(); got != test.want {
				t.Fatalf("coverage=%v,want%v", got, test.want)
			}
		})
	}
}

func TestSharedHostKeysDoesNotCrossProxyScopes(t *testing.T) {
	database := storetest.OpenDB(t)
	for _, host := range []host.Scan{
		{Address: "192.0.2.1:22", ProxyScope: "scope-a", Fingerprint: "shared-key"},
		{Address: "192.0.2.1:22", ProxyScope: "scope-b", Fingerprint: "shared-key"},
	} {
		if err := database.AddOrUpdateHost(host); err != nil {
			t.Fatal(err)
		}
	}
	reports := New(&workspace.Store{DB: database})

	sharedKeys, err := reports.SharedHostKeys("")
	if err != nil {
		t.Fatal(err)
	}
	if len(sharedKeys) != 0 {
		t.Fatalf("cross-scope targets reported as shared host keys: %+v", sharedKeys)
	}

	if err := database.AddOrUpdateHost(host.Scan{
		Address: "192.0.2.2:22", ProxyScope: "scope-a", Fingerprint: "shared-key",
	}); err != nil {
		t.Fatal(err)
	}
	sharedKeys, err = reports.SharedHostKeys("")
	if err != nil {
		t.Fatal(err)
	}
	hosts := sharedKeys["scope=scope-a fingerprint=shared-key"]
	if len(sharedKeys) != 1 || len(hosts) != 2 {
		t.Fatalf("unexpected shared host-key groups: %+v", sharedKeys)
	}

	scoped, err := reports.SharedHostKeys("scope-a")
	if err != nil {
		t.Fatal(err)
	}
	if len(scoped["shared-key"]) != 2 {
		t.Fatalf("unexpected scoped shared host-key group: %+v", scoped)
	}
}

func TestHostKeyEvidenceIncludesUnscannedHostsAndRespectsScope(t *testing.T) {
	database := storetest.OpenDB(t)
	service := New(&workspace.Store{DB: database})
	if got, err := service.HostKeyEvidence(""); err != nil || got != (HostKeyEvidence{}) {
		t.Fatalf("empty evidence=%+v err=%v", got, err)
	}
	for _, record := range []host.Scan{
		{Address: "192.0.2.1:22", ProxyScope: "local", Fingerprint: "same-key"},
		{Address: "192.0.2.1:22", ProxyScope: "jump", Fingerprint: "same-key"},
		{Address: "192.0.2.2:22", ProxyScope: "local"},
		{Address: "192.0.2.2:2222", ProxyScope: "local", Fingerprint: " \t "},
		{Address: "192.0.2.3:22", ProxyScope: "jump", IsHoneypot: true},
	} {
		if err := database.AddOrUpdateHost(record); err != nil {
			t.Fatal(err)
		}
	}
	for _, test := range []struct {
		scope string
		want  HostKeyEvidence
	}{
		{"", HostKeyEvidence{StoredHosts: 5, Hosts: 5, HostsWithKeys: 2}},
		{"local", HostKeyEvidence{StoredHosts: 5, Hosts: 3, HostsWithKeys: 1}},
		{"jump", HostKeyEvidence{StoredHosts: 5, Hosts: 2, HostsWithKeys: 1}},
		{"missing", HostKeyEvidence{StoredHosts: 5}},
	} {
		got, err := service.HostKeyEvidence(test.scope)
		if err != nil || got != test.want {
			t.Fatalf("scope %q evidence=%+v want=%+v err=%v", test.scope, got, test.want, err)
		}
	}
	groups, err := service.SharedHostKeys("")
	if err != nil || len(groups) != 0 {
		t.Fatalf("unknown keys or cross-scope keys became shared: %v err=%v", groups, err)
	}
}

func TestHostKeyEvidenceReturnsStoreFailure(t *testing.T) {
	database := storetest.OpenDB(t)
	if _, err := database.Exec("DROP TABLE hosts"); err != nil {
		t.Fatal(err)
	}
	if _, err := New(&workspace.Store{DB: database}).HostKeyEvidence("local"); err == nil {
		t.Fatal("missing host table was treated as empty evidence")
	}
}

func TestReportCountsHostsWithValidCredentialsOnce(t *testing.T) {
	database := storetest.OpenDB(t)
	host := host.Scan{Address: "192.0.2.10:22", ProxyScope: target.LocalScopeID, Fingerprint: "host-key"}
	if err := database.AddOrUpdateHost(host); err != nil {
		t.Fatal(err)
	}
	for _, entry := range []credential.Entry{
		{User: "root", Secret: "root-secret", CredType: "password"},
		{User: "operator", Secret: "operator-secret", CredType: "password"},
	} {
		if err := database.UpdateAttemptResult(storetest.AcceptedAttempt(
			host.Address, host.ProxyScope, entry, "exec", credential.Privilege{},
		)); err != nil {
			t.Fatal(err)
		}
	}

	report, err := New(&workspace.Store{DB: database}).GetReport("")
	if err != nil {
		t.Fatal(err)
	}
	if report.ValidCredentialCount != 2 || report.HostsWithValidCredentialsCount != 1 || report.DiscoveredHostCount != 1 {
		t.Fatalf("unexpected report counts: %+v", report)
	}
}

func TestSharedHostKeysIgnoreUnknownKeysAndSortDistinctEndpoints(t *testing.T) {
	database := storetest.OpenDB(t)
	scans := []host.Scan{
		{Address: "192.0.2.3:22", ProxyScope: "local", Fingerprint: "shared-key"},
		{Address: "192.0.2.1:22", ProxyScope: "local", Fingerprint: "shared-key"},
		{Address: "192.0.2.1:2222", ProxyScope: "local", Fingerprint: "shared-key"},
		{Address: "192.0.2.4:22", ProxyScope: "local", IsHoneypot: true},
		{Address: "192.0.2.5:22", ProxyScope: "local", IsHoneypot: true},
		{Address: "192.0.2.6:22", ProxyScope: "local", Fingerprint: "   "},
		{Address: "192.0.2.7:22", ProxyScope: "local", Fingerprint: "   "},
		{Address: "192.0.2.1:22", ProxyScope: "jump", Fingerprint: "shared-key"},
		{Address: "192.0.2.2:22", ProxyScope: "jump", Fingerprint: "shared-key"},
	}
	for _, scan := range scans {
		if err := database.AddOrUpdateHost(scan); err != nil {
			t.Fatal(err)
		}
	}
	service := New(&workspace.Store{DB: database})
	groups, err := service.SharedHostKeys("")
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 2 {
		t.Fatalf("groups=%v", groups)
	}
	wantLocal := []string{"192.0.2.1:22", "192.0.2.1:2222", "192.0.2.3:22"}
	var addresses []string
	for _, record := range groups["scope=local fingerprint=shared-key"] {
		addresses = append(addresses, record.Address)
	}
	if !reflect.DeepEqual(addresses, wantLocal) {
		t.Fatalf("members=%v,want%v", addresses, wantLocal)
	}
	projection, err := service.GetReport("")
	if err != nil {
		t.Fatal(err)
	}
	if projection.SharedHostKeyCount != 2 || !reflect.DeepEqual(projection.SharedHostKeys, groups) {
		t.Fatalf("projection disagrees with shared groups: %v", projection.SharedHostKeys)
	}
	scoped, err := service.SharedHostKeys("jump")
	if err != nil || len(scoped) != 1 || len(scoped["shared-key"]) != 2 {
		t.Fatalf("scoped=%v,error=%v", scoped, err)
	}
	duplicated := append([]host.Record(nil), groups["scope=local fingerprint=shared-key"]...)
	duplicated = append(duplicated, duplicated[0])
	if got := sharedHostKeys(duplicated, "local"); len(got["shared-key"]) != 3 {
		t.Fatalf("duplicate endpoint counted twice: %v", got)
	}
	if got := sharedHostKeys([]host.Record{duplicated[0], duplicated[0]}, "local"); len(got) != 0 {
		t.Fatalf("one repeated endpoint reported as shared: %v", got)
	}
}

func TestReportScopedCountsAndCoverageUseEligiblePopulation(t *testing.T) {
	database := storetest.OpenDB(t)
	for _, scan := range []host.Scan{
		{Address: "192.0.2.1:22", ProxyScope: "local", Fingerprint: "local-key"},
		{Address: "192.0.2.1:22", ProxyScope: "jump", Fingerprint: "jump-key"},
		{Address: "192.0.2.2:22", ProxyScope: "local", Fingerprint: "other-key"},
		{Address: "192.0.2.3:22", ProxyScope: "local"},
		{Address: "192.0.2.4:22", ProxyScope: "local", IsHoneypot: true},
	} {
		if err := database.AddOrUpdateHost(scan); err != nil {
			t.Fatal(err)
		}
	}
	for _, record := range []struct{ address, scope, user, result string }{
		{"192.0.2.1:22", "local", "one", "exec"},
		{"192.0.2.1:22", "local", "two", "auth"},
		{"192.0.2.1:22", "jump", "one", "tunnel"},
		{"192.0.2.3:22", "local", "one", "auth"},
	} {
		if _, err := database.Exec(`INSERT INTO host_creds (address,proxy_scope,user,secret,cred_type,last_tested,result)
   VALUES (?,?,?,'test','password',datetime('now'),?)`, record.address, record.scope, record.user, record.result); err != nil {
			t.Fatal(err)
		}
	}
	service := New(&workspace.Store{DB: database})
	for _, test := range []struct {
		scope                              string
		discovered, logins, hosts, covered int
		rate                               float64
	}{
		{"", 4, 4, 3, 2, 50},
		{"local", 3, 3, 2, 1, 100.0 / 3},
		{"jump", 1, 1, 1, 1, 100},
		{"missing", 0, 0, 0, 0, 0},
	} {
		t.Run(test.scope, func(t *testing.T) {
			report, err := service.GetReport(test.scope)
			if err != nil {
				t.Fatal(err)
			}
			if report.DiscoveredHostCount != test.discovered || report.ValidCredentialCount != test.logins || report.HostsWithValidCredentialsCount != test.hosts || report.DiscoveredHostsWithValidCredentialsCount() != test.covered {
				t.Fatalf("scope=%q: discovered=%d,logins=%d,hosts=%d,covered=%d", test.scope, report.DiscoveredHostCount, report.ValidCredentialCount, report.HostsWithValidCredentialsCount, report.DiscoveredHostsWithValidCredentialsCount())
			}
			if rate := report.CredentialCoverageRate(); math.Abs(rate-test.rate) > 0.000001 {
				t.Fatalf("coverage=%v,want%v", rate, test.rate)
			}
		})
	}
}
