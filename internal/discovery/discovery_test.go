package discovery

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/host"
	"github.com/ahmmz/corsac/internal/remote"
	"github.com/ahmmz/corsac/internal/report"
	"github.com/ahmmz/corsac/internal/store/storetest"
	"github.com/ahmmz/corsac/internal/target"
	"github.com/ahmmz/corsac/internal/workspace"
)

func TestOptionsDefaultsTargetLimit(t *testing.T) {
	var cfg Options
	cfg.ApplyDefaults()
	if cfg.MaxTargets != target.DefaultMaxEnumeratedHosts {
		t.Fatalf("unexpected default target limit: got %d, want %d", cfg.MaxTargets, target.DefaultMaxEnumeratedHosts)
	}
}

func TestStreamDiscoveryTargetsRejectsTargetOverflow(t *testing.T) {
	cfg := Options{
		Context:    context.Background(),
		Include:    []string{"2001:db8::/32"},
		Ports:      []int{22},
		MaxTargets: 10,
	}
	targets, expansionErrors := streamDiscoveryTargets(cfg)
	for range targets {
	}
	if err := <-expansionErrors; !errors.Is(err, target.ErrLimitExceeded) {
		t.Fatalf("expected target-limit error, got %v", err)
	}
}

func TestStreamDiscoveryTargetsClosesOutputOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cfg := Options{
		Context:    ctx,
		Include:    []string{"192.0.2.1"},
		Ports:      []int{22},
		MaxTargets: 1,
		MaxRate:    10,
	}
	targets, expansionErrors := streamDiscoveryTargets(cfg)
	cancel()

	select {
	case _, ok := <-targets:
		if ok {
			t.Fatal("received a target after cancelling rate-limited expansion")
		}
	case <-time.After(time.Second):
		t.Fatal("target channel did not close after cancellation")
	}
	if err := <-expansionErrors; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation error, got %v", err)
	}
}

// TestRediscoveryWithChangedHostKeyRecordsChangeAndResetsCredentials drives the
// stateful pinning-plus-reset path end to end at the logic level, without a live
// server. It stores a host with one fingerprint and a valid credential, then
// runs the discovery store update with a different fingerprint for the same
// address. It asserts the change is recorded in host_changes, the stored
// fingerprint is updated, and the host's credentials are reset.
func TestRediscoveryWithChangedHostKeyRecordsChangeAndResetsCredentials(t *testing.T) {
	database := storetest.OpenDB(t)
	const (
		address = "192.0.2.10:22"
		scope   = target.LocalScopeID
		keyA    = "SHA256:oldkeyAAA"
		keyB    = "SHA256:newkeyBBB"
	)

	// Store the host with key A and mark one credential valid on it
	if err := database.AddOrUpdateHost(host.Scan{Address: address, ProxyScope: scope, Version: "SSH-2.0-OpenSSH_9.6", Fingerprint: keyA}); err != nil {
		t.Fatal(err)
	}
	cred := credential.Entry{User: "root", Secret: "secret", CredType: "password"}
	if _, err := database.AddCredential(cred); err != nil {
		t.Fatal(err)
	}
	if _, err := database.InitHostCredentials(false, scope, nil); err != nil {
		t.Fatal(err)
	}
	if err := database.UpdateAttemptResult(storetest.AcceptedAttempt(address, scope, cred, "exec", credential.Privilege{})); err != nil {
		t.Fatal(err)
	}

	reports := report.New(&workspace.Store{DB: database})
	valid, err := reports.GetValidCredentials(scope)
	if err != nil {
		t.Fatal(err)
	}
	if len(valid) != 1 {
		t.Fatalf("expected 1 valid credential before the key change, got %d", len(valid))
	}

	// Re-discover the same address, now presenting key B.
	known, err := database.GetKnownHosts()
	if err != nil {
		t.Fatal(err)
	}
	update := newDiscoveryStoreUpdate(Options{ProxyScope: scope}, known)
	target, err := target.New("192.0.2.10", 22, scope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := update.persistScan(database, remote.ScanResult{
		Target:      target,
		Status:      remote.ScanSSH,
		Banner:      "SSH-2.0-OpenSSH_9.6",
		Fingerprint: keyB,
	}); err != nil {
		t.Fatal(err)
	}

	// The change must be recorded in the audit log
	var changeCount int
	if err := database.Get(&changeCount,
		"SELECT COUNT(*) FROM host_changes WHERE address=? AND proxy_scope=? AND type='fingerprint'",
		address, scope); err != nil {
		t.Fatal(err)
	}
	if changeCount != 1 {
		t.Fatalf("expected 1 recorded fingerprint change, got %d", changeCount)
	}

	// The stored fingerprint must be the new key
	var stored string
	if err := database.Get(&stored,
		"SELECT fingerprint FROM hosts WHERE address=? AND proxy_scope=?", address, scope); err != nil {
		t.Fatal(err)
	}
	if stored != keyB {
		t.Fatalf("stored fingerprint = %q, want %q", stored, keyB)
	}

	// The valid credential must be reset by the key change
	valid, err = reports.GetValidCredentials(scope)
	if err != nil {
		t.Fatal(err)
	}
	if len(valid) != 0 {
		t.Fatalf("credentials survived a host-key change: got %d valid", len(valid))
	}
}

func collectDiscoveryTargets(cfg Options) ([]string, error) {
	cfg.ApplyDefaults()
	targets, failures := streamDiscoveryTargets(cfg)
	var endpoints []string
	for target := range targets {
		endpoints = append(endpoints, target.HostPort())
	}
	return endpoints, <-failures
}

func TestSavedDiscoveryPreservesPortsExcludesAndDeduplicates(t *testing.T) {
	saved := []target.Endpoint{
		{Address: "192.0.2.1", Port: 2222, ScopeID: "local"},
		{Address: "192.0.2.1", Port: 22, ScopeID: "local"},
		{Address: "192.0.2.1", Port: 22, ScopeID: "local"},
		{Address: "2001:db8::1", Port: 2200, ScopeID: "local"},
		{Address: "192.0.2.2", Port: 23, ScopeID: "local"},
	}
	cfg := Options{SavedTargets: saved, Ports: []int{22}, Exclude: []string{"192.0.2.2"}, MaxTargets: 2}
	endpoints, err := collectDiscoveryTargets(cfg)
	if err != nil || !reflect.DeepEqual(endpoints, []string{"192.0.2.1:2222", "192.0.2.1:22", "[2001:db8::1]:2200"}) {
		t.Fatalf("preserved endpoints = %v, %v", endpoints, err)
	}
	cfg.SavedTargetPorts = []int{22, 2022, 22}
	endpoints, err = collectDiscoveryTargets(cfg)
	if err != nil || !reflect.DeepEqual(endpoints, []string{"192.0.2.1:22", "192.0.2.1:2022", "[2001:db8::1]:22", "[2001:db8::1]:2022"}) {
		t.Fatalf("overridden endpoints = %v, %v", endpoints, err)
	}
	cfg.Include = []string{"192.0.2.1"}
	endpoints, err = collectDiscoveryTargets(cfg)
	if err != nil || !reflect.DeepEqual(endpoints, []string{"192.0.2.1:22", "192.0.2.1:2022", "[2001:db8::1]:22", "[2001:db8::1]:2022"}) {
		t.Fatalf("merged endpoints = %v, %v", endpoints, err)
	}
	cfg.Exclude = []string{"192.0.2.0/24"}
	endpoints, err = collectDiscoveryTargets(cfg)
	if err != nil || !reflect.DeepEqual(endpoints, []string{"[2001:db8::1]:22", "[2001:db8::1]:2022"}) {
		t.Fatalf("CIDR exclusion = %v, %v", endpoints, err)
	}
}

func TestSavedDiscoveryLimitsAcrossSourcesAndPorts(t *testing.T) {
	saved := []target.Endpoint{{Address: "192.0.2.1", Port: 2222, ScopeID: "local"}, {Address: "192.0.2.2", Port: 22, ScopeID: "local"}}
	for _, cfg := range []Options{
		{SavedTargets: saved, Ports: []int{22}, MaxTargets: 1},
		{Include: []string{"192.0.2.3"}, SavedTargets: saved[:1], Ports: []int{22}, MaxTargets: 1},
	} {
		if _, err := collectDiscoveryTargets(cfg); !errors.Is(err, target.ErrLimitExceeded) {
			t.Fatalf("missing combined host limit: %v", err)
		}
	}
	endpoints, err := collectDiscoveryTargets(Options{SavedTargets: saved[:1], SavedTargetPorts: []int{22, 2222, 2200}, Ports: []int{22}, MaxTargets: 1})
	if err != nil || len(endpoints) != 3 {
		t.Fatalf("ports counted as hosts: %v, %v", endpoints, err)
	}
}

func TestSavedDiscoveryValidatesScopePortAndCancellation(t *testing.T) {
	for _, saved := range []target.Endpoint{
		{Address: "192.0.2.1", Port: 22, ScopeID: "jump"},
		{Address: "192.0.2.1:22", Port: 22, ScopeID: "local"},
		{Address: "192.0.2.1", ScopeID: "local"},
	} {
		if _, err := collectDiscoveryTargets(Options{SavedTargets: []target.Endpoint{saved}, Ports: []int{22}}); err == nil {
			t.Fatalf("accepted %+v", saved)
		}
	}
	saved := []target.Endpoint{{Address: "192.0.2.1", Port: 22, ScopeID: "local"}}
	if _, err := collectDiscoveryTargets(Options{SavedTargets: saved, SavedTargetPorts: []int{65536}, Ports: []int{22}}); err == nil {
		t.Fatal("accepted invalid override")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cfg := Options{Context: ctx, SavedTargets: saved, Ports: []int{22}, MaxRate: 1}
	cfg.ApplyDefaults()
	targets, failures := streamDiscoveryTargets(cfg)
	cancel()
	for range targets {
		t.Fatal("emitted saved target after cancellation")
	}
	if err := <-failures; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel = %v", err)
	}
}

func TestFilterDiscoveredHostsCutoffAndTimestampContracts(t *testing.T) {
	cutoff := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	hosts := []host.Record{
		{Address: "equal", SeenLast: cutoff.Format("2006-01-02 15:04:05"), IsHoneypot: true},
		{Address: "rfc", SeenLast: cutoff.Add(-time.Second).Format(time.RFC3339)},
		{Address: "iso", SeenLast: cutoff.Add(-time.Second).Format("2006-01-02T15:04:05")},
		{Address: "malformed", SeenLast: "bad", IsHoneypot: true},
		{Address: "zero timestamp", SeenLast: "0001-01-01T00:00:00Z"},
		{Address: "future", SeenLast: cutoff.Add(time.Second).Format(time.RFC3339)},
	}
	filtered := FilterHosts(hosts, cutoff, false)
	if len(filtered) != 3 || filtered[0].Address != "equal" || filtered[1].Address != "malformed" || filtered[2].Address != "future" {
		t.Fatalf("filtered = %+v", filtered)
	}
	if filtered := FilterHosts(hosts, time.Time{}, false); len(filtered) != len(hosts) {
		t.Fatal("zero cutoff filtered hosts")
	}
	if filtered := FilterHosts(hosts, cutoff, true); len(filtered) != 2 || filtered[1].Address != "malformed" {
		t.Fatalf("honeypots = %+v", filtered)
	}
}

func TestGroupHostsByKeyPreservesScopeFallbackAndMemberOrder(t *testing.T) {
	hosts := []host.Record{
		{Address: "b:22", ProxyScope: "local", Fingerprint: "shared"},
		{Address: "a:22", ProxyScope: "local", Fingerprint: "shared"},
		{Address: "a:22", ProxyScope: "jump", Fingerprint: "shared"},
		{Address: "d:22", ProxyScope: "local"},
		{Address: "c:22", ProxyScope: "local"},
	}
	groups := GroupHostsByKey(hosts)
	if len(groups) != 4 || groups[0].Scope != "jump" || groups[1].Hosts[0].Address != "c:22" || groups[2].Hosts[0].Address != "d:22" || groups[3].Hosts[0].Address != "a:22" || len(groups[3].Hosts) != 2 {
		t.Fatalf("groups = %+v", groups)
	}
	if hosts[0].Address != "b:22" {
		t.Fatal("grouping mutated input")
	}
	if groups := GroupHostsByKey(nil); groups == nil || len(groups) != 0 {
		t.Fatalf("empty groups = %v", groups)
	}
}

func TestSavedDiscoveryNeedsNoPatternPorts(t *testing.T) {
	saved := []target.Endpoint{{Address: "192.0.2.1", Port: 2222, ScopeID: "local"}}
	endpoints, err := collectDiscoveryTargets(Options{SavedTargets: saved})
	if err != nil || !reflect.DeepEqual(endpoints, []string{"192.0.2.1:2222"}) {
		t.Fatalf("saved-only targets = %v, %v", endpoints, err)
	}
	if _, err := collectDiscoveryTargets(Options{SavedTargets: saved, SavedTargetPorts: []int{}}); err == nil {
		t.Fatal("explicit empty port override accepted")
	}
}

func TestGetDiscoveryTargetsAcceptsNullUnscannedMetadata(t *testing.T) {
	db := storetest.OpenDB(t)
	if _, err := db.Exec("INSERT INTO hosts (address, proxy_scope) VALUES ('192.0.2.1:2222', 'local')"); err != nil {
		t.Fatal(err)
	}
	targets, err := db.GetDiscoveryTargets("local")
	want := []target.Endpoint{{Address: "192.0.2.1", Port: 2222, ScopeID: "local"}}
	if err != nil || !reflect.DeepEqual(targets, want) {
		t.Fatalf("unscanned targets = %v, %v", targets, err)
	}
	scans := make(chan remote.ScanResult)
	close(scans)
	service := New(&workspace.Store{DB: db})
	summary, err := service.updateStoreFromDiscovery(context.Background(), Options{ProxyScope: "local"}, scans)
	if err != nil || summary.KnownBefore != 1 {
		t.Fatalf("unscanned discovery inventory = %+v, %v", summary, err)
	}
	if _, err := db.Exec(`UPDATE hosts SET fingerprint=NULL, hostname=NULL, os_release=NULL,
		is_honeypot=NULL, discovery_sources=NULL`); err != nil {
		t.Fatal(err)
	}
	known, err := db.GetKnownHosts()
	if err != nil || len(known) != 1 {
		t.Fatalf("nullable saved discovery metadata = %+v, %v", known, err)
	}
}

func TestStreamDiscoveryTargetsStreamsTypedTargets(t *testing.T) {
	cfg := Options{
		Context:    context.Background(),
		ProxyScope: "edge",
		Include:    []string{"192.0.2.1", "192.0.2.2"},
		Ports:      []int{22},
		MaxTargets: 2,
	}
	targets, expansionErrors := streamDiscoveryTargets(cfg)
	var got []target.Endpoint
	for ep := range targets {
		got = append(got, ep)
	}
	if err := <-expansionErrors; err != nil {
		t.Fatal(err)
	}
	want := []target.Endpoint{
		{Address: "192.0.2.1", Port: 22, ScopeID: "edge"},
		{Address: "192.0.2.2", Port: 22, ScopeID: "edge"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected streamed targets: got %v, want %v", got, want)
	}
}
