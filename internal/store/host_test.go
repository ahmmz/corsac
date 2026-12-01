package store

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/ahmmz/corsac/internal/host"
)

func discoverySelectionDB(t *testing.T) *DB {
	t.Helper()
	db := newTransactionTestDB(t)
	for _, host := range []host.Scan{
		{Address: "192.0.2.1:22", ProxyScope: "local", Version: "OpenSSH", Fingerprint: "key"},
		{Address: "192.0.2.1:2222", ProxyScope: "local"},
		{Address: "192.0.2.1:22", ProxyScope: "jump", Version: "OPENssh", Fingerprint: "key"},
		{Address: "[2001:db8::1]:22", ProxyScope: "local", Version: "dropbear", Fingerprint: "key"},
		{Address: "[2001:db8::1]:2200", ProxyScope: "local", Version: "dropbear", Fingerprint: "key"},
	} {
		if err := db.AddOrUpdateHost(host); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func TestGetDiscoveryTargetsIncludesUnscannedExactScope(t *testing.T) {
	db := discoverySelectionDB(t)
	for _, test := range []struct {
		scope string
		want  []string
	}{
		{"", []string{"192.0.2.1:22", "192.0.2.1:2222", "[2001:db8::1]:22", "[2001:db8::1]:2200"}},
		{"jump", []string{"192.0.2.1:22"}},
		{"missing", []string{}},
	} {
		targets, err := db.GetDiscoveryTargets(test.scope)
		if err != nil {
			t.Fatal(err)
		}
		endpoints := make([]string, 0, len(targets))
		for _, target := range targets {
			endpoints = append(endpoints, target.HostPort())
		}
		if !reflect.DeepEqual(endpoints, test.want) {
			t.Fatalf("scope %q targets = %v", test.scope, endpoints)
		}
	}
}

func TestSearchDiscoveredHostsOrdersByScopeAndAddress(t *testing.T) {
	db := discoverySelectionDB(t)
	if err := db.AddOrUpdateHost(host.Scan{Address: "192.0.2.0:22", ProxyScope: "local", Fingerprint: "key"}); err != nil {
		t.Fatal(err)
	}
	hosts, err := db.SearchDiscoveredHosts("", "")
	if err != nil {
		t.Fatal(err)
	}
	identities := make([]string, 0, len(hosts))
	for _, host := range hosts {
		identities = append(identities, host.ProxyScope+"|"+host.Address)
	}
	want := []string{"jump|192.0.2.1:22", "local|192.0.2.0:22", "local|192.0.2.1:22", "local|[2001:db8::1]:22", "local|[2001:db8::1]:2200"}
	if !reflect.DeepEqual(identities, want) {
		t.Fatalf("hosts = %v, want %v", identities, want)
	}
}

func TestResolveHostDeletionPreservesSelectorsAndScopeRules(t *testing.T) {
	db := discoverySelectionDB(t)
	for _, test := range []struct {
		name          string
		addresses     []string
		banner, scope string
		all           bool
		want          []string
	}{
		{name: "bare all ports", addresses: []string{"192.0.2.1"}, scope: "local", want: []string{"192.0.2.1:22|local", "192.0.2.1:2222|local"}},
		{name: "exact port", addresses: []string{"192.0.2.1:2222"}, want: []string{"192.0.2.1:2222|local"}},
		{name: "IPv6 bare", addresses: []string{"2001:db8::1"}, want: []string{"[2001:db8::1]:22|local", "[2001:db8::1]:2200|local"}},
		{name: "IPv6 endpoint", addresses: []string{"[2001:db8::1]:2200"}, want: []string{"[2001:db8::1]:2200|local"}},
		{name: "cross scope banner", banner: "openssh", want: []string{"192.0.2.1:22|jump", "192.0.2.1:22|local"}},
		{name: "SQL wildcard", banner: "open%h", want: []string{"192.0.2.1:22|jump", "192.0.2.1:22|local"}},
		{name: "SQL underscore", banner: "drop_e_r", want: []string{"[2001:db8::1]:22|local", "[2001:db8::1]:2200|local"}},
		{name: "union overlap", addresses: []string{"192.0.2.1", "192.0.2.1:22"}, banner: "openssh", scope: "local", want: []string{"192.0.2.1:22|local", "192.0.2.1:2222|local"}},
		{name: "no match", addresses: []string{"192.0.2.99"}, want: []string{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			hosts, err := db.ResolveHostDeletion(test.addresses, test.banner, test.scope, test.all)
			if err != nil {
				t.Fatal(err)
			}
			identities := make([]string, 0, len(hosts))
			for _, host := range hosts {
				identities = append(identities, host.Address+"|"+host.ProxyScope)
			}
			if !reflect.DeepEqual(identities, test.want) {
				t.Fatalf("selected = %v", identities)
			}
		})
	}
	_, err := db.ResolveHostDeletion([]string{"192.0.2.1"}, "dropbear", "", false)
	var ambiguous *HostDeletionScopeError
	if !errors.As(err, &ambiguous) || !reflect.DeepEqual(ambiguous.Scopes, []string{"jump", "local"}) {
		t.Fatalf("ambiguity = %v", err)
	}
}

func TestResolvedHostDeletionKeepsPreviewSnapshot(t *testing.T) {
	for _, all := range []bool{false, true} {
		db := discoverySelectionDB(t)
		selected, err := db.ResolveHostDeletion(nil, "OpenSSH", "", all)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.AddOrUpdateHost(host.Scan{Address: "192.0.2.9:22", ProxyScope: "local", Version: "OpenSSH"}); err != nil {
			t.Fatal(err)
		}
		count, err := db.DeleteSelectedHosts(context.Background(), selected)
		if err != nil || count != int64(len(selected)) {
			t.Fatalf("delete = %d, %v", count, err)
		}
		hosts, err := db.FindHostsByAddress("192.0.2.9", "local")
		if err != nil || len(hosts) != 1 {
			t.Fatal("unpreviewed host was deleted")
		}
	}
}
