package store

import (
	"testing"

	"github.com/ahmmz/corsac/internal/host"
)

func TestCollectionSessionCountMatchesListFilters(t *testing.T) {
	database := newTransactionTestDB(t)
	for _, host := range []host.Scan{
		{Address: "192.0.2.10:22", ProxyScope: "local"},
		{Address: "192.0.2.10:22", ProxyScope: "jump"},
		{Address: "192.0.2.20:22", ProxyScope: "jump"},
	} {
		if err := database.AddOrUpdateHost(host); err != nil {
			t.Fatal(err)
		}
		for range 3 {
			if _, err := database.CreateCollectionSession(host.Address, host.ProxyScope, "root", "default"); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, test := range []struct {
		address, scope string
		want           int
	}{
		{"", "", 9},
		{"192.0.2.10:22", "", 6},
		{"", "jump", 6},
		{"192.0.2.10:22", "jump", 3},
		{"192.0.2.10:22", "local", 3},
		{"192.0.2.20:22", "local", 0},
		{"missing", "", 0},
	} {
		count, err := database.CountCollectionSessions(test.address, test.scope)
		if err != nil || count != test.want {
			t.Fatalf("count for %q/%q = %d, %v; want %d", test.address, test.scope, count, err, test.want)
		}
		all, err := database.ListCollectionSessions(test.address, test.scope, 0)
		if err != nil || len(all) != count {
			t.Fatalf("count/list filters disagree for %q/%q: %d vs %d, %v", test.address, test.scope, count, len(all), err)
		}
		limited, err := database.ListCollectionSessions(test.address, test.scope, 1)
		if err != nil || len(limited) != min(count, 1) {
			t.Fatalf("limit ignored for %q/%q: %d, %v", test.address, test.scope, len(limited), err)
		}
	}
}

func TestCollectionSessionLimitKeepsNewestWhenTimestampsTie(t *testing.T) {
	database := newTransactionTestDB(t)
	if err := database.AddOrUpdateHost(host.Scan{Address: "192.0.2.10:22", ProxyScope: "local"}); err != nil {
		t.Fatal(err)
	}
	var latest int64
	for range 3 {
		var err error
		latest, err = database.CreateCollectionSession("192.0.2.10:22", "local", "root", "default")
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := database.Exec("UPDATE collection_sessions SET started_at='2026-10-25 01:00:00'"); err != nil {
		t.Fatal(err)
	}
	sessions, err := database.ListCollectionSessions("", "", 1)
	if err != nil || len(sessions) != 1 || sessions[0].ID != latest {
		t.Fatalf("newest tied session omitted: %+v, %v", sessions, err)
	}
}
