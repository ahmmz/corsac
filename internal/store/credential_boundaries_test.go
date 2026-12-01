package store

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"testing"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/host"
)

func addResolutionTestCredential(t *testing.T, db *DB, endpoint, scope, user string, root bool) {
	t.Helper()
	if err := db.AddOrUpdateHost(host.Scan{Address: endpoint, ProxyScope: scope, Version: "SSH-2.0-fixture", Fingerprint: "fixture"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO host_creds
  (address, proxy_scope, user, secret, cred_type, result, last_tested, is_root)
  VALUES (?, ?, ?, 'fixture-secret', 'password', 'exec', 100, ?)`, endpoint, scope, user, root); err != nil {
		t.Fatal(err)
	}
}

func TestResolveCredentialScopeSelection(t *testing.T) {
	db := newTransactionTestDB(t)
	addResolutionTestCredential(t, db, "192.0.2.1:22", "edge-a", "operator", false)
	got, err := db.ResolveCredential("192.0.2.1", "operator", "")
	if err != nil || got.ProxyScope != "edge-a" {
		t.Fatalf("single remote scope: credential=%v error=%v", got, err)
	}
	// An unvalidated host still makes the implicit scope ambiguous.
	if err := db.AddOrUpdateHost(host.Scan{Address: "192.0.2.1:22", ProxyScope: "edge-b"}); err != nil {
		t.Fatal(err)
	}
	_, err = db.ResolveCredential("192.0.2.1:22", "", "")
	var ambiguous *AmbiguousCredentialScopeError
	if !errors.As(err, &ambiguous) || len(ambiguous.Scopes) != 2 {
		t.Fatalf("remote-only ambiguity: %v", err)
	}
	got, err = db.ResolveCredential("192.0.2.1:22", "", "edge-a")
	if err != nil || got.User != "operator" {
		t.Fatalf("explicit remote scope: credential=%v error=%v", got, err)
	}
	addResolutionTestCredential(t, db, "192.0.2.1:22", "local", "root", true)
	got, err = db.ResolveCredential("192.0.2.1:22", "", "")
	if err != nil || got.ProxyScope != "local" || got.User != "root" {
		t.Fatalf("local preference: credential=%v error=%v", got, err)
	}
	_, err = db.ResolveCredential("192.0.2.1:22", "operator", "")
	if !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("local scope must not fall back to remote account: %v", err)
	}
	_, err = db.ResolveCredential("192.0.2.99", "", "")
	if !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing target: %v", err)
	}
}

func TestResolveCredentialBareHostsAndExactPorts(t *testing.T) {
	for _, fixture := range []struct{ bare, first, second string }{
		{"192.0.2.20", "192.0.2.20:22", "192.0.2.20:2222"},
		{"2001:0db8::20", "[2001:db8::20]:22", "[2001:db8::20]:2222"},
	} {
		t.Run(fixture.bare, func(t *testing.T) {
			db := newTransactionTestDB(t)
			addResolutionTestCredential(t, db, fixture.first, "local", "operator", false)
			addResolutionTestCredential(t, db, fixture.second, "local", "root", true)
			got, err := db.ResolveCredential(fixture.bare, "", "")
			if err != nil || got.Address != fixture.second {
				t.Fatalf("any-port preference: credential=%v error=%v", got, err)
			}
			got, err = db.ResolveCredential(fixture.first, "", "")
			if err != nil || got.Address != fixture.first || got.User != "operator" {
				t.Fatalf("exact port: credential=%v error=%v", got, err)
			}
			got, err = db.ResolveCredential(fixture.bare, "operator", "")
			if err != nil || got.Address != fixture.first {
				t.Fatalf("bare host explicit user: credential=%v error=%v", got, err)
			}
		})
	}
}

func TestSelectCredentialsForDeletionComposesSnapshot(t *testing.T) {
	db := newTransactionTestDB(t)
	for _, credential := range []credential.Entry{
		{User: "root", Secret: "one", SourceHost: "first"},
		{User: "root", Secret: "two", SourceHost: "second"},
		{User: "operator", Secret: "three", SourceHost: "second"},
		{User: "other", Secret: "four", SourceHost: "unselected"},
	} {
		if _, err := db.AddCredential(credential); err != nil {
			t.Fatal(err)
		}
	}
	all, err := db.GetAllCredentials()
	if err != nil {
		t.Fatal(err)
	}
	selected, err := db.SelectCredentialsForDeletion(all[0].ID, "root", "second", false)
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for _, credential := range selected {
		ids = append(ids, credential.ID)
	}
	if !reflect.DeepEqual(ids, []int64{all[0].ID, all[1].ID, all[2].ID}) {
		t.Fatalf("union/order/dedup: %v", ids)
	}
	// Approval applies to this snapshot even when a newly added credential matches.
	if _, err := db.AddCredential(credential.Entry{User: "root", Secret: "after-preview", SourceHost: "second"}); err != nil {
		t.Fatal(err)
	}
	deleted, err := db.DeleteSelectedCredentials(context.Background(), selected)
	if err != nil || deleted != 3 {
		t.Fatalf("snapshot deletion: count=%d error=%v", deleted, err)
	}
	remaining, err := db.GetAllCredentials()
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 2 || remaining[0].User != "other" || remaining[1].Secret.Reveal() != "after-preview" {
		t.Fatalf("post-preview credential changed: %v", remaining)
	}
}

func TestSelectCredentialsForDeletionAllAndMissingID(t *testing.T) {
	db := newTransactionTestDB(t)
	if _, err := db.AddCredential(credential.Entry{User: "root", Secret: "fixture"}); err != nil {
		t.Fatal(err)
	}
	selected, err := db.SelectCredentialsForDeletion(999, "root", "", false)
	if !errors.Is(err, sql.ErrNoRows) || selected != nil {
		t.Fatalf("missing ID must abort valid user selection: selected=%v error=%v", selected, err)
	}
	selected, err = db.SelectCredentialsForDeletion(999, "missing", "missing", true)
	if err != nil || len(selected) != 1 {
		t.Fatalf("all overrides other selectors: selected=%v error=%v", selected, err)
	}
	selected, err = db.SelectCredentialsForDeletion(0, "missing", "missing", false)
	if err != nil || len(selected) != 0 {
		t.Fatalf("empty selection: selected=%v error=%v", selected, err)
	}
}
