package store

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/host"
	"github.com/ahmmz/corsac/internal/testfixture"
)

func TestAddCredential(t *testing.T) {
	check := func(e error) {
		if e != nil {
			t.Fatal(e)
		}
	}
	s, err := Open(":memory:")
	check(err)
	err = s.Init()
	check(err)
	cred := credential.Entry{User: "admin", Secret: "secret", CredType: "password", KeyFingerprint: ""}

	status, err := s.AddCredential(cred)
	check(err)
	if status != "added" {
		t.Errorf("Expected status to be 'added', got %s", status)
	}

	creds, err := s.GetAllCredentials()
	check(err)
	if len(creds) != 1 {
		t.Errorf("Expected 1 cred, got %d", len(creds))
	}
	creds[0].ID = 0 // ignore ID for comparison
	if creds[0] != cred {
		t.Errorf("Expected %v, got %v", cred, creds[0])
	}

	cred = credential.Entry{User: "admin", Secret: "secret", CredType: "password", KeyFingerprint: ""}
	status, err = s.AddCredential(cred)
	check(err)
	if status != "unchanged" {
		t.Errorf("Expected status to be 'unchanged', got %s", status)
	}
	creds, err = s.GetAllCredentials()
	check(err)
	if len(creds) != 1 {
		t.Errorf("Expected 1 cred, got %d", len(creds))
	}
	creds[0].ID = 0 // ignore ID for comparison
	if creds[0] != cred {
		t.Errorf("Expected %q, got %q", cred, creds[0])
	}

	cred.Notes = "updated metadata"
	status, err = s.AddCredential(cred)
	check(err)
	if status != "updated" {
		t.Errorf("Expected status to be 'updated', got %s", status)
	}
	creds, err = s.GetAllCredentials()
	check(err)
	if len(creds) != 1 || creds[0].Notes != cred.Notes {
		t.Errorf("Expected updated notes %q, got %#v", cred.Notes, creds)
	}

}

func TestAddKeyCredential(t *testing.T) {
	check := func(e error) {
		if e != nil {
			t.Fatal(e)
		}
	}
	s, err := Open(":memory:")
	check(err)
	err = s.Init()
	check(err)

	// Add SSH key credential
	keyCredential := credential.Entry{
		User:   "root",
		Secret: testfixture.PrivateKey,
	}
	status, err := s.AddCredential(keyCredential)
	check(err)
	if status != "added" {
		t.Errorf("Expected status to be 'added', got %s", status)
	}

	// Retrieve and verify
	creds, err := s.GetAllCredentials()
	check(err)
	if len(creds) != 1 {
		t.Fatalf("Expected 1 cred, got %d", len(creds))
	}

	// Verify credential type and fingerprint were auto-detected
	if creds[0].CredType != "key" {
		t.Errorf("Expected CredType 'key', got %q", creds[0].CredType)
	}

	if creds[0].KeyFingerprint == "" {
		t.Error("Expected non-empty KeyFingerprint")
	}

	if creds[0].User != "root" {
		t.Errorf("Expected user 'root', got %q", creds[0].User)
	}
}

func TestAddAndDeleteHost(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Init(); err != nil {
		t.Fatal(err)
	}

	const address = "192.168.1.1:22"
	const scope = "local"

	if err := s.AddOrUpdateHost(host.Scan{
		Address:     address,
		ProxyScope:  scope,
		Version:     "whatever",
		Fingerprint: "whatever",
	}); err != nil {
		t.Fatalf("addOrUpdateHost: %v", err)
	}

	hosts, err := s.GetDiscoveredHosts(scope)
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 1 {
		t.Fatalf("expected 1 host, got %d", len(hosts))
	}
	if hosts[0].Address != address {
		t.Fatalf("expected address %s, got %s", address, hosts[0].Address)
	}

	if _, err := s.DeleteSelectedHosts(context.Background(), hosts); err != nil {
		t.Fatalf("DeleteHost: %v", err)
	}

	hosts, err = s.GetDiscoveredHosts(scope)
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 0 {
		t.Fatalf("expected 0 hosts after delete, got %d", len(hosts))
	}
}

func TestDeleteBareHostRemovesAllPortsOnlyInSelectedScope(t *testing.T) {
	database := newTransactionTestDB(t)
	for _, host := range []host.Scan{
		{Address: "[2001:db8::80]:22", ProxyScope: "scope-a", Fingerprint: "key-a"},
		{Address: "[2001:db8::80]:2222", ProxyScope: "scope-a", Fingerprint: "key-b"},
		{Address: "[2001:db8::80]:22", ProxyScope: "scope-b", Fingerprint: "key-c"},
	} {
		if err := database.AddOrUpdateHost(host); err != nil {
			t.Fatal(err)
		}
	}
	hosts, err := database.FindHostsByAddress("2001:0db8::80", "scope-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.DeleteSelectedHosts(context.Background(), hosts); err != nil {
		t.Fatal(err)
	}
	var scopeACount, scopeBCount int
	if err := database.Get(&scopeACount, "SELECT COUNT(*) FROM hosts WHERE proxy_scope='scope-a'"); err != nil {
		t.Fatal(err)
	}
	if err := database.Get(&scopeBCount, "SELECT COUNT(*) FROM hosts WHERE proxy_scope='scope-b'"); err != nil {
		t.Fatal(err)
	}
	if scopeACount != 0 || scopeBCount != 1 {
		t.Fatalf("unexpected remaining scoped hosts: scope-a=%d scope-b=%d", scopeACount, scopeBCount)
	}
}

func TestDeleteHostsByBanner(t *testing.T) {
	check := func(e error) {
		if e != nil {
			t.Fatal(e)
		}
	}
	s, err := Open(":memory:")
	check(err)
	err = s.Init()
	check(err)

	// Add some hosts with different banners
	_ = s.AddOrUpdateHost(host.Scan{Address: "192.168.1.1:22", ProxyScope: "local", Version: "SSH-2.0-OpenSSH_8.2p1", Fingerprint: "fp1"})
	_ = s.AddOrUpdateHost(host.Scan{Address: "192.168.1.2:22", ProxyScope: "local", Version: "SSH-2.0-dropbear_2020.81", Fingerprint: "fp2"})
	_ = s.AddOrUpdateHost(host.Scan{Address: "192.168.1.3:22", ProxyScope: "local", Version: "SSH-2.0-dropbear_2019.78", Fingerprint: "fp3"})
	_ = s.AddOrUpdateHost(host.Scan{Address: "192.168.1.4:22", ProxyScope: "local", Version: "SSH-2.0-CustomServer", Fingerprint: "fp4"})

	// Verify they are all there
	hosts, err := s.GetDiscoveredHosts("local")
	check(err)
	if len(hosts) != 4 {
		t.Fatalf("Expected 4 hosts, got %d", len(hosts))
	}

	// Delete by banner "dropbear" (lowercase match)
	selected, err := s.FindHostsByBanner("dropbear", "local")
	check(err)
	deleted, err := s.DeleteSelectedHosts(context.Background(), selected)
	check(err)
	if deleted != 2 {
		t.Errorf("Expected to delete 2 hosts, got %d", deleted)
	}

	// Verify remaining hosts
	hosts, err = s.GetDiscoveredHosts("local")
	check(err)
	if len(hosts) != 2 {
		t.Fatalf("Expected 2 hosts remaining, got %d", len(hosts))
	}

	for _, h := range hosts {
		if strings.Contains(strings.ToLower(h.Version), "dropbear") {
			t.Errorf("Host %s with banner %q should have been deleted", h.Address, h.Version)
		}
	}

	// Delete by banner "CUSTOM" (mixed case match)
	selected, err = s.FindHostsByBanner("CUSTOM", "local")
	check(err)
	deleted, err = s.DeleteSelectedHosts(context.Background(), selected)
	check(err)
	if deleted != 1 {
		t.Errorf("Expected to delete 1 host, got %d", deleted)
	}

	// Verify only OpenSSH remains
	hosts, err = s.GetDiscoveredHosts("local")
	check(err)
	if len(hosts) != 1 {
		t.Fatalf("Expected 1 host remaining, got %d", len(hosts))
	}
	if !strings.Contains(hosts[0].Version, "OpenSSH") {
		t.Errorf("Expected remaining host to be OpenSSH, got %q", hosts[0].Version)
	}
}

func TestSearchDiscoveredHosts(t *testing.T) {
	database := newTransactionTestDB(t)
	for _, host := range []host.Scan{
		{Address: "192.0.2.1:22", ProxyScope: "scope-a", Version: "SSH-2.0-OpenSSH", Fingerprint: "alpha"},
		{Address: "192.0.2.2:22", ProxyScope: "scope-b", Version: "SSH-2.0-Dropbear", Fingerprint: "beta"},
		{Address: "192.0.2.3:22", ProxyScope: "scope-a", Version: "not-ssh"},
	} {
		if err := database.AddOrUpdateHost(host); err != nil {
			t.Fatal(err)
		}
	}

	hosts, err := database.SearchDiscoveredHosts("OpenSSH", "scope-a")
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 1 || hosts[0].Address != "192.0.2.1:22" {
		t.Fatalf("unexpected scoped search results: %+v", hosts)
	}
	hosts, err = database.SearchDiscoveredHosts("beta", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 1 || hosts[0].ProxyScope != "scope-b" {
		t.Fatalf("unexpected unscoped search results: %+v", hosts)
	}
}

func TestSelectCollectionTargets(t *testing.T) {
	access := []credential.Access{
		{Address: "host-a:22", ProxyScope: "local", User: "operator", HasSudo: true, LastTested: "2026-01-03"},
		{Address: "host-a:22", ProxyScope: "local", User: "root", IsRoot: true, LastTested: "2026-01-01"},
		{Address: "host-b:22", ProxyScope: "edge", User: "old", LastTested: "2026-01-01"},
		{Address: "host-b:22", ProxyScope: "edge", User: "new", LastTested: "2026-01-02"},
	}

	preferred := selectCollectionTargets(access)
	if len(preferred) != 2 {
		t.Fatalf("collection target count = %d; want 2", len(preferred))
	}
	if preferred[0].User != "new" {
		t.Errorf("edge target = %q; want newest equal-privilege account", preferred[0].User)
	}
	if preferred[1].User != "root" {
		t.Errorf("local target = %q; want root account", preferred[1].User)
	}
}

func TestGetPendingCollectionTargets(t *testing.T) {
	check := func(e error) {
		if e != nil {
			t.Fatal(e)
		}
	}
	s, err := Open(":memory:")
	check(err)
	err = s.Init()
	check(err)

	// 1. Insert two hosts with valid credentials.
	_, err = s.Exec(`INSERT INTO hosts (address, version, fingerprint, is_honeypot, seen_first, seen_last) VALUES
		('192.168.1.1:22', 'SSH-2.0-OpenSSH_8.2p1', 'fp1', 0, datetime('now'), datetime('now')),
		('192.168.1.2:22', 'SSH-2.0-OpenSSH_8.2p1', 'fp2', 0, datetime('now'), datetime('now'))`)
	check(err)

	_, err = s.Exec(`INSERT INTO host_creds (address, user, secret, cred_type, last_tested, result) VALUES
		('192.168.1.1:22', 'root', 'secret1', 'password', datetime('now'), 'exec'),
		('192.168.1.2:22', 'root', 'secret2', 'password', datetime('now'), 'exec')`)
	check(err)

	// 2. Both should initially be uncollected targets
	hosts, err := s.GetPendingCollectionTargets("local")
	check(err)
	if len(hosts) != 2 {
		t.Fatalf("uncollected targets = %d; want 2", len(hosts))
	}

	// 3. Create a failed collection session for 192.168.1.1:22
	sessionID1, err := s.CreateCollectionSession("192.168.1.1:22", "local", "root", "default")
	check(err)
	err = s.CompleteCollectionSession(sessionID1, "failed", "some error")
	check(err)

	// 4. Create a completed collection session for 192.168.1.2:22
	sessionID2, err := s.CreateCollectionSession("192.168.1.2:22", "local", "root", "default")
	check(err)
	err = s.CompleteCollectionSession(sessionID2, "completed", "")
	check(err)

	// 5. Query GetPendingCollectionTargets again.
	// Both should be filtered out because they have attempted sessions (regardless of success or failure).
	hosts, err = s.GetPendingCollectionTargets("local")
	check(err)
	if len(hosts) != 0 {
		t.Fatalf("uncollected targets = %d; want 0", len(hosts))
	}
}

func newTransactionTestDB(t *testing.T) *DB {
	t.Helper()
	database, err := Open(filepath.Join(t.TempDir(), "transactions.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if err := database.Init(); err != nil {
		t.Fatal(err)
	}
	return database
}

func credentialCount(t *testing.T, database *DB) int {
	t.Helper()
	var count int
	if err := database.Get(&count, "SELECT COUNT(*) FROM credentials"); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestWithTxCommitsOnSuccessAndRollsBackOnError(t *testing.T) {
	database := newTransactionTestDB(t)
	if err := database.WithTx(context.Background(), func(store *DB) error {
		_, err := store.Exec("INSERT INTO credentials (user, secret) VALUES (?, ?)", "committed", "secret")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got := credentialCount(t, database); got != 1 {
		t.Fatalf("committed credential count: got %d, want 1", got)
	}

	wantErr := errors.New("abort transaction")
	err := database.WithTx(context.Background(), func(store *DB) error {
		if _, err := store.Exec("INSERT INTO credentials (user, secret) VALUES (?, ?)", "rolled-back", "secret"); err != nil {
			return err
		}
		return wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("unexpected callback error: %v", err)
	}
	if got := credentialCount(t, database); got != 1 {
		t.Fatalf("rollback changed credential count: got %d, want 1", got)
	}
}

func TestWithTxRollsBackOnPanic(t *testing.T) {
	database := newTransactionTestDB(t)
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("transaction callback did not panic")
			}
		}()
		_ = database.WithTx(context.Background(), func(store *DB) error {
			if _, err := store.Exec("INSERT INTO credentials (user, secret) VALUES (?, ?)", "panic", "secret"); err != nil {
				t.Fatal(err)
			}
			panic("stop")
		})
	}()
	if got := credentialCount(t, database); got != 0 {
		t.Fatalf("panic transaction committed %d rows", got)
	}
}

func TestWithTxRejectsNestedTransactions(t *testing.T) {
	database := newTransactionTestDB(t)
	err := database.WithTx(context.Background(), func(store *DB) error {
		return store.WithTx(context.Background(), func(*DB) error { return nil })
	})
	if err == nil {
		t.Fatal("nested transaction was accepted")
	}
}

func TestWithTxDoesNotExposeUncommittedWorkToConcurrentOperations(t *testing.T) {
	database := newTransactionTestDB(t)
	inserted := make(chan struct{})
	release := make(chan struct{})
	wantErr := errors.New("roll back isolated transaction")
	transactionResult := make(chan error, 1)

	go func() {
		transactionResult <- database.WithTx(context.Background(), func(store *DB) error {
			if _, err := store.Exec("INSERT INTO credentials (user, secret) VALUES (?, ?)", "isolated", "secret"); err != nil {
				return err
			}
			close(inserted)
			<-release
			return wantErr
		})
	}()

	<-inserted
	if got := credentialCount(t, database); got != 0 {
		t.Fatalf("concurrent reader joined another transaction and observed %d uncommitted rows", got)
	}
	close(release)
	if err := <-transactionResult; !errors.Is(err, wantErr) {
		t.Fatalf("unexpected transaction result: %v", err)
	}
	if got := credentialCount(t, database); got != 0 {
		t.Fatalf("rolled-back transaction left %d rows", got)
	}
}

func TestSQLiteConnectionPolicy(t *testing.T) {
	database := newTransactionTestDB(t)
	var foreignKeys int
	if err := database.Get(&foreignKeys, "PRAGMA foreign_keys"); err != nil {
		t.Fatal(err)
	}
	if foreignKeys != 1 {
		t.Fatalf("foreign key enforcement is disabled: %d", foreignKeys)
	}

	var busyTimeout int
	if err := database.Get(&busyTimeout, "PRAGMA busy_timeout"); err != nil {
		t.Fatal(err)
	}
	if busyTimeout != 5000 {
		t.Fatalf("unexpected busy timeout: got %d, want 5000", busyTimeout)
	}

	var journalMode string
	if err := database.Get(&journalMode, "PRAGMA journal_mode"); err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		t.Fatalf("unexpected journal mode: %q", journalMode)
	}

	if _, err := database.Exec("INSERT INTO collection_items (session_id, type, source, status) VALUES (?, ?, ?, ?)", 999, "file", "/tmp/test", "pending"); err == nil {
		t.Fatal("foreign key violation was accepted")
	}
}

func TestMigrationsUpgradeLegacyEmptyScopeAndMergeCollisions(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "legacy.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if _, err := database.conn.Exec(schema); err != nil {
		t.Fatal(err)
	}

	statements := []string{
		`INSERT INTO hosts (address, proxy_scope, version, fingerprint, hostname, seen_first, seen_last, is_honeypot)
		 VALUES ('192.0.2.1:22', 'local', 'SSH-2.0-current', 'current-fp', '', 1, 2, 0)`,
		`INSERT INTO hosts (address, proxy_scope, version, fingerprint, hostname, seen_first, seen_last, is_honeypot)
		 VALUES ('192.0.2.1:22', '', 'SSH-2.0-legacy', 'legacy-fp', 'legacy-host', 1, 3, 1)`,
		`INSERT INTO host_creds (address, proxy_scope, user, secret, cred_type, last_tested, result, has_sudo)
		 VALUES ('192.0.2.1:22', 'local', 'root', 'secret', 'password', 2, 'exec', 0)`,
		`INSERT INTO host_creds (address, proxy_scope, user, secret, cred_type, last_tested, result, has_sudo)
		 VALUES ('192.0.2.1:22', '', 'root', 'secret', 'password', 3, 'failed', 1)`,
		`INSERT INTO host_changes (time, address, proxy_scope, type, old, new)
		 VALUES (1, '192.0.2.1:22', '', 'version', 'old', 'new')`,
		`INSERT INTO collection_sessions (address, proxy_scope, user, profile, started_at, status)
		 VALUES ('192.0.2.1:22', '', 'root', 'default', datetime('now'), 'failed')`,
		`INSERT INTO host_creds (address, proxy_scope, user, secret, cred_type, result)
		 VALUES ('192.0.2.99:22', 'local', 'root', 'orphan', 'password', 'failed')`,
		`INSERT INTO collection_sessions (address, proxy_scope, user, profile, started_at, status)
		 VALUES ('192.0.2.99:22', 'local', 'root', 'default', datetime('now'), 'failed')`,
	}
	for _, statement := range statements {
		if _, err := database.conn.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}

	if err := database.Init(); err != nil {
		t.Fatal(err)
	}
	if err := database.Init(); err != nil {
		t.Fatalf("migrations are not idempotent: %v", err)
	}

	var version int
	if err := database.Get(&version, "PRAGMA user_version"); err != nil {
		t.Fatal(err)
	}
	if version != 8 {
		t.Fatalf("unexpected schema version: got %d, want 8", version)
	}

	var host host.Record
	if err := database.Get(&host, "SELECT * FROM hosts WHERE address=? AND proxy_scope='local'", "192.0.2.1:22"); err != nil {
		t.Fatal(err)
	}
	if host.Version != "SSH-2.0-current" || host.Fingerprint != "current-fp" || host.Hostname != "legacy-host" || !host.IsHoneypot {
		t.Fatalf("legacy host collision was not merged safely: %+v", host)
	}

	var credential credential.Queued
	if err := database.Get(&credential, "SELECT * FROM host_creds WHERE address=? AND proxy_scope='local'", "192.0.2.1:22"); err != nil {
		t.Fatal(err)
	}
	if credential.Result != "exec" || !credential.HasSudo {
		t.Fatalf("legacy credential collision was not merged safely: %+v", credential)
	}

	for _, table := range []string{"hosts", "host_creds", "host_changes", "collection_sessions"} {
		var emptyScopes int
		if err := database.Get(&emptyScopes, "SELECT COUNT(*) FROM "+table+" WHERE COALESCE(proxy_scope, '') = ''"); err != nil {
			t.Fatal(err)
		}
		if emptyScopes != 0 {
			t.Fatalf("table %s retains %d empty scopes", table, emptyScopes)
		}
	}
	for _, table := range []string{"host_creds", "collection_sessions"} {
		var orphanRows int
		if err := database.Get(&orphanRows, "SELECT COUNT(*) FROM "+table+" WHERE address='192.0.2.99:22'"); err != nil {
			t.Fatal(err)
		}
		if orphanRows != 0 {
			t.Fatalf("migration retained %d orphan rows in %s", orphanRows, table)
		}
	}
}

func TestScopedHostIntegrityConstraintsAndCascade(t *testing.T) {
	database := newTransactionTestDB(t)
	if _, err := database.Exec(`INSERT INTO hosts (address, proxy_scope) VALUES ('192.0.2.1:22', '')`); err == nil {
		t.Fatal("blank proxy scope was accepted")
	}
	if _, err := database.Exec(`INSERT INTO host_creds
		(address, proxy_scope, user, secret) VALUES ('192.0.2.99:22', 'local', 'root', 'secret')`); err == nil {
		t.Fatal("orphan host credential was accepted")
	}

	if err := database.AddOrUpdateHost(host.Scan{
		Address: "192.0.2.1:22", ProxyScope: "local", Version: "SSH-2.0-test", Fingerprint: "key",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`INSERT INTO host_creds
		(address, proxy_scope, user, secret) VALUES ('192.0.2.1:22', 'local', 'root', 'secret')`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`INSERT INTO host_changes
		(time, address, proxy_scope, type) VALUES (1, '192.0.2.1:22', 'local', 'version')`); err != nil {
		t.Fatal(err)
	}
	sessionID, err := database.CreateCollectionSession("192.0.2.1:22", "local", "root", "default")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateCollectionItem(sessionID, "file", "/tmp/example"); err != nil {
		t.Fatal(err)
	}

	if _, err := database.Exec(`DELETE FROM hosts WHERE address='192.0.2.1:22' AND proxy_scope='local'`); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"host_creds", "host_changes", "collection_sessions", "collection_items"} {
		var rows int
		if err := database.Get(&rows, "SELECT COUNT(*) FROM "+table); err != nil {
			t.Fatal(err)
		}
		if rows != 0 {
			t.Fatalf("cascade retained %d rows in %s", rows, table)
		}
	}

	var violations []struct {
		Table  string `db:"table"`
		RowID  int64  `db:"rowid"`
		Parent string `db:"parent"`
		FKID   int64  `db:"fkid"`
	}
	if err := database.Select(&violations, "PRAGMA foreign_key_check"); err != nil {
		t.Fatal(err)
	}
	if len(violations) != 0 {
		t.Fatalf("foreign key violations: %+v", violations)
	}
}

func TestCredentialDeletionRollsBackRelatedCleanup(t *testing.T) {
	database := newTransactionTestDB(t)
	if err := database.AddOrUpdateHost(host.Scan{
		Address: "192.0.2.40:22", ProxyScope: "local", Version: "SSH-2.0-test", Fingerprint: "key",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AddCredential(credential.Entry{User: "root", Secret: "secret", CredType: "password"}); err != nil {
		t.Fatal(err)
	}
	credential, err := database.GetAllCredentials()
	if err != nil {
		t.Fatal(err)
	}
	if len(credential) != 1 {
		t.Fatalf("got %d credentials, want 1", len(credential))
	}
	if _, err := database.Exec(`INSERT INTO host_creds
		(address, proxy_scope, user, secret, cred_type) VALUES
		('192.0.2.40:22', 'local', 'root', 'secret', 'password')`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`CREATE TRIGGER reject_credential_delete
		BEFORE DELETE ON credentials BEGIN SELECT RAISE(ABORT, 'injected failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.DeleteSelectedCredentials(context.Background(), credential); err == nil {
		t.Fatal("injected credential deletion failure was ignored")
	}
	var hostCredentialCount int
	if err := database.Get(&hostCredentialCount, "SELECT COUNT(*) FROM host_creds"); err != nil {
		t.Fatal(err)
	}
	if hostCredentialCount != 1 {
		t.Fatal("related host credential deletion was not rolled back")
	}
	if _, err := database.Exec("DROP TRIGGER reject_credential_delete"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.DeleteSelectedCredentials(context.Background(), credential); err != nil {
		t.Fatal(err)
	}
	if err := database.Get(&hostCredentialCount, "SELECT COUNT(*) FROM host_creds"); err != nil {
		t.Fatal(err)
	}
	if hostCredentialCount != 0 || credentialCount(t, database) != 0 {
		t.Fatal("successful credential deletion retained related rows")
	}
}

func TestAtomicCredentialDeletionComposesWithOuterTransaction(t *testing.T) {
	database := newTransactionTestDB(t)
	if _, err := database.AddCredential(credential.Entry{User: "root", Secret: "secret", CredType: "password"}); err != nil {
		t.Fatal(err)
	}
	credentials, err := database.GetAllCredentials()
	if err != nil {
		t.Fatal(err)
	}
	wantErr := errors.New("roll back outer operation")
	err = database.WithTx(context.Background(), func(store *DB) error {
		if _, err := store.DeleteSelectedCredentials(context.Background(), credentials); err != nil {
			return err
		}
		return wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("unexpected outer transaction error: %v", err)
	}
	if credentialCount(t, database) != 1 {
		t.Fatal("composed credential deletion escaped outer rollback")
	}
}

func TestHostAndBruteResultUpsertsAreCanonical(t *testing.T) {
	database := newTransactionTestDB(t)
	host := host.Scan{
		Address: "[2001:0db8::50]:22", Version: "SSH-2.0-old", Fingerprint: "old-key",
	}
	if err := database.AddOrUpdateHost(host); err != nil {
		t.Fatal(err)
	}
	host.Address = "[2001:db8::50]:22"
	host.ProxyScope = "local"
	host.Version = "SSH-2.0-new"
	host.Fingerprint = "new-key"
	if err := database.AddOrUpdateHost(host); err != nil {
		t.Fatal(err)
	}
	var hostCount int
	if err := database.Get(&hostCount, "SELECT COUNT(*) FROM hosts"); err != nil {
		t.Fatal(err)
	}
	if hostCount != 1 {
		t.Fatalf("host upsert created %d rows, want 1", hostCount)
	}

	entry := credential.Entry{User: "root", Secret: "secret", CredType: "password"}
	if err := database.UpdateAttemptResult(newStoreTestSuccess(
		host.Address, "", entry, "exec", credential.Privilege{IsRoot: true},
	)); err != nil {
		t.Fatal(err)
	}
	if err := database.UpdateAttemptResult(newStoreTestRejected(host.Address, "local", entry)); err != nil {
		t.Fatal(err)
	}
	var result credential.Queued
	if err := database.Get(&result, "SELECT * FROM host_creds"); err != nil {
		t.Fatal(err)
	}
	if result.ProxyScope != "local" || result.Result != "failed" || result.IsRoot {
		t.Fatalf("unexpected canonical credential-test upsert result: %+v", result)
	}
	var resultCount int
	if err := database.Get(&resultCount, "SELECT COUNT(*) FROM host_creds"); err != nil {
		t.Fatal(err)
	}
	if resultCount != 1 {
		t.Fatalf("credential test upsert created %d rows, want 1", resultCount)
	}
}

func TestTransientAttemptFailureRemainsPendingAndPreservesSuccess(t *testing.T) {
	database := newTransactionTestDB(t)
	now := time.Unix(1_800_000_000, 0)
	database.retryPolicy = RetryPolicy{
		InitialDelay: 30 * time.Second,
		MaxDelay:     2 * time.Minute,
		Multiplier:   2,
		Now:          func() time.Time { return now },
	}
	host := host.Scan{
		Address: "192.0.2.55:22", ProxyScope: "local", Version: "SSH-2.0-test", Fingerprint: "key",
	}
	if err := database.AddOrUpdateHost(host); err != nil {
		t.Fatal(err)
	}
	entry := credential.Entry{User: "root", Secret: "secret", CredType: "password"}
	if err := database.UpdateAttemptResult(newStoreTestError(
		host.Address, host.ProxyScope, entry, credential.AttemptRetryableError, errors.New("connection refused"),
	)); err != nil {
		t.Fatal(err)
	}
	queue, err := database.GetQueue(false, true, "local", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(queue) != 0 {
		t.Fatalf("retryable work was eligible before its deadline: %+v", queue)
	}
	var scheduled credential.Queued
	if err := database.Get(&scheduled, "SELECT * FROM host_creds"); err != nil {
		t.Fatal(err)
	}
	if scheduled.Result != "" || scheduled.AttemptCount != 1 || scheduled.NextRetryAt != now.Add(30*time.Second).Unix() {
		t.Fatalf("unexpected durable retry state: %+v", scheduled)
	}
	now = now.Add(31 * time.Second)
	queue, err = database.GetQueue(false, true, "local", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(queue) != 1 || queue[0].Result != "" {
		t.Fatalf("transient failure did not become eligible after its deadline: %+v", queue)
	}

	if err := database.UpdateAttemptResult(newStoreTestSuccess(
		host.Address, host.ProxyScope, entry, "exec", credential.Privilege{IsRoot: true},
	)); err != nil {
		t.Fatal(err)
	}
	if err := database.UpdateAttemptResult(newStoreTestError(
		host.Address, host.ProxyScope, entry, credential.AttemptRetryableError, context.DeadlineExceeded,
	)); err != nil {
		t.Fatal(err)
	}
	var persisted credential.Queued
	if err := database.Get(&persisted, `SELECT * FROM host_creds
		WHERE address=? AND proxy_scope=? AND user=? AND secret=?`,
		host.Address, host.ProxyScope, entry.User, entry.Secret); err != nil {
		t.Fatal(err)
	}
	if persisted.Result != "exec" || !persisted.IsRoot {
		t.Fatalf("transient recheck erased successful access: %+v", persisted)
	}
	if persisted.AttemptCount != 1 || persisted.NextRetryAt <= now.Unix() {
		t.Fatalf("transient recheck did not retain retry scheduling: %+v", persisted)
	}
	rescan, err := database.GetRetestQueue(host.ProxyScope)
	if err != nil {
		t.Fatal(err)
	}
	if len(rescan) != 0 {
		t.Fatalf("rescan ignored retry deadline: %+v", rescan)
	}

	untestedCredential := credential.Entry{User: "admin", Secret: "other", CredType: "password"}
	if err := database.UpdateAttemptResult(newStoreTestUntested(
		host.Address, host.ProxyScope, untestedCredential,
	)); err != nil {
		t.Fatal(err)
	}
	if err := database.Get(&persisted, `SELECT * FROM host_creds
		WHERE address=? AND proxy_scope=? AND user=? AND secret=?`,
		host.Address, host.ProxyScope, untestedCredential.User, untestedCredential.Secret); err != nil {
		t.Fatal(err)
	}
	if persisted.Result != "" {
		t.Fatalf("untested work became terminal: %+v", persisted)
	}
	if persisted.AttemptCount != 0 || persisted.NextRetryAt <= now.Unix() {
		t.Fatalf("untested work was counted as attempted or not delayed: %+v", persisted)
	}

	cancelledCredential := credential.Entry{User: "operator", Secret: "cancelled", CredType: "password"}
	if err := database.UpdateAttemptResult(newStoreTestError(
		host.Address, host.ProxyScope, cancelledCredential, credential.AttemptCancelled, context.Canceled,
	)); err != nil {
		t.Fatal(err)
	}
	if err := database.Get(&persisted, `SELECT * FROM host_creds
		WHERE address=? AND proxy_scope=? AND user=? AND secret=?`,
		host.Address, host.ProxyScope, cancelledCredential.User, cancelledCredential.Secret); err != nil {
		t.Fatal(err)
	}
	if persisted.Result != "" || persisted.AttemptCount != 0 || persisted.NextRetryAt != 0 {
		t.Fatalf("cancelled work changed retry state: %+v", persisted)
	}

	trustCredential := credential.Entry{User: "auditor", Secret: "trust", CredType: "password"}
	if err := database.UpdateAttemptResult(newStoreTestError(
		host.Address, host.ProxyScope, trustCredential, credential.AttemptTrustError, errors.New("host key fingerprint required"),
	)); err != nil {
		t.Fatal(err)
	}
	if err := database.Get(&persisted, `SELECT * FROM host_creds
		WHERE address=? AND proxy_scope=? AND user=? AND secret=?`,
		host.Address, host.ProxyScope, trustCredential.User, trustCredential.Secret); err != nil {
		t.Fatal(err)
	}
	if persisted.Result != "trust_failed" || persisted.AttemptCount != 0 || persisted.NextRetryAt != 0 {
		t.Fatalf("host-key trust failure was not terminal: %+v", persisted)
	}
}

func TestCollectionItemUpsertAndStateValidation(t *testing.T) {
	database := newTransactionTestDB(t)
	if err := database.AddOrUpdateHost(host.Scan{
		Address: "192.0.2.60:22", ProxyScope: "local", Version: "SSH-2.0-test", Fingerprint: "key",
	}); err != nil {
		t.Fatal(err)
	}
	sessionID, err := database.CreateCollectionSession("192.0.2.60:22", "", "root", "default")
	if err != nil {
		t.Fatal(err)
	}
	itemID, err := database.CreateCollectionItem(sessionID, "file", "/tmp/example")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.UpdateCollectionItem(itemID, "failed", 10, "failure"); err != nil {
		t.Fatal(err)
	}
	retriedID, err := database.CreateCollectionItem(sessionID, "file", "/tmp/example")
	if err != nil {
		t.Fatal(err)
	}
	if retriedID != itemID {
		t.Fatalf("retry created item %d instead of reusing %d", retriedID, itemID)
	}
	items, err := database.GetCollectionItems(sessionID)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Status != "running" || items[0].SizeBytes != 0 || items[0].Error != "" {
		t.Fatalf("unexpected reset retry item: %+v", items)
	}
	for _, status := range []string{"pending", "running", "success", "failed", "skipped", "timeout", "cancelled"} {
		if err := database.UpdateCollectionItem(itemID, status, 0, ""); err != nil {
			t.Fatalf("valid collection item status %q was rejected: %v", status, err)
		}
	}

	if err := database.UpdateCollectionSession(sessionID, "unknown", 0, 0, 0, 0); err == nil {
		t.Fatal("invalid collection session status was accepted")
	}
	if err := database.UpdateCollectionSession(sessionID, "running", -1, 0, 0, 0); err == nil {
		t.Fatal("negative collection session counter was accepted")
	}
	if _, err := database.CreateCollectionItem(sessionID, "unknown", "source"); err == nil {
		t.Fatal("invalid collection item type was accepted")
	}
	if err := database.UpdateCollectionItem(itemID, "success", -1, ""); err == nil {
		t.Fatal("negative collection item size was accepted")
	}
	if _, err := database.Exec("UPDATE collection_items SET status='unknown' WHERE id=?", itemID); err == nil {
		t.Fatal("database accepted invalid collection item status")
	}
}

func TestResumingCollectionSessionClearsTerminalMetadata(t *testing.T) {
	database := newTransactionTestDB(t)
	if err := database.AddOrUpdateHost(host.Scan{
		Address: "192.0.2.61:22", ProxyScope: "local", Version: "SSH-2.0-test", Fingerprint: "key",
	}); err != nil {
		t.Fatal(err)
	}
	sessionID, err := database.CreateCollectionSession("192.0.2.61:22", "local", "root", "default")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteCollectionSession(sessionID, "failed", "previous failure"); err != nil {
		t.Fatal(err)
	}
	if err := database.UpdateCollectionSession(sessionID, "running", 0, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	session, err := database.GetCollectionSession(sessionID)
	if err != nil {
		t.Fatal(err)
	}
	if session.Status != "running" || session.CompletedAt != "" || session.Error != "" {
		t.Fatalf("resume retained terminal metadata: %+v", session)
	}
}

func TestCollectionStateMigrationDeduplicatesItems(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "collection-v3.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if _, err := database.conn.Exec(schema); err != nil {
		t.Fatal(err)
	}
	statements := []string{
		`INSERT INTO hosts (address, proxy_scope) VALUES ('192.0.2.70:22', 'local')`,
		`INSERT INTO collection_sessions
		 (id, address, proxy_scope, user, profile, started_at, status)
		 VALUES (1, '192.0.2.70:22', 'local', 'root', 'default', datetime('now'), 'running')`,
		`INSERT INTO collection_items
		 (id, session_id, type, source, status, error, size_bytes)
		 VALUES (1, 1, 'file', '/tmp/example', 'failed', 'old', 10),
		        (2, 1, 'file', '/tmp/example', 'success', NULL, 20)`,
		`PRAGMA user_version = 3`,
	}
	for _, statement := range statements {
		if _, err := database.conn.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.Init(); err != nil {
		t.Fatal(err)
	}
	items, err := database.GetCollectionItems(1)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].ID != 2 || items[0].Status != "success" {
		t.Fatalf("migration did not retain the latest duplicate item: %+v", items)
	}
}

func TestMigrationsRejectNewerSchema(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "future.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if _, err := database.Exec("PRAGMA user_version = 999"); err != nil {
		t.Fatal(err)
	}
	if err := database.Init(); err == nil {
		t.Fatal("database newer than this binary was accepted")
	}
}

func TestScopeIsolationForQueuesAndCollectionState(t *testing.T) {
	database := newTransactionTestDB(t)
	for _, scope := range []string{"scope-a", "scope-b"} {
		version := "SSH-2.0-OpenSSH"
		if scope == "scope-a" {
			version = "SSH-2.0-dropbear"
		}
		if _, err := database.Exec(`INSERT INTO hosts
			(address, proxy_scope, version, fingerprint, seen_first, seen_last)
			VALUES (?, ?, ?, ?, datetime('now'), datetime('now'))`,
			"192.0.2.1:22", scope, version, "fingerprint-"+scope); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := database.Exec(`INSERT INTO credentials (user, secret, cred_type) VALUES ('root', 'secret', 'password')`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`INSERT INTO host_creds
		(address, proxy_scope, user, secret, cred_type, last_tested, result)
		VALUES ('192.0.2.1:22', 'scope-a', 'root', 'secret', 'password', datetime('now'), 'failed')`); err != nil {
		t.Fatal(err)
	}

	if queued, err := database.InitHostCredentials(false, "scope-b", nil); err != nil {
		t.Fatal(err)
	} else if queued != 1 {
		t.Fatalf("scope-a result suppressed scope-b queue: queued %d, want 1", queued)
	}
	queue, err := database.GetQueue(false, false, "scope-b", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(queue) != 1 || queue[0].ProxyScope != "scope-b" || queue[0].HostFingerprint != "fingerprint-scope-b" {
		t.Fatalf("unexpected scope-b queue: %+v", queue)
	}

	if _, err := database.Exec(`UPDATE host_creds SET result='exec' WHERE proxy_scope IN ('scope-a', 'scope-b')`); err != nil {
		t.Fatal(err)
	}
	firstSession, err := database.CreateCollectionSession("192.0.2.1:22", "scope-a", "root", "default")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteCollectionSession(firstSession, "failed", "failure"); err != nil {
		t.Fatal(err)
	}
	secondSession, err := database.CreateCollectionSession("192.0.2.1:22", "scope-a", "root", "default")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteCollectionSession(secondSession, "completed", ""); err != nil {
		t.Fatal(err)
	}

	uncollected, err := database.GetPendingCollectionTargets("")
	if err != nil {
		t.Fatal(err)
	}
	if len(uncollected) != 1 || uncollected[0].ProxyScope != "scope-b" {
		t.Fatalf("collection state leaked across scopes: %+v", uncollected)
	}
	failed, err := database.GetFailedCollectionTargets("")
	if err != nil {
		t.Fatal(err)
	}
	if len(failed) != 0 {
		t.Fatalf("older failed session was selected instead of latest session: %+v", failed)
	}

	if _, err := database.Exec(`INSERT INTO host_changes (time, address, proxy_scope, type, old, new)
		VALUES (datetime('now'), '192.0.2.1:22', 'scope-a', 'version', 'old', 'new'),
		       (datetime('now'), '192.0.2.1:22', 'scope-b', 'version', 'old', 'new')`); err != nil {
		t.Fatal(err)
	}
	selected, err := database.FindHostsByBanner("dropbear", "scope-a")
	if err != nil {
		t.Fatal(err)
	}
	deleted, err := database.DeleteSelectedHosts(context.Background(), selected)
	if err != nil {
		t.Fatal(err)
	}
	if deleted != 1 {
		t.Fatalf("deleted %d scoped hosts, want 1", deleted)
	}
	for _, table := range []string{"hosts", "host_creds", "host_changes"} {
		var scopeBRows int
		if err := database.Get(&scopeBRows, "SELECT COUNT(*) FROM "+table+" WHERE address=? AND proxy_scope='scope-b'", "192.0.2.1:22"); err != nil {
			t.Fatal(err)
		}
		if scopeBRows == 0 {
			t.Fatalf("scoped banner deletion removed scope-b rows from %s", table)
		}
	}
}

func TestListCollectionSessionsFiltersProxyScope(t *testing.T) {
	database := newTransactionTestDB(t)
	for _, scope := range []string{"scope-a", "scope-b"} {
		if err := database.AddOrUpdateHost(host.Scan{
			Address: "192.0.2.10:22", ProxyScope: scope, Version: "SSH-2.0-test", Fingerprint: "key-" + scope,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := database.CreateCollectionSession("192.0.2.10:22", scope, "root", "default"); err != nil {
			t.Fatal(err)
		}
	}

	all, err := database.ListCollectionSessions("192.0.2.10:22", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("got %d sessions across all scopes, want 2", len(all))
	}

	scoped, err := database.ListCollectionSessions("192.0.2.10:22", "scope-b", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(scoped) != 1 || scoped[0].ProxyScope != "scope-b" {
		t.Fatalf("unexpected scoped sessions: %+v", scoped)
	}
}

func TestBareIPv6CredentialLookupMatchesStoredEndpoint(t *testing.T) {
	database := newTransactionTestDB(t)
	endpoint := "[2001:db8::10]:2222"
	if err := database.AddOrUpdateHost(host.Scan{
		Address: endpoint, ProxyScope: "edge", Version: "SSH-2.0-test", Fingerprint: "key",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`INSERT INTO host_creds
		(address, proxy_scope, user, secret, cred_type, result, last_tested)
		VALUES (?, 'edge', 'root', 'secret', 'password', 'exec', datetime('now'))`, endpoint); err != nil {
		t.Fatal(err)
	}

	scopes, err := database.GetHostScopes("2001:0db8::10")
	if err != nil {
		t.Fatal(err)
	}
	if len(scopes) != 1 || scopes[0] != "edge" {
		t.Fatalf("unexpected IPv6 scopes: %v", scopes)
	}
	access, err := database.GetHighestPrivilegeCredential("2001:0db8::10", "edge")
	if err != nil {
		t.Fatal(err)
	}
	if access.Address != endpoint {
		t.Fatalf("got endpoint %q, want %q", access.Address, endpoint)
	}
}

func TestDeleteSelectedHostsRollsBackWholeSelection(t *testing.T) {
	database := newTransactionTestDB(t)
	for _, address := range []string{"192.0.2.1:22", "192.0.2.2:22"} {
		if err := database.AddOrUpdateHost(host.Scan{Address: address, ProxyScope: "local", Version: "SSH-test", Fingerprint: "key"}); err != nil {
			t.Fatal(err)
		}
		if _, err := database.Exec(`INSERT INTO host_creds (address, proxy_scope, user, secret) VALUES (?, 'local', 'root', 'secret')`, address); err != nil {
			t.Fatal(err)
		}
	}
	hosts, err := database.FindHostsByBanner("SSH", "local")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`CREATE TRIGGER reject_second_host BEFORE DELETE ON hosts
		WHEN OLD.address = '192.0.2.2:22' BEGIN SELECT RAISE(ABORT, 'injected failure'); END`); err != nil {
		t.Fatal(err)
	}
	count, err := database.DeleteSelectedHosts(context.Background(), hosts)
	if err == nil || count != 0 {
		t.Fatalf("count = %d, error = %v", count, err)
	}
	for _, table := range []string{"hosts", "host_creds"} {
		var rows int
		if err := database.Get(&rows, "SELECT COUNT(*) FROM "+table); err != nil {
			t.Fatal(err)
		}
		if rows != 2 {
			t.Fatalf("rollback retained %d rows in %s, want 2", rows, table)
		}
	}
	if _, err := database.Exec("DROP TRIGGER reject_second_host"); err != nil {
		t.Fatal(err)
	}
	count, err = database.DeleteSelectedHosts(context.Background(), hosts)
	if err != nil || count != 2 {
		t.Fatalf("count = %d, error = %v", count, err)
	}
}

func TestDeleteSelectedCredentialsRollsBackWholeSelection(t *testing.T) {
	database := newTransactionTestDB(t)
	if err := database.AddOrUpdateHost(host.Scan{Address: "192.0.2.1:22", ProxyScope: "local", Fingerprint: "key"}); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []credential.Secret{"first", "second"} {
		if _, err := database.AddCredential(credential.Entry{User: "root", Secret: secret}); err != nil {
			t.Fatal(err)
		}
		if _, err := database.Exec(`INSERT INTO host_creds (address, proxy_scope, user, secret)
			VALUES ('192.0.2.1:22', 'local', 'root', ?)`, secret.Reveal()); err != nil {
			t.Fatal(err)
		}
	}
	credentials, err := database.GetAllCredentials()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`CREATE TRIGGER reject_second_credential BEFORE DELETE ON credentials
		WHEN OLD.secret = 'second' BEGIN SELECT RAISE(ABORT, 'injected failure'); END`); err != nil {
		t.Fatal(err)
	}
	count, err := database.DeleteSelectedCredentials(context.Background(), credentials)
	if err == nil || count != 0 {
		t.Fatalf("count = %d, error = %v", count, err)
	}
	for _, table := range []string{"credentials", "host_creds"} {
		var rows int
		if err := database.Get(&rows, "SELECT COUNT(*) FROM "+table); err != nil {
			t.Fatal(err)
		}
		if rows != 2 {
			t.Fatalf("rollback retained %d rows in %s, want 2", rows, table)
		}
	}
	if _, err := database.Exec("DROP TRIGGER reject_second_credential"); err != nil {
		t.Fatal(err)
	}
	// Duplicate selectors must not inflate the reported deletion count.
	credentials = append(credentials, credentials[0])
	count, err = database.DeleteSelectedCredentials(context.Background(), credentials)
	if err != nil || count != 2 {
		t.Fatalf("count = %d, error = %v", count, err)
	}
	var remaining int
	if err := database.Get(&remaining, "SELECT COUNT(*) FROM host_creds"); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatal("successful deletion retained access records")
	}
}

func TestSelectedDeletionHonorsCancellation(t *testing.T) {
	database := newTransactionTestDB(t)
	if err := database.AddOrUpdateHost(host.Scan{Address: "192.0.2.1:22", ProxyScope: "local", Fingerprint: "key"}); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AddCredential(credential.Entry{User: "root", Secret: "secret"}); err != nil {
		t.Fatal(err)
	}
	hosts, err := database.GetHosts()
	if err != nil {
		t.Fatal(err)
	}
	credentials, err := database.GetAllCredentials()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if count, err := database.DeleteSelectedHosts(ctx, hosts); count != 0 || !errors.Is(err, context.Canceled) {
		t.Fatalf("count = %d, error = %v", count, err)
	}
	if count, err := database.DeleteSelectedCredentials(ctx, credentials); count != 0 || !errors.Is(err, context.Canceled) {
		t.Fatalf("count = %d, error = %v", count, err)
	}
	if credentialCount(t, database) != 1 {
		t.Fatal("canceled deletion removed credentials")
	}
	remaining, err := database.GetHosts()
	if err != nil || len(remaining) != 1 {
		t.Fatalf("canceled deletion changed hosts: %v", err)
	}
}

func TestSelectedHostDeletionCascadesOnlyInSelectedScope(t *testing.T) {
	database := newTransactionTestDB(t)
	for _, scope := range []string{"local", "jump"} {
		if err := database.AddOrUpdateHost(host.Scan{Address: "192.0.2.1:22", ProxyScope: scope, Fingerprint: "key"}); err != nil {
			t.Fatal(err)
		}
		if _, err := database.Exec(`INSERT INTO host_creds (address, proxy_scope, user, secret) VALUES ('192.0.2.1:22', ?, 'root', 'secret')`, scope); err != nil {
			t.Fatal(err)
		}
		if _, err := database.Exec(`INSERT INTO host_changes (time, address, proxy_scope, type) VALUES (1, '192.0.2.1:22', ?, 'version')`, scope); err != nil {
			t.Fatal(err)
		}
		session, err := database.CreateCollectionSession("192.0.2.1:22", scope, "root", "default")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := database.CreateCollectionItem(session, "file", "/tmp/example"); err != nil {
			t.Fatal(err)
		}
	}
	selected, err := database.FindHostsByAddress("192.0.2.1", "local")
	if err != nil {
		t.Fatal(err)
	}
	count, err := database.DeleteSelectedHosts(context.Background(), selected)
	if err != nil || count != 1 {
		t.Fatalf("count = %d, error = %v", count, err)
	}
	for _, table := range []string{"hosts", "host_creds", "host_changes", "collection_sessions", "collection_items"} {
		var remaining int
		if err := database.Get(&remaining, "SELECT COUNT(*) FROM "+table); err != nil {
			t.Fatal(err)
		}
		if remaining != 1 {
			t.Fatalf("remaining %s rows = %d, want 1", table, remaining)
		}
	}
}
