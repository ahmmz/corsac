package store

import (
	"testing"

	"github.com/ahmmz/corsac/internal/host"
)

func TestCollectionSessionCredentialUsesExactIdentityAndOldestMatch(t *testing.T) {
	database := newTransactionTestDB(t)
	for _, h := range []struct{ address, scope string }{
		{"192.0.2.1:22", "local"}, {"192.0.2.1:2222", "local"}, {"192.0.2.1:22", "jump:22"},
	} {
		if err := database.AddOrUpdateHost(host.Scan{Address: h.address, ProxyScope: h.scope}); err != nil {
			t.Fatal(err)
		}
	}
	for _, row := range []struct{ address, scope, user, secret, tested string }{
		{"192.0.2.1:22", "local", "root", "later", "2026-10-13 12:00:00"},
		{"192.0.2.1:22", "local", "root", "earlier", "2026-10-12 12:00:00"},
		{"192.0.2.1:2222", "local", "root", "other-port", "2026-10-11 12:00:00"},
		{"192.0.2.1:22", "jump:22", "root", "other-scope", "2026-10-10 12:00:00"},
		{"192.0.2.1:22", "local", "admin", "other-user", "2026-10-09 12:00:00"},
	} {
		if _, err := database.Exec(`INSERT INTO host_creds
			(address, proxy_scope, user, secret, cred_type, last_tested, result)
			VALUES (?, ?, ?, ?, 'password', ?, 'exec')`, row.address, row.scope, row.user, row.secret, row.tested); err != nil {
			t.Fatal(err)
		}
	}
	session := CollectionSession{Address: "192.0.2.1:22", ProxyScope: "local", User: "root"}
	credential, err := database.GetCollectionSessionCredential(session)
	if err != nil || credential.Secret.Reveal() != "earlier" {
		t.Fatalf("exact session lookup did not select its oldest matching credential: %v", err)
	}
	for _, missing := range []CollectionSession{
		{Address: "192.0.2.1", ProxyScope: "local", User: "root"},
		{Address: session.Address, ProxyScope: "", User: "root"},
		{Address: session.Address, ProxyScope: "local", User: "missing"},
	} {
		if _, err := database.GetCollectionSessionCredential(missing); err == nil {
			t.Fatalf("nonmatching identity accepted: %+v", missing)
		}
	}
}
