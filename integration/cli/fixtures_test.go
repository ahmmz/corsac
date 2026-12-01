package cli_test

import (
	"testing"

	"github.com/ahmmz/corsac/internal/workspace"
)

func addHost(t *testing.T, data *workspace.Store, address, scope, version, fingerprint string) {
	t.Helper()
	if _, err := data.DB.Exec(`INSERT INTO hosts (address, proxy_scope, version, fingerprint, seen_first, seen_last) VALUES (?, ?, ?, ?, datetime('now'), datetime('now'))`, address, scope, version, fingerprint); err != nil {
		t.Fatal(err)
	}
}
