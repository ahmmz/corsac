// Package storetest provides temporary SQLite stores and attempt fixtures for tests.
package storetest

import (
	"path/filepath"
	"testing"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/store"
)

// OpenDB opens and migrates a temporary SQLite store tied to t's lifetime.
func OpenDB(t *testing.T) *store.DB {
	t.Helper()
	database, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if err := database.Init(); err != nil {
		t.Fatal(err)
	}
	return database
}

// Attempt satisfies store.DB.UpdateAttemptResult for accepted test credentials.
type Attempt struct {
	address   string
	scope     string
	entry     credential.Entry
	level     string
	privilege credential.Privilege
}

func (a Attempt) Addr() string { return a.address }

func (a Attempt) ProxyScope() string { return a.scope }

func (a Attempt) Credential() credential.Entry { return a.entry }

func (a Attempt) Status() credential.AttemptStatus { return credential.AttemptAccepted }

func (a Attempt) Access() (string, credential.Privilege, bool) {
	return a.level, a.privilege, true
}

func (a Attempt) Error() error { return nil }

// AcceptedAttempt constructs an accepted authentication outcome for store tests.
func AcceptedAttempt(address, scope string, entry credential.Entry, level string, privilege credential.Privilege) Attempt {
	return Attempt{address: address, scope: scope, entry: entry, level: level, privilege: privilege}
}
