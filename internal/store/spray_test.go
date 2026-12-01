package store

import (
	"testing"
	"time"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/host"
	"github.com/ahmmz/corsac/internal/target"
)

// TestDefaultQueueSkipsOnlyPrivilegedHosts checks the privilege-aware default
// queue. A host is skipped by the default queue only once it has a root or sudo
// result. A host with an ordinary success or only rejections keeps serving its
// pending credentials. sprayAll always serves pending credentials on any host.
func TestDefaultQueueSkipsOnlyPrivilegedHosts(t *testing.T) {
	for _, tc := range []struct {
		name     string
		priv     credential.Privilege
		rejected bool
	}{
		{name: "root", priv: credential.Privilege{IsRoot: true}},
		{name: "sudo", priv: credential.Privilege{HasSudo: true}},
		{name: "ordinary access"},
		{name: "rejected", rejected: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newTransactionTestDB(t)
			host := host.Scan{Address: "192.0.2.1:22", ProxyScope: target.LocalScopeID, Fingerprint: "test-key"}
			if err := db.AddOrUpdateHost(host); err != nil {
				t.Fatal(err)
			}
			tested := credential.Entry{User: "tested", Secret: "secret", CredType: "password"}
			pending := credential.Entry{User: "pending", Secret: "secret", CredType: "password"}
			added := credential.Entry{User: "new", Secret: "secret", CredType: "password"}
			for _, cred := range []credential.Entry{tested, pending} {
				if _, err := db.AddCredential(cred); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := db.InitHostCredentials(false, target.LocalScopeID, nil); err != nil {
				t.Fatal(err)
			}
			checkQueue := func(all bool, filters []credential.Entry, wantUsers ...string) {
				t.Helper()
				queue, err := db.GetQueue(false, all, target.LocalScopeID, filters)
				if err != nil {
					t.Fatal(err)
				}
				count, err := db.GetQueueSize(false, all, target.LocalScopeID, filters)
				if err != nil {
					t.Fatal(err)
				}
				if count != len(queue) || len(queue) != len(wantUsers) {
					t.Fatalf("all=%v: count=%d queue=%d, want %d", all, count, len(queue), len(wantUsers))
				}
				users := make(map[string]bool)
				for _, cred := range queue {
					if cred.Result != "" {
						t.Fatalf("completed test queued again: %+v", cred)
					}
					users[cred.User] = true
				}
				for _, user := range wantUsers {
					if !users[user] {
						t.Fatalf("missing pending user %q", user)
					}
				}
			}
			checkQueue(false, nil, tested.User, pending.User)
			result := newStoreTestSuccess(host.Address, target.LocalScopeID, tested, "exec", tc.priv)
			if tc.rejected {
				result = newStoreTestRejected(host.Address, target.LocalScopeID, tested)
			}
			if err := db.UpdateAttemptResult(result); err != nil {
				t.Fatal(err)
			}
			if _, err := db.AddCredential(added); err != nil {
				t.Fatal(err)
			}
			if _, err := db.InitHostCredentials(false, target.LocalScopeID, nil); err != nil {
				t.Fatal(err)
			}

			// A host is done only once a credential gives root or sudo. The default
			// queue keeps the pending credentials on a host whose only result is an
			// ordinary success or a rejection. It skips a host with a root or sudo
			// result
			privileged := tc.priv.IsRoot || tc.priv.HasSudo
			if privileged {
				checkQueue(false, nil)
			} else {
				checkQueue(false, nil, pending.User, added.User)
			}

			if _, err := db.InitHostCredentials(true, target.LocalScopeID, nil); err != nil {
				t.Fatal(err)
			}
			// sprayAll serves every pending credential on any host
			checkQueue(true, nil, pending.User, added.User)
			checkQueue(true, []credential.Entry{added}, added.User)

			retest, err := db.GetRetestQueue(target.LocalScopeID)
			if err != nil {
				t.Fatal(err)
			}
			if tc.rejected {
				if len(retest) != 0 {
					t.Fatal("retest included rejected credentials")
				}
			} else if len(retest) != 1 || retest[0].User != tested.User {
				t.Fatalf("retest must select only previously valid credentials: %+v", retest)
			}
		})
	}
}

// TestDefaultQueueServesDuePendingCredential is the regression test for the
// pending-retry gap. A host has one rejected credential and one credential that
// an earlier run pending (result empty, retry time in the past). The default
// queue must Serve the due pending credential, because the host has no
// privileged result yet. Before the fix, any logged result on the host hid the
// pending credential and it was never retried.
func TestDefaultQueueServesDuePendingCredential(t *testing.T) {
	db := newTransactionTestDB(t)
	// Use a movable clock. The pending schedules a retry in the future, so
	// advance the clock past it to make the pending credential due.
	now := time.Now()
	db.retryPolicy = RetryPolicy{InitialDelay: time.Minute, MaxDelay: time.Minute, Multiplier: 1, Now: func() time.Time { return now }}

	host := host.Scan{Address: "192.0.2.1:22", ProxyScope: target.LocalScopeID, Fingerprint: "test-key"}
	if err := db.AddOrUpdateHost(host); err != nil {
		t.Fatal(err)
	}
	rejectedCred := credential.Entry{User: "wrong", Secret: "secret", CredType: "password"}
	pendingCred := credential.Entry{User: "valid", Secret: "secret", CredType: "password"}
	for _, cred := range []credential.Entry{rejectedCred, pendingCred} {
		if _, err := db.AddCredential(cred); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.InitHostCredentials(false, target.LocalScopeID, nil); err != nil {
		t.Fatal(err)
	}

	// One credential is rejected, the other is pending
	if err := db.UpdateAttemptResult(newStoreTestRejected(host.Address, target.LocalScopeID, rejectedCred)); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateAttemptResult(newStoreTestUntested(host.Address, target.LocalScopeID, pendingCred)); err != nil {
		t.Fatal(err)
	}

	// Move the clock past the scheduled retry, so the pending credential is due.
	now = now.Add(2 * time.Minute)

	queue, err := db.GetQueue(false, false, target.LocalScopeID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(queue) != 1 || queue[0].User != pendingCred.User {
		t.Fatalf("default queue must serve the due pending credential, got %+v", queue)
	}
}
