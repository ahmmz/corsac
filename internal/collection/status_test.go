package collection

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/ahmmz/corsac/internal/config"
	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/host"
	"github.com/ahmmz/corsac/internal/remote"
	"github.com/ahmmz/corsac/internal/store/storetest"
	"github.com/ahmmz/corsac/internal/testfixture"
	"github.com/ahmmz/corsac/internal/workspace"
)

type collectionCancelDialer struct {
	*testfixture.PipeDialer
	cancel context.CancelFunc
}

func (d collectionCancelDialer) DialTimeout(string, string, time.Duration) (net.Conn, error) {
	d.cancel()
	return nil, context.Canceled
}

func TestCollectionResultStatusMatchesStoredOutcome(t *testing.T) {
	for _, tc := range []struct {
		name, credentialType, want string
		cancel, rejectFinalization bool
	}{
		{name: "connection failed", credentialType: "password", want: "failed"},
		{name: "credential setup failed", credentialType: "invalid", want: "failed"},
		{name: "cancelled during connection", credentialType: "password", cancel: true, want: "cancelled"},
		{name: "outcome not recorded", credentialType: "password", rejectFinalization: true, want: "unknown"},
		{name: "credential outcome not recorded", credentialType: "invalid", rejectFinalization: true, want: "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, err := workspace.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.DB.Close() })
			access := credential.Access{Address: "test.example:22", ProxyScope: "local", User: "test", CredType: tc.credentialType, Secret: "test", Record: host.Record{Fingerprint: "test-key"}}
			if err := store.DB.AddOrUpdateHost(host.Scan{Address: access.Address, Fingerprint: access.Fingerprint}); err != nil {
				t.Fatal(err)
			}
			if tc.rejectFinalization {
				if _, err := store.DB.Exec(`CREATE TRIGGER reject_outcome BEFORE UPDATE ON collection_sessions WHEN NEW.status != 'running' BEGIN SELECT RAISE(ABORT, 'outcome write failed'); END`); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var dialer remote.Dialer = &testfixture.PipeDialer{DialError: errors.New("connection refused")}
			if tc.cancel {
				dialer = collectionCancelDialer{PipeDialer: &testfixture.PipeDialer{}, cancel: cancel}
			}
			result := New(store, dialer).collectTarget(ctx, access, &config.Profile{Name: "test"}, "")
			if result.Success || result.Status != tc.want || result.Error == nil || result.SessionID == 0 {
				t.Fatalf("result=%+v, want non-success status %s with saved session", result, tc.want)
			}
			if result.FailedCount != 0 {
				t.Fatalf("pre-item failure counted failed items: %+v", result)
			}
			session, err := store.DB.GetCollectionSession(result.SessionID)
			if err != nil {
				t.Fatal(err)
			}
			if tc.rejectFinalization {
				if session.Status != "running" || !strings.Contains(result.Error.Error(), "outcome write failed") {
					t.Fatalf("unknown result claimed a recorded final state: %+v, %+v", result, session)
				}
			} else if session.Status != result.Status {
				t.Fatalf("result status %s differs from stored status %s", result.Status, session.Status)
			}
			if tc.cancel && !errors.Is(result.Error, context.Canceled) {
				t.Fatalf("cancellation identity lost: %v", result.Error)
			}
		})
	}
}

func TestCollectionResultStatusBeforeSessionCreation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	access := &credential.Access{Address: "test.example:22"}
	result, err := New(nil, nil).CollectHost(ctx, access, &config.Profile{Name: "test"}, nil, "", 0)
	if !errors.Is(err, context.Canceled) || result.Status != "cancelled" || result.SessionID != 0 || !errors.Is(result.Error, err) {
		t.Fatalf("pre-session cancellation: %+v, %v", result, err)
	}

	store, err := workspace.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.DB.Close() })
	if _, err := store.DB.Exec(`CREATE TRIGGER reject_session BEFORE INSERT ON collection_sessions BEGIN SELECT RAISE(ABORT, 'session creation failed'); END`); err != nil {
		t.Fatal(err)
	}
	result, err = New(store, nil).CollectHost(context.Background(), access, &config.Profile{Name: "test"}, nil, "", 0)
	if err == nil || result.Status != "failed" || result.SessionID != 0 || !errors.Is(result.Error, err) {
		t.Fatalf("pre-session failure: %+v, %v", result, err)
	}
}

func TestFinishCollectionSessionReturnsOnlyCommittedSummary(t *testing.T) {
	database := storetest.OpenDB(t)
	if err := database.AddOrUpdateHost(host.Scan{Address: "test.example:22", Fingerprint: "test-key"}); err != nil {
		t.Fatal(err)
	}
	service := New(&workspace.Store{DB: database}, nil)
	for _, status := range []string{"failed", "cancelled"} {
		sessionID, err := database.CreateCollectionSession("test.example:22", "local", "test", "test")
		if err != nil {
			t.Fatal(err)
		}
		summary, err := service.finishCollectionSession(sessionID, status, "forced outcome")
		if err != nil || summary.Status != status || summary.Total != 0 {
			t.Fatalf("forced status: %+v, %v", summary, err)
		}
	}

	sessionID, err := database.CreateCollectionSession("test.example:22", "local", "test", "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateCollectionItem(sessionID, "file", "/tmp/pending"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`CREATE TRIGGER reject_outcome BEFORE UPDATE ON collection_sessions BEGIN SELECT RAISE(ABORT, 'outcome write failed'); END`); err != nil {
		t.Fatal(err)
	}
	summary, err := service.finishCollectionSession(sessionID, "failed", "failure")
	if err == nil || summary != (ItemSummary{}) {
		t.Fatalf("rolled-back summary escaped: %+v, %v", summary, err)
	}
	items, err := database.GetCollectionItems(sessionID)
	if err != nil || len(items) != 1 || items[0].Status != "running" {
		t.Fatalf("failed finalization did not roll back item changes: %+v, %v", items, err)
	}
}
