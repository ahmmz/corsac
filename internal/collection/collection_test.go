package collection

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ahmmz/corsac/internal/config"
	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/files"
	"github.com/ahmmz/corsac/internal/host"
	"github.com/ahmmz/corsac/internal/remote"
	"github.com/ahmmz/corsac/internal/store"
	"github.com/ahmmz/corsac/internal/store/storetest"
	"github.com/ahmmz/corsac/internal/testfixture"
	"github.com/ahmmz/corsac/internal/workspace"
)

func TestSummarizeCollectionItemsDerivesSessionStatus(t *testing.T) {
	tests := []struct {
		name       string
		items      []store.CollectionItem
		wantStatus string
		wantBytes  int64
	}{
		{name: "empty plan", wantStatus: "completed"},
		{
			name:       "all completed",
			items:      []store.CollectionItem{{Status: "success", SizeBytes: 10}, {Status: "skipped"}},
			wantStatus: "completed",
			wantBytes:  10,
		},
		{name: "all failed", items: []store.CollectionItem{{Status: "failed"}, {Status: "failed"}}, wantStatus: "failed"},
		{name: "timeout", items: []store.CollectionItem{{Status: "timeout"}}, wantStatus: "failed"},
		{name: "cancelled", items: []store.CollectionItem{{Status: "cancelled"}}, wantStatus: "cancelled"},
		{name: "success then cancelled", items: []store.CollectionItem{{Status: "success"}, {Status: "cancelled"}}, wantStatus: "cancelled"},
		{name: "mixed success and failure", items: []store.CollectionItem{{Status: "success"}, {Status: "failed"}}, wantStatus: "partial"},
		{name: "skipped and failed", items: []store.CollectionItem{{Status: "skipped"}, {Status: "failed"}}, wantStatus: "partial"},
		{name: "only pending", items: []store.CollectionItem{{Status: "pending"}}, wantStatus: "failed"},
		{name: "only running", items: []store.CollectionItem{{Status: "running"}}, wantStatus: "failed"},
		{name: "success and pending", items: []store.CollectionItem{{Status: "success"}, {Status: "pending"}}, wantStatus: "partial"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			summary := SummarizeItems(test.items)
			if summary.Status != test.wantStatus || summary.Bytes != test.wantBytes {
				t.Fatalf("got status=%q bytes=%d, want status=%q bytes=%d",
					summary.Status, summary.Bytes, test.wantStatus, test.wantBytes)
			}
		})
	}
}

func TestSummarizeCollectionItemsCountsUnfinishedItemsAsFailures(t *testing.T) {
	items := []store.CollectionItem{
		{Status: "success", SizeBytes: 10},
		{Status: "failed", SizeBytes: 20},
		{Status: "timeout"}, {Status: "cancelled"}, {Status: "skipped"},
		{Status: "pending"}, {Status: "running"}, {Status: "unknown"},
	}
	want := ItemSummary{
		Status: "cancelled", Total: 8, Success: 1, Failed: 6,
		Skipped: 1, Pending: 1, Running: 1, TimedOut: 1, Cancelled: 1, Bytes: 10,
	}
	if got := SummarizeItems(items); got != want {
		t.Fatalf("summary=%+v, want %+v", got, want)
	}
}

func TestSummarizeCollectionSessionsPreservesScopesAndEmptyJSON(t *testing.T) {
	view := SummarizeSessions([]store.CollectionSession{
		{Address: "192.0.2.1:22", ProxyScope: "local", Profile: "default", Status: "partial", TotalItems: 3, SuccessCount: 2, FailedCount: 1, TotalBytes: 10},
		{Address: "192.0.2.1:22", ProxyScope: "jump:22", Profile: "default", Status: "cancelled", TotalItems: 1, FailedCount: 1},
	})
	if view.Totals != (Totals{Sessions: 2, Items: 4, Succeeded: 2, Failed: 2, Bytes: 10}) ||
		view.Statuses["partial"] != 1 || view.Statuses["cancelled"] != 1 || view.Profiles["default"] != 2 ||
		len(view.Hosts) != 2 || view.Hosts["192.0.2.1:22 (scope: local)"] != 1 || view.Hosts["192.0.2.1:22 (scope: jump:22)"] != 1 {
		t.Fatalf("summary lost counts or scope identities: %+v", view)
	}
	encoded, err := json.Marshal(SummarizeSessions(nil))
	if err != nil {
		t.Fatal(err)
	}
	const empty = `{"sessions":[],"totals":{"sessions":0,"items":0,"succeeded":0,"failed":0,"bytes":0},"statuses":{},"hosts":{},"profiles":{}}`
	if string(encoded) != empty {
		t.Fatalf("empty summary=%s, want %s", encoded, empty)
	}
}

func TestFinishCollectionSessionPersistsDerivedAndForcedStatus(t *testing.T) {
	database := storetest.OpenDB(t)
	if err := database.AddOrUpdateHost(host.Scan{
		Address: "192.0.2.90:22", ProxyScope: "local", Version: "SSH-2.0-test", Fingerprint: "key",
	}); err != nil {
		t.Fatal(err)
	}
	service := New(&workspace.Store{DB: database}, remote.NewDirectDialer())

	partialSession, err := database.CreateCollectionSession("192.0.2.90:22", "local", "root", "default")
	if err != nil {
		t.Fatal(err)
	}
	for index, status := range []string{"success", "failed"} {
		itemID, err := database.CreateCollectionItem(partialSession, "file", fmt.Sprintf("/tmp/item-%d", index))
		if err != nil {
			t.Fatal(err)
		}
		if err := database.UpdateCollectionItem(itemID, status, int64(index+1), ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := service.finishCollectionSession(partialSession, "", ""); err != nil {
		t.Fatal(err)
	}
	partial, err := database.GetCollectionSession(partialSession)
	if err != nil {
		t.Fatal(err)
	}
	if partial.Status != "partial" || partial.TotalItems != 2 || partial.SuccessCount != 1 || partial.FailedCount != 1 {
		t.Fatalf("unexpected persisted partial session: %+v", partial)
	}

	cancelledSession, err := database.CreateCollectionSession("192.0.2.90:22", "local", "root", "default")
	if err != nil {
		t.Fatal(err)
	}
	itemID, err := database.CreateCollectionItem(cancelledSession, "command", "id")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.UpdateCollectionItem(itemID, "success", 5, ""); err != nil {
		t.Fatal(err)
	}
	activeItemID, err := database.CreateCollectionItem(cancelledSession, "file", "/tmp/active")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.finishCollectionSession(cancelledSession, "cancelled", "operation cancelled"); err != nil {
		t.Fatal(err)
	}
	cancelled, err := database.GetCollectionSession(cancelledSession)
	if err != nil {
		t.Fatal(err)
	}
	if cancelled.Status != "cancelled" || cancelled.TotalItems != 2 || cancelled.SuccessCount != 1 || cancelled.FailedCount != 1 {
		t.Fatalf("unexpected persisted cancelled session: %+v", cancelled)
	}
	items, err := database.GetCollectionItems(cancelledSession)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range items {
		if item.ID == activeItemID && item.Status != "cancelled" {
			t.Fatalf("active item was not cancelled: %+v", item)
		}
	}

	failedSession, err := database.CreateCollectionSession("192.0.2.90:22", "local", "root", "default")
	if err != nil {
		t.Fatal(err)
	}
	failedItemID, err := database.CreateCollectionItem(failedSession, "directory", "/tmp/running")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.finishCollectionSession(failedSession, "", ""); err != nil {
		t.Fatal(err)
	}
	failedItems, err := database.GetCollectionItems(failedSession)
	if err != nil {
		t.Fatal(err)
	}
	if len(failedItems) != 1 || failedItems[0].ID != failedItemID || failedItems[0].Status != "failed" {
		t.Fatalf("stranded running item was not failed during finalization: %+v", failedItems)
	}
}

func TestCollectionSeparatesEvidenceAndResumesRecordedDirectory(t *testing.T) {
	store, err := workspace.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.DB.Close() })
	dialer, fingerprint := testfixture.TransferDialer(t, false)
	service := New(store, dialer)
	remoteDir := t.TempDir()
	file, missing := filepath.Join(remoteDir, "evidence"), filepath.Join(remoteDir, "missing")
	if err := os.WriteFile(file, []byte("first session"), 0600); err != nil {
		t.Fatal(err)
	}
	profile := &config.Profile{Name: "test", Files: []config.FileTarget{{Path: file}, {Path: missing}}}
	base := t.TempDir()
	var sessions []*Result
	for _, scope := range []string{"jump-a:22", "jump-b:22", "jump-a:22"} {
		access := credential.Access{Address: "test.example:22", ProxyScope: scope, User: "test", CredType: "password", Secret: "test", Record: host.Record{Fingerprint: fingerprint}}
		if err := store.DB.AddOrUpdateHost(host.Scan{Address: access.Address, ProxyScope: scope, Fingerprint: fingerprint}); err != nil {
			t.Fatal(err)
		}
		config, err := remote.SSHConfigForCredential(access)
		if err != nil {
			t.Fatal(err)
		}
		result, err := service.CollectHost(context.Background(), &access, profile, config, base, 0)
		if err != nil || !result.Success || result.Status != "completed" || result.FailedCount != 0 || result.SkippedCount != 1 {
			t.Fatalf("completed result with one skipped missing file: %+v, error: %v", result, err)
		}
		session, err := store.DB.GetCollectionSession(result.SessionID)
		if err != nil || session.Status != result.Status {
			t.Fatalf("result differs from stored session: %+v, %v", session, err)
		}
		for _, previous := range sessions {
			if previous.OutputDir == result.OutputDir {
				t.Fatal("collection sessions share evidence paths")
			}
		}
		sessions = append(sessions, result)
	}
	if err := os.WriteFile(file, []byte("changed on remote"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(missing, []byte("recovered"), 0600); err != nil {
		t.Fatal(err)
	}
	access := credential.Access{Address: "test.example:22", ProxyScope: "jump-a:22", User: "test", CredType: "password", Secret: "test", Record: host.Record{Fingerprint: fingerprint}}
	config, err := remote.SSHConfigForCredential(access)
	if err != nil {
		t.Fatal(err)
	}
	resumed, err := service.CollectHost(context.Background(), &access, profile, config, t.TempDir(), sessions[0].SessionID)
	if err != nil || !resumed.Success || resumed.Status != "completed" || resumed.OutputDir != sessions[0].OutputDir {
		t.Fatalf("resume: %+v, %v", resumed, err)
	}
	for _, result := range sessions {
		path, err := files.LocalPathForRemote(filepath.Join(result.OutputDir, "files"), file)
		if err != nil {
			t.Fatal(err)
		}
		content, err := os.ReadFile(path) //nolint:gosec // Path belongs to this test's collection output.
		if err != nil || string(content) != "first session" {
			t.Fatalf("saved evidence changed: %q, %v", content, err)
		}
	}
	session, err := store.DB.GetCollectionSession(resumed.SessionID)
	if err != nil || session.Status != "completed" || session.OutputDir != resumed.OutputDir {
		t.Fatalf("stored outcome: %+v, %v", session, err)
	}
}

func TestCollectHostReportsPerItemProgress(t *testing.T) {
	store, err := workspace.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.DB.Close() })
	dialer, fingerprint := testfixture.TransferDialer(t, false)
	access := credential.Access{Address: "test.example:22", ProxyScope: "local", User: "test", CredType: "password", Secret: "test", Record: host.Record{Fingerprint: fingerprint}}
	if err := store.DB.AddOrUpdateHost(host.Scan{Address: access.Address, Fingerprint: fingerprint}); err != nil {
		t.Fatal(err)
	}
	first := filepath.Join(t.TempDir(), "first.txt")
	second := filepath.Join(t.TempDir(), "second.txt")
	for _, path := range []string{first, second} {
		if err := os.WriteFile(path, []byte("data"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	sshConfig, err := remote.SSHConfigForCredential(access)
	if err != nil {
		t.Fatal(err)
	}
	service := New(store, dialer)
	var events []Progress
	service.SetProgress(func(p Progress) {
		events = append(events, p)
	})
	profile := &config.Profile{Name: "test", Files: []config.FileTarget{{Path: first}, {Path: second}, {Path: second}}}
	result, err := service.CollectHost(context.Background(), &access, profile, sshConfig, t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if result.FilesCollected != 2 {
		t.Fatalf("FilesCollected = %d, want 2 (duplicate target should not be collected twice)", result.FilesCollected)
	}
	want := []Progress{
		{Host: access.Address, Completed: 0, Total: 3, Item: first},
		{Host: access.Address, Completed: 1, Total: 3, Item: second},
		{Host: access.Address, Completed: 2, Total: 3, Item: second},
		{Host: access.Address, Completed: 3, Total: 3, Item: ""},
	}
	if len(events) != len(want) {
		t.Fatalf("got %d progress events %+v, want %+v", len(events), events, want)
	}
	for i := range want {
		if events[i] != want[i] {
			t.Fatalf("event[%d] = %+v, want %+v", i, events[i], want[i])
		}
	}
}

func TestCollectionRecordingFailuresCannotReportSuccess(t *testing.T) {
	for _, operation := range []string{"INSERT", "UPDATE"} {
		t.Run(operation, func(t *testing.T) {
			store, err := workspace.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.DB.Close() })
			dialer, fingerprint := testfixture.TransferDialer(t, false)
			access := credential.Access{Address: "test.example:22", ProxyScope: "local", User: "test", CredType: "password", Secret: "test", Record: host.Record{Fingerprint: fingerprint}}
			if err := store.DB.AddOrUpdateHost(host.Scan{Address: access.Address, Fingerprint: fingerprint}); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(t.TempDir(), "evidence")
			if err := os.WriteFile(file, []byte("evidence"), 0600); err != nil {
				t.Fatal(err)
			}
			trigger := fmt.Sprintf("CREATE TRIGGER reject_item BEFORE %s ON collection_items WHEN NEW.status IN ('running', 'success') BEGIN SELECT RAISE(ABORT, 'recording failed'); END", operation)
			if _, err := store.DB.Exec(trigger); err != nil {
				t.Fatal(err)
			}
			sshConfig, err := remote.SSHConfigForCredential(access)
			if err != nil {
				t.Fatal(err)
			}
			result, err := New(store, dialer).CollectHost(context.Background(), &access, &config.Profile{Name: "test", Files: []config.FileTarget{{Path: file}}}, sshConfig, "", 0)
			if err == nil || result.Success || !strings.Contains(err.Error(), "recording failed") {
				t.Fatalf("recording failure lost: %+v, %v", result, err)
			}
			session, err := store.DB.GetCollectionSession(result.SessionID)
			if err != nil || session.Status != "failed" || !strings.Contains(session.Error, "recording failed") {
				t.Fatalf("stored failure: %+v, %v", session, err)
			}
		})
	}
}
