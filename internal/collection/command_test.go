package collection

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ahmmz/corsac/internal/host"
	"github.com/ahmmz/corsac/internal/remote"
	"github.com/ahmmz/corsac/internal/store"
	"github.com/ahmmz/corsac/internal/store/storetest"
)

func TestSaveCommandResultPersistsTimeoutAndCancellation(t *testing.T) {
	database := storetest.OpenDB(t)
	if err := database.AddOrUpdateHost(host.Scan{
		Address: "192.0.2.95:22", ProxyScope: "local", Version: "SSH-2.0-test", Fingerprint: "key",
	}); err != nil {
		t.Fatal(err)
	}
	sessionID, err := database.CreateCollectionSession("192.0.2.95:22", "local", "root", "default")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name       string
		result     *remote.CommandResult
		wantStatus string
	}{
		{name: "timeout", result: &remote.CommandResult{Success: false, TimedOut: true, Error: errors.New("command timed out")}, wantStatus: "timeout"},
		{name: "cancelled", result: &remote.CommandResult{Success: false, Error: context.Canceled}, wantStatus: "cancelled"},
		{name: "command unavailable", result: &remote.CommandResult{Success: false, ExitCode: 127, Error: errors.New("Process exited with status 127")}, wantStatus: "skipped"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			itemID, err := database.CreateCollectionItem(sessionID, "command", test.name)
			if err != nil {
				t.Fatal(err)
			}
			if err := saveCommandResult(database, test.result, itemID, t.TempDir(), test.name, ""); err != nil {
				t.Fatal(err)
			}
			items, err := database.GetCollectionItems(sessionID)
			if err != nil {
				t.Fatal(err)
			}
			for _, item := range items {
				if item.ID == itemID && item.Status != test.wantStatus {
					t.Fatalf("status = %q, want %q", item.Status, test.wantStatus)
				}
			}
		})
	}
}

func TestCommandResultRejectsUnsafeOutputName(t *testing.T) {
	root := t.TempDir()
	result := &remote.CommandResult{Command: "whoami", Stdout: "test", Success: true}

	err := saveCommandResult(&store.DB{}, result, 0, root, "../escape", "")
	if err == nil || !strings.Contains(err.Error(), "invalid command output name") {
		t.Fatalf("saveCommandResult() error = %v, want invalid output name", err)
	}
	if _, statErr := os.Stat(filepath.Join(filepath.Dir(root), "escape.txt")); !os.IsNotExist(statErr) {
		t.Fatalf("unsafe output path exists or stat failed unexpectedly: %v", statErr)
	}
}
