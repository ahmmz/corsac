package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
)

func TestTransferWithoutDatabase(t *testing.T) {
	tests := []struct {
		name string
		run  func(*cobra.Command, []string) error
		args []string
	}{
		{name: "upload", run: runUpload, args: []string{"local", "server:/remote"}},
		{name: "download", run: runDownload, args: []string{"server:/remote"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			useTestStore(t, nil)
			err := tt.run(&cobra.Command{}, tt.args)
			if want := "database is not initialized"; err == nil || err.Error() != want {
				t.Errorf("error = %v, want %q", err, want)
			}
		})
	}
}

func TestRunDownloadExistingDestination(t *testing.T) {
	// The canceled context stops the download at the connection, so reaching
	// it shows the destination check passed.
	setup := func(t *testing.T, overwrite bool) (*cobra.Command, []string, string) {
		t.Helper()
		store := discoverDeleteTestStore(t)
		previousOutput, previousOverwrite, previousProxy := downloadOutput, downloadOverwrite, proxyHost
		t.Cleanup(func() {
			downloadOutput, downloadOverwrite, proxyHost = previousOutput, previousOverwrite, previousProxy
		})
		downloadOutput, downloadOverwrite, proxyHost = "", overwrite, ""
		if _, err := store.DB.Exec(`INSERT INTO host_creds
			(address, proxy_scope, user, secret, cred_type, result, last_tested)
			VALUES ('192.0.2.40:22', 'local', 'operator', 'fixture-secret', 'password', 'exec', datetime('now'))`); err != nil {
			t.Fatal(err)
		}
		destination := filepath.Join(t.TempDir(), "evidence")
		if err := os.WriteFile(destination, []byte("original evidence"), 0600); err != nil {
			t.Fatal(err)
		}
		command := &cobra.Command{}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		command.SetContext(ctx)
		return command, []string{"192.0.2.40:/remote", destination}, destination
	}

	t.Run("refused", func(t *testing.T) {
		command, args, destination := setup(t, false)
		err := runDownload(command, args)
		if want := fmt.Sprintf("destination %q already exists", destination); err == nil || err.Error() != want {
			t.Fatalf("error = %v, want %q", err, want)
		}
		var help string
		if recovery, ok := errors.AsType[*recoveryError](err); ok {
			help = recovery.help
		}
		if want := "Choose another output path or pass --overwrite"; help != want {
			t.Errorf("recovery help = %q, want %q", help, want)
		}
		content, err := os.ReadFile(destination) //nolint:gosec // Fixed filename under t.TempDir, created by this test.
		if err != nil {
			t.Fatal(err)
		}
		if got, want := string(content), "original evidence"; got != want {
			t.Errorf("destination content = %q, want %q", got, want)
		}
	})
	t.Run("overwrite", func(t *testing.T) {
		command, args, _ := setup(t, true)
		if err := runDownload(command, args); !errors.Is(err, context.Canceled) {
			t.Errorf("error = %v, want context.Canceled from the connection attempt", err)
		}
	})
}
