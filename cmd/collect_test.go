package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"
	"time"

	"github.com/charmbracelet/x/exp/golden"
	"github.com/spf13/cobra"

	"github.com/ahmmz/corsac/internal/collection"
	"github.com/ahmmz/corsac/internal/render"
	"github.com/ahmmz/corsac/internal/store"
	"github.com/ahmmz/corsac/internal/workspace"
)

const collectTestStarted = "2026-01-02 03:04:05"

func newCollectionRunTestCommand(user string, operationConcurrency int) *cobra.Command {
	command := &cobra.Command{}
	command.Flags().String("user", user, "")
	command.Flags().Bool("all", false, "")
	command.Flags().String("profile", "default", "")
	command.Flags().Int("concurrency", operationConcurrency, "")
	command.Flags().String("output", "", "")
	command.SetContext(context.Background())
	return command
}

func setCollectTestStarted(t *testing.T, store *workspace.Store) {
	t.Helper()
	if _, err := store.DB.Exec("UPDATE collection_sessions SET started_at = ?", collectTestStarted); err != nil {
		t.Fatal(err)
	}
}

func TestRunCollectionUserNeedsSingleTarget(t *testing.T) {
	discoverDeleteTestStore(t)
	previousInclude := collectionInclude
	t.Cleanup(func() { collectionInclude = previousInclude })
	collectionInclude = []string{"first"}

	err := runCollection(newCollectionRunTestCommand("root", 1), []string{"second"})
	if want := "the --user flag requires a single target host"; err == nil || err.Error() != want {
		t.Errorf("error = %v, want %q", err, want)
	}
	if want := []string{"first"}; !slices.Equal(collectionInclude, want) {
		t.Errorf("collectionInclude = %q after the run, want %q", collectionInclude, want)
	}
}

func TestRunCollectionAllConcurrency(t *testing.T) {
	command := newCollectionRunTestCommand("", 1)
	if err := command.Flags().Set("concurrency", "0"); err != nil {
		t.Fatal(err)
	}
	err := runCollectionAll(command, nil)
	if want := "collection concurrency must be at least 1"; err == nil || err.Error() != want {
		t.Fatalf("error = %v, want %q", err, want)
	}
	if got := ExitCode(err); got != 2 {
		t.Errorf("exit code = %d, want 2", got)
	}
}

func TestValidateSessionIDArg(t *testing.T) {
	for _, arg := range []string{"not-an-id", "0", "-3"} {
		t.Run(arg, func(t *testing.T) {
			want := fmt.Sprintf("invalid session ID %q", arg)
			for _, command := range []*cobra.Command{collectResumeCmd, collectShowCmd} {
				err := command.Args(command, []string{arg})
				if err == nil || err.Error() != want || ExitCode(err) != 2 {
					t.Errorf("collect %s Args = %v (exit %d), want %q (exit 2)", command.Name(), err, ExitCode(err), want)
				}
				if got := recoveryHelp(err); got != listSessionsHelp {
					t.Errorf("collect %s Args help = %q, want %q", command.Name(), got, listSessionsHelp)
				}
			}
		})
	}
}

func TestCollectArgs(t *testing.T) {
	previousInclude := collectionInclude
	t.Cleanup(func() { collectionInclude = previousInclude })
	collectionInclude = nil

	err := collectCmd.Args(newCollectionRunTestCommand("admin", 1), nil)
	if want := "the --user flag requires a single target host"; err == nil || err.Error() != want {
		t.Fatalf("collect --user without a host: error = %v, want %q", err, want)
	}
	if got := ExitCode(err); got != 2 {
		t.Errorf("exit code = %d, want 2", got)
	}
}

func TestCollectionSessionLookup(t *testing.T) {
	const listHelp = `List saved sessions with "corsac collect list"`
	tests := []struct {
		name     string
		run      func(*cobra.Command, []string) error
		arg      string
		wantErr  string
		wantHelp string
	}{
		{name: "show invalid id", run: runCollectionShow, arg: "not-an-id", wantErr: `invalid session ID "not-an-id"`, wantHelp: listHelp},
		{name: "show missing", run: runCollectionShow, arg: "999", wantErr: "collection session 999 not found", wantHelp: listHelp},
		{name: "resume missing", run: runCollectionResume, arg: "999", wantErr: "collection session 999 not found", wantHelp: listHelp},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			discoverDeleteTestStore(t)
			err := tt.run(deletionTestCommand(io.Discard), []string{tt.arg})
			if err == nil || err.Error() != tt.wantErr {
				t.Fatalf("error = %v, want %q", err, tt.wantErr)
			}
			var help string
			if recovery, ok := errors.AsType[*recoveryError](err); ok {
				help = recovery.help
			}
			if help != tt.wantHelp {
				t.Errorf("recovery help = %q, want %q", help, tt.wantHelp)
			}
		})
	}
}

func TestRunCollectionProfilesValidate(t *testing.T) {
	profilePath := filepath.Join(t.TempDir(), "profile.yaml")
	if err := os.WriteFile(profilePath, []byte("name: test\nfiles:\n  - path: /etc/hosts\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runCollectionProfilesValidate(deletionTestCommand(&out), []string{profilePath}); err != nil {
		t.Fatal(err)
	}
	golden.RequireEqual(t, out.String())
}

func TestRunCollectionShow(t *testing.T) {
	store := discoverDeleteTestStore(t)
	session, err := store.DB.CreateCollectionSession("192.0.2.40:22", "local", "root", "default")
	if err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"success", "failed", "skipped", "pending", "running"} {
		id, err := store.DB.CreateCollectionItem(session, "file", "/tmp/"+status)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.DB.Exec("UPDATE collection_items SET status = ? WHERE id = ?", status, id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.DB.Exec("UPDATE collection_sessions SET total_items=5, success_count=1, failed_count=1 WHERE id=?", session); err != nil {
		t.Fatal(err)
	}
	setCollectTestStarted(t, store)

	var out bytes.Buffer
	if err := runCollectionShow(deletionTestCommand(&out), []string{fmt.Sprint(session)}); err != nil {
		t.Fatal(err)
	}
	golden.RequireEqual(t, out.String())
}

func TestFinishCollectionRun(t *testing.T) {
	tests := []struct {
		name         string
		result       *collection.Result
		cause        error
		wantErr      string
		wantReported bool
	}{
		{name: "failed", result: &collection.Result{Status: "failed"}, wantErr: "collection incomplete for 1 host", wantReported: true},
		{name: "unknown", result: &collection.Result{Status: "unknown"}, wantErr: "collection incomplete for 1 host", wantReported: true},
		{name: "skipped only", result: &collection.Result{Status: "completed", Success: true, SkippedCount: 2}},
		{name: "canceled", cause: context.Canceled, wantErr: "context canceled"},
		{name: "timed out", cause: context.DeadlineExceeded, wantErr: "context deadline exceeded"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var results []*collection.Result
			if tt.result != nil {
				results = append(results, tt.result)
			}
			printer := render.NewTestTerminal(io.Discard, io.Discard, false, false, 80)
			err := finishCollectionRun(printer, results, 1, time.Second, tt.cause)
			var got string
			if err != nil {
				got = err.Error()
			}
			if got != tt.wantErr {
				t.Errorf("error = %q, want %q", got, tt.wantErr)
			}
			if isReported(err) != tt.wantReported {
				t.Errorf("isReported(%v) = %t, want %t", err, isReported(err), tt.wantReported)
			}
			if tt.cause != nil && !errors.Is(err, tt.cause) {
				t.Errorf("errors.Is(%v, %v) = false, want true", err, tt.cause)
			}
		})
	}
}

type collectionOutputFailureWriter struct{ err error }

func (w collectionOutputFailureWriter) Write([]byte) (int, error) { return 0, w.err }

func TestFinishCollectionResultWriteError(t *testing.T) {
	writeErr := errors.New("write failed")
	printer := render.NewTestTerminal(collectionOutputFailureWriter{writeErr}, io.Discard, false, false, 80)
	err := finishCollectionResult(printer, &collection.Result{Status: "cancelled", Error: context.Canceled}, false, context.Canceled)
	for _, want := range []error{writeErr, context.Canceled} {
		if !errors.Is(err, want) {
			t.Errorf("errors.Is(%v, %v) = false, want true", err, want)
		}
	}
	if isReported(err) {
		t.Errorf("isReported(%v) = true, want false: the result was not written", err)
	}
}

func TestRunCollectionResumeCompleted(t *testing.T) {
	// The profile does not exist and no credential is stored: a completed
	// session needs neither.
	store := discoverDeleteTestStore(t)
	id, err := store.DB.CreateCollectionSession("192.0.2.40:22", "local", "root", "missing-profile")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB.Exec("UPDATE collection_sessions SET status='completed', total_items=4, success_count=3 WHERE id=?", id); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runCollectionResume(quietListCommand(&out, io.Discard), []string{fmt.Sprint(id)}); err != nil {
		t.Fatal(err)
	}
	golden.RequireEqual(t, out.String())
}

func TestRunCollectionResumeFailure(t *testing.T) {
	durationPattern := regexp.MustCompile(` (in|after) [0-9.]+(ns|µs|ms|s)\b`)
	for _, canceled := range []bool{false, true} {
		name := "failed"
		if canceled {
			name = "canceled"
		}
		t.Run(name, func(t *testing.T) {
			store := discoverDeleteTestStore(t)
			previousProxy := proxyHost
			proxyHost = ""
			t.Cleanup(func() { proxyHost = previousProxy })
			// A closed listener gives a local address that refuses connections.
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			address := listener.Addr().String()
			if err := listener.Close(); err != nil {
				t.Fatal(err)
			}
			addDeletionTestHost(t, store, address, "local", "SSH-2.0-test", "SHA256:test")
			if _, err := store.DB.Exec(`INSERT INTO host_creds (address, proxy_scope, user, secret, cred_type, last_tested, result)
				VALUES (?, 'local', 'root', 'test', 'password', datetime('now'), 'exec')`, address); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(store.GetProfilesDir(), "resume-fixture.yaml"), []byte("name: resume-fixture\nfiles:\n  - path: /etc/hosts\n"), 0600); err != nil {
				t.Fatal(err)
			}
			id, err := store.DB.CreateCollectionSession(address, "local", "root", "resume-fixture")
			if err != nil {
				t.Fatal(err)
			}
			outputDir := filepath.Join(t.TempDir(), "evidence")
			if _, err := store.DB.Exec("UPDATE collection_sessions SET output_dir = ? WHERE id = ?", outputDir, id); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			command := newCollectionRunTestCommand("", 1)
			command.SetOut(&out)
			command.SetErr(io.Discard)
			if canceled {
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				command.SetContext(ctx)
			}

			err = runCollectionResume(command, []string{fmt.Sprint(id)})
			if !isReported(err) {
				t.Errorf("isReported(%v) = false, want true", err)
			}
			if canceled && (!errors.Is(err, context.Canceled) || ExitCode(err) != 130) {
				t.Errorf("error = %v (exit %d), want context.Canceled (exit 130)", err, ExitCode(err))
			}
			// The port, the directory, and the run time vary between runs.
			// On Windows, an immediately canceled run can measure 0s on a coarse
			// clock and omit the elapsed suffix.
			got := bytes.ReplaceAll(out.Bytes(), []byte(address), []byte("127.0.0.1:PORT"))
			got = bytes.ReplaceAll(got, []byte(outputDir), []byte("OUTPUT_DIR"))
			got = durationPattern.ReplaceAll(got, []byte(" $1 DURATION"))
			if canceled && !bytes.Contains(got, []byte(" after DURATION")) {
				got = bytes.Replace(got, []byte("127.0.0.1:PORT\n"), []byte("127.0.0.1:PORT after DURATION\n"), 1)
			}
			golden.RequireEqual(t, got)
		})
	}
}

func collectionListFixture(t *testing.T, count int) *workspace.Store {
	t.Helper()
	store := discoverDeleteTestStore(t)
	for range count {
		if _, err := store.DB.CreateCollectionSession("192.0.2.40:22", "local", "root", "default"); err != nil {
			t.Fatal(err)
		}
	}
	setCollectTestStarted(t, store)
	return store
}

func collectionListTestCommand(output, status *bytes.Buffer, quiet bool) *cobra.Command {
	command := &cobra.Command{}
	command.Flags().Bool("summary", false, "")
	command.Flags().Bool("json", false, "")
	command.Flags().Int("limit", 100, "")
	command.Flags().String("host", "", "")
	command.Flags().String("proxy-scope", "", "")
	command.SetOut(output)
	command.SetErr(status)
	printer := render.NewTestTerminal(output, status, false, false, 80)
	printer.SetQuiet(quiet)
	command.SetContext(render.WithTerminal(context.Background(), printer))
	return command
}

// collectTestIDs returns the session IDs from high down to low.
func collectTestIDs(high, low int64) []int64 {
	var ids []int64
	for id := high; id >= low; id-- {
		ids = append(ids, id)
	}
	return ids
}

func TestRunSessions(t *testing.T) {
	tests := []struct {
		name     string
		sessions int
		flags    map[string]string
	}{
		{name: "all shown", sessions: 2, flags: map[string]string{"limit": "2"}},
		{name: "truncated", sessions: 3, flags: map[string]string{"limit": "2"}},
		{name: "none stored", flags: map[string]string{"host": "192.0.2.99:22"}},
		{name: "no match", sessions: 1, flags: map[string]string{"host": "192.0.2.99:22"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			collectionListFixture(t, tt.sessions)
			var out, status bytes.Buffer
			command := collectionListTestCommand(&out, &status, false)
			for name, value := range tt.flags {
				if err := command.Flags().Set(name, value); err != nil {
					t.Fatal(err)
				}
			}
			if err := runCollectionList(command, nil); err != nil {
				t.Fatal(err)
			}
			if status.Len() != 0 {
				t.Errorf("status output = %q, want none for a human result", status.String())
			}
			golden.RequireEqual(t, out.String())
		})
	}
}

func TestRunCollectionListJSON(t *testing.T) {
	tests := []struct {
		name       string
		limit      string
		wantIDs    []int64
		wantStatus string
	}{
		{
			name:       "default limit",
			wantIDs:    collectTestIDs(101, 2),
			wantStatus: "Showing 100 of 101 matching sessions (use --limit 0 for all)\n",
		},
		{
			name:       "limit 2",
			limit:      "2",
			wantIDs:    collectTestIDs(101, 100),
			wantStatus: "Showing 2 of 101 matching sessions (use --limit 0 for all)\n",
		},
		{name: "no limit", limit: "0", wantIDs: collectTestIDs(101, 1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// 101 local sessions, then one jump session the scope filter excludes.
			ds := collectionListFixture(t, 101)
			addDeletionTestHost(t, ds, "192.0.2.41:22", "jump", "SSH-2.0-test", "key")
			if _, err := ds.DB.CreateCollectionSession("192.0.2.41:22", "jump", "root", "default"); err != nil {
				t.Fatal(err)
			}
			setCollectTestStarted(t, ds)

			// The command shares the flags registered on collect list, so the
			// default limit is the real one.
			command := &cobra.Command{}
			command.Flags().AddFlagSet(collectListCmd.Flags())
			for _, name := range []string{"summary", "json", "limit", "host", "proxy-scope"} {
				flag := command.Flags().Lookup(name)
				previousValue, previousChanged := flag.Value.String(), flag.Changed
				t.Cleanup(func() {
					if err := flag.Value.Set(previousValue); err != nil {
						t.Error(err)
					}
					flag.Changed = previousChanged
				})
				if err := flag.Value.Set(flag.DefValue); err != nil {
					t.Fatal(err)
				}
				flag.Changed = false
			}
			flags := map[string]string{"json": "true", "proxy-scope": "local"}
			if tt.limit != "" {
				flags["limit"] = tt.limit
			}
			for name, value := range flags {
				if err := command.Flags().Set(name, value); err != nil {
					t.Fatal(err)
				}
			}
			var out, status bytes.Buffer
			command.SetOut(&out)
			command.SetErr(&status)
			printer := render.NewTestTerminal(&out, &status, false, false, 80)
			printer.SetQuiet(true)
			command.SetContext(render.WithTerminal(context.Background(), printer))

			if err := runCollectionList(command, nil); err != nil {
				t.Fatal(err)
			}
			var sessions []store.CollectionSession
			if err := json.Unmarshal(out.Bytes(), &sessions); err != nil {
				t.Fatalf("decode %q: %v", out.String(), err)
			}
			var ids []int64
			for _, session := range sessions {
				ids = append(ids, session.ID)
			}
			if !slices.Equal(ids, tt.wantIDs) {
				t.Errorf("session IDs = %v, want %v", ids, tt.wantIDs)
			}
			if got := status.String(); got != tt.wantStatus {
				t.Errorf("status output = %q, want %q", got, tt.wantStatus)
			}
		})
	}
}

func TestRunSessionSummary(t *testing.T) {
	collectionListFixture(t, 11)
	var out, status bytes.Buffer
	command := collectionListTestCommand(&out, &status, true)
	if err := command.Flags().Set("summary", "true"); err != nil {
		t.Fatal(err)
	}
	if err := runCollectionList(command, nil); err != nil {
		t.Fatal(err)
	}
	golden.RequireEqual(t, out.String())
}

func TestRunCollectionSummaryJSON(t *testing.T) {
	// The summary covers every session unless --limit is set, even past the
	// list default of 100.
	collectionListFixture(t, 101)
	var out, status bytes.Buffer
	command := collectionListTestCommand(&out, &status, true)
	for name, value := range map[string]string{"summary": "true", "json": "true"} {
		if err := command.Flags().Set(name, value); err != nil {
			t.Fatal(err)
		}
	}
	if err := runCollectionList(command, nil); err != nil {
		t.Fatal(err)
	}
	var summary collection.Summary
	if err := json.Unmarshal(out.Bytes(), &summary); err != nil {
		t.Fatalf("decode %q: %v", out.String(), err)
	}
	if want := (collection.Totals{Sessions: 101}); summary.Totals != want {
		t.Errorf("totals = %+v, want %+v", summary.Totals, want)
	}
	if status.Len() != 0 {
		t.Errorf("status output = %q, want none", status.String())
	}
}
