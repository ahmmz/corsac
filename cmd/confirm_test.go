package cmd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/exp/golden"
	"github.com/spf13/cobra"

	"github.com/ahmmz/corsac/internal/prompt"
	"github.com/ahmmz/corsac/internal/render"
	"github.com/ahmmz/corsac/internal/workspace"
)

type deletionPreviewWriter struct {
	bytes.Buffer
	once func()
	err  error
}

func (w *deletionPreviewWriter) Write(value []byte) (int, error) {
	if w.once != nil {
		callback := w.once
		w.once = nil
		callback()
	}
	if w.err != nil {
		return 0, w.err
	}
	return w.Buffer.Write(value)
}

func deletionTestCommand(output io.Writer) *cobra.Command {
	command := &cobra.Command{}
	command.SetOut(output)
	command.SetErr(io.Discard)
	command.SetIn(strings.NewReader(""))
	command.SetContext(context.Background())
	return command
}

func addDeletionTestHost(t *testing.T, store *workspace.Store, address, scope, version, fingerprint string) {
	t.Helper()
	if _, err := store.DB.Exec(`INSERT INTO hosts (address, proxy_scope, version, fingerprint, seen_first, seen_last)
		VALUES (?, ?, ?, ?, datetime('now'), datetime('now'))`, address, scope, version, fingerprint); err != nil {
		t.Fatal(err)
	}
}

func TestDeletionPreviewFailure(t *testing.T) {
	for _, kind := range []string{"host", "all", "credential"} {
		for _, failure := range []string{"output", "context"} {
			t.Run(kind+"/"+failure, func(t *testing.T) {
				var store *workspace.Store
				if kind == "credential" {
					store = credentialDeleteTestStore(t)
					credentialDeleteAll, credentialDeleteAssumeYes = true, true
				} else {
					store = discoverDeleteTestStore(t)
					deleteAssumeYes = true
				}
				previousDryRun, previousYes := deleteDryRun, deleteAssumeYes
				t.Cleanup(func() { deleteDryRun, deleteAssumeYes = previousDryRun, previousYes })
				deleteDryRun, deleteAssumeYes = false, true
				output := &deletionPreviewWriter{}
				want := errors.New("preview write failed")
				command := deletionTestCommand(output)
				if failure == "output" {
					output.err = want
				} else {
					ctx, cancel := context.WithCancel(context.Background())
					command.SetContext(ctx)
					output.once = cancel
					want = context.Canceled
				}

				var err error
				switch kind {
				case "host":
					err = runDiscoverDelete(command, []string{"192.0.2.40"})
				case "all":
					deleteAllHosts = true
					err = runDiscoverDelete(command, nil)
				case "credential":
					err = runCredentialDelete(command, nil)
				}
				if !errors.Is(err, want) {
					t.Errorf("error = %v, want %v", err, want)
				}
				if kind == "credential" {
					if got := credentialCount(t, store); got != 1 {
						t.Errorf("credential count = %d, want 1", got)
					}
				} else if got := hostCount(t, store); got != 1 {
					t.Errorf("host count = %d, want 1", got)
				}
			})
		}
	}
}

func TestReset(t *testing.T) {
	for _, test := range []struct {
		name        string
		dryRun, yes bool
		input       string
		wantErr     string
	}{
		{name: "dry run with yes", dryRun: true, yes: true},
		{name: "piped yes", input: "yes\n", wantErr: "deletion requires confirmation from an interactive terminal"},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := discoverDeleteTestStore(t)
			if _, err := store.DB.Exec(`UPDATE hosts SET seen_first = ?, seen_last = ?`, fixtureTime, fixtureTime); err != nil {
				t.Fatal(err)
			}
			deleteAllHosts, deleteDryRun, deleteAssumeYes = true, test.dryRun, test.yes
			var output bytes.Buffer
			command := deletionTestCommand(&output)
			command.SetIn(strings.NewReader(test.input))

			err := runDiscoverDelete(command, nil)
			if got := errorMessage(err); got != test.wantErr {
				t.Errorf("runDiscoverDelete() error = %q, want %q", got, test.wantErr)
			}
			if got := hostCount(t, store); got != 1 {
				t.Errorf("host count = %d, want 1", got)
			}
			golden.RequireEqual(t, output.String())
		})
	}
}

func TestDeletionConfirmation(t *testing.T) {
	const (
		label    = "Delete selected hosts?"
		prompted = "Delete selected hosts? [y/N]: "
		declined = ". Deletion canceled: no changes made\n"
	)
	for _, test := range []struct {
		name, input string
		accepted    bool
	}{
		{"yes", "yes\n", true},
		{"y", "y\n", true},
		{"uppercase", "Y\n", true},
		{"mixed case", " Yes \n", true},
		{"no", "no\n", false},
		{"n", "N\n", false},
		{"other text", "engagement\n", false},
		{"empty", "\n", false},
		{"eof", "", false},
		{"unterminated", "y", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			var output, prompts bytes.Buffer
			reader := prompt.New(strings.NewReader(test.input), &prompts, prompt.Options{Interactive: true})
			printer := render.NewTestTerminal(&output, io.Discard, false, false, 80)

			accepted, err := readDeletionConfirmation(context.Background(), printer, deletionConfirmation{Label: label}, reader)
			if err != nil || accepted != test.accepted {
				t.Fatalf("readDeletionConfirmation(%q) = %v, %v; want %v, nil", test.input, accepted, err, test.accepted)
			}
			if got := prompts.String(); got != prompted {
				t.Errorf("prompt = %q, want %q", got, prompted)
			}
			wantOutput := declined
			if test.accepted {
				wantOutput = ""
			}
			if got := output.String(); got != wantOutput {
				t.Errorf("output = %q, want %q", got, wantOutput)
			}
		})
	}
}

type cancellationPrompt struct {
	started chan struct{}
	release chan struct{}
}

func (p *cancellationPrompt) Interactive() bool { return true }
func (p *cancellationPrompt) Confirm(string) (bool, error) {
	close(p.started)
	<-p.release
	return true, nil
}

func TestDeletionConfirmationCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reader := &cancellationPrompt{started: make(chan struct{}), release: make(chan struct{})}
	defer close(reader.release)
	type result struct {
		accepted bool
		err      error
	}
	results := make(chan result, 1)
	go func() {
		accepted, err := readDeletionConfirmation(ctx, render.NewTestTerminal(io.Discard, io.Discard, false, false, 80),
			deletionConfirmation{Label: "Delete selected hosts?"}, reader)
		results <- result{accepted, err}
	}()
	select {
	case <-reader.started:
	case <-time.After(time.Second):
		t.Fatal("Confirm was not called within 1s")
	}
	cancel()
	select {
	case got := <-results:
		if got.accepted || !errors.Is(got.err, context.Canceled) {
			t.Errorf("readDeletionConfirmation() = %v, %v; want false, %v", got.accepted, got.err, context.Canceled)
		}
	case <-time.After(time.Second):
		t.Fatal("readDeletionConfirmation() did not return within 1s of cancellation while the prompt waits for input")
	}
}

func TestDeletionConfirmationCanceledWithYes(t *testing.T) {
	printer := render.NewTestTerminal(io.Discard, io.Discard, false, false, 80)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	accepted, err := readDeletionConfirmation(ctx, printer, deletionConfirmation{Yes: true}, nil)
	if accepted || !errors.Is(err, context.Canceled) {
		t.Errorf("readDeletionConfirmation() = %v, %v; want false, %v", accepted, err, context.Canceled)
	}
}
