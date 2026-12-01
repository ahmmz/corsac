package transfer

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ahmmz/corsac/internal/credential"
)

func TestDownloadDispatchDetectsDirectoryAndRetainsFileFailure(t *testing.T) {
	client := directoryTestTransfer(t, false)
	source := t.TempDir()
	file := filepath.Join(source, "data.txt")
	if err := os.WriteFile(file, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	notices := 0
	destination := filepath.Join(client.sessionDir, "download")
	operation, err := client.Download(context.Background(), source, destination, DownloadOptions{Access: &credential.Access{IsRoot: true}, OnDirectoryDetected: func() { notices++ }})
	if err != nil || !operation.Directory || len(operation.Results) != 1 || !operation.Results[0].Success || notices != 1 {
		t.Fatalf("directory operation=%+v,notices=%d,error=%v", operation, notices, err)
	}
	content, err := os.ReadFile(filepath.Join(destination, "data.txt")) //nolint:gosec // The destination is created under t.TempDir.
	if err != nil || string(content) != "data" {
		t.Fatalf("download content=%q,error=%v", content, err)
	}
	operation, err = client.Download(context.Background(), filepath.Join(source, "missing"), filepath.Join(client.sessionDir, "missing"), DownloadOptions{Access: &credential.Access{IsRoot: true}, OnDirectoryDetected: func() { notices++ }})
	if err == nil || operation.Directory || notices != 1 {
		t.Fatalf("missing file operation=%+v,notices=%d,error=%v", operation, notices, err)
	}
	operation, err = client.Download(context.Background(), file, filepath.Join(client.sessionDir, "sudo"), DownloadOptions{Access: &credential.Access{HasSudo: true, CredType: "key"}})
	if err == nil || !strings.Contains(err.Error(), "cannot use sudo") || operation.Directory {
		t.Fatalf("sudo dispatch operation=%+v,error=%v", operation, err)
	}
}

func TestUploadDispatchResolvesSingleFileDirectoryDestination(t *testing.T) {
	client := directoryTestTransfer(t, false)
	source := filepath.Join(t.TempDir(), "data.txt")
	if err := os.WriteFile(source, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	destination := t.TempDir()
	operation, err := client.Upload(context.Background(), source, destination, false)
	want := filepath.Join(destination, "data.txt")
	if err != nil || operation.Directory || operation.Destination != want || len(operation.Results) != 1 || !operation.Results[0].Success {
		t.Fatalf("upload operation=%+v,error=%v", operation, err)
	}
	content, err := os.ReadFile(want) //nolint:gosec // The destination is created under t.TempDir.
	if err != nil || string(content) != "data" {
		t.Fatalf("uploaded content=%q,error=%v", content, err)
	}
}

func TestDownloadRetainsCommittedFileOnCancellation(t *testing.T) {
	client := directoryTestTransfer(t, false)
	source := t.TempDir()
	for _, name := range []string{"a.txt", "b.txt"} {
		if err := os.WriteFile(filepath.Join(source, name), []byte("data"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	destination := filepath.Join(client.sessionDir, "download")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	operation, err := client.Download(cancelAfterSavedFile{
		Context: ctx, saved: []string{filepath.Join(destination, "a.txt"), filepath.Join(destination, "b.txt")}, cancel: cancel,
	}, source, destination, DownloadOptions{Recursive: true, Access: &credential.Access{IsRoot: true}})
	if !errors.Is(err, context.Canceled) || !operation.Directory {
		t.Fatalf("interrupted operation=%+v, error=%v", operation, err)
	}
	if len(operation.Results) != 1 || !operation.Results[0].Success || operation.Results[0].SizeBytes != 4 {
		t.Fatalf("committed result lost: %+v", operation.Results)
	}
	if content, err := os.ReadFile(operation.Results[0].DestinationPath); err != nil || string(content) != "data" {
		t.Fatalf("committed file content=%q, error=%v", content, err)
	}
	for _, name := range []string{"a.txt", "b.txt"} {
		filename := filepath.Join(destination, name)
		if filename != operation.Results[0].DestinationPath {
			if _, err := os.Stat(filename); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("later file should not be saved: %v", err)
			}
		}
	}
}

type cancelAfterSavedFile struct {
	context.Context
	saved  []string
	cancel context.CancelFunc
}

func (ctx cancelAfterSavedFile) Done() <-chan struct{} {
	// Cancel only after an atomic destination becomes visible.
	for _, filename := range ctx.saved {
		if _, err := os.Stat(filename); err == nil {
			ctx.cancel()
		}
	}
	return ctx.Context.Done()
}

func TestDownloadPropagatesCancellationDuringLastFile(t *testing.T) {
	client := directoryTestTransfer(t, false)
	source := t.TempDir()
	if err := os.WriteFile(filepath.Join(source, "data.bin"), bytes.Repeat([]byte("x"), 2*transferChunkSizeKB*1024), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	operation, err := client.Download(cancelDuringCopy{Context: ctx, client: client, cancel: cancel}, source, filepath.Join(client.sessionDir, "download"), DownloadOptions{Recursive: true, Access: &credential.Access{IsRoot: true}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("last-file cancellation lost: operation=%+v, error=%v", operation, err)
	}
	if len(operation.Results) != 1 || operation.Results[0].Success || !errors.Is(operation.Results[0].Error, context.Canceled) {
		t.Fatalf("canceled file result misrepresented: %+v", operation.Results)
	}
	if summary := Summarize(operation.Results); summary.Succeeded != 0 || summary.TotalSize != 0 {
		t.Fatalf("partial file counted as saved: %+v", summary)
	}
	if _, err := os.Stat(filepath.Join(operation.Destination, "data.bin")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partial file should not be committed: %v", err)
	}
}

type cancelDuringCopy struct {
	context.Context
	client *Client
	cancel context.CancelFunc
}

func (ctx cancelDuringCopy) Done() <-chan struct{} {
	if ctx.client.GetProgress().CurrentBytes > 0 {
		ctx.cancel()
	}
	return ctx.Context.Done()
}
