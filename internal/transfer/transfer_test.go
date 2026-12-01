package transfer

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ahmmz/corsac/internal/remote"
	"github.com/ahmmz/corsac/internal/testfixture"
)

func TestFileTransferUnit(t *testing.T) {
	t.Run("FileExistsWithHash", func(t *testing.T) {
		tempDir := t.TempDir()
		testFile := filepath.Join(tempDir, "test.txt")
		content := []byte("test content for hash")
		if err := os.WriteFile(testFile, content, 0600); err != nil {
			t.Fatalf("Failed to create test file: %v", err)
		}

		ft := &Client{}
		exists, hash := ft.fileExistsWithHash(testFile)

		if !exists {
			t.Error("File should exist")
		}

		if hash == "" {
			t.Error("Hash should not be empty")
		}

		if len(hash) != 64 {
			t.Errorf("Hash length incorrect: got %d, want 64", len(hash))
		}

		exists2, hash2 := ft.fileExistsWithHash("/nonexistent/file.txt")
		if exists2 {
			t.Error("Non-existent file should return false")
		}
		if hash2 != "" {
			t.Error("Non-existent file should return empty hash")
		}

		t.Logf("Hash verification: %s", hash[:16])
	})

	t.Run("ShouldExclude", func(t *testing.T) {
		ft := &Client{}
		patterns := []string{"*.log", "*.tmp", "temp_*"}

		tests := []struct {
			path     string
			expected bool
		}{
			{"/path/to/file.log", true},
			{"/path/to/file.tmp", true},
			{"/path/to/temp_file.txt", true},
			{"/path/to/file.txt", false},
			{"/path/to/data.csv", false},
		}

		for _, tt := range tests {
			result := ft.shouldExclude(tt.path, patterns)
			if result != tt.expected {
				t.Errorf("shouldExclude(%s) = %v, want %v", tt.path, result, tt.expected)
			}
		}

		t.Log("Exclude pattern matching working")
	})

}

func TestCopyWithContextCancellation(t *testing.T) {
	t.Run("Immediate cancellation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		src := []byte("test data that should not be copied")
		dst := &bytes.Buffer{}

		n, err := copyWithContext(ctx, dst, bytes.NewReader(src), nil, func(int64) {})

		if !errors.Is(err, context.Canceled) {
			t.Errorf("Expected context.Canceled error, got %v", err)
		}
		if n != 0 {
			t.Errorf("Expected 0 bytes copied, got %d", n)
		}
		if dst.Len() != 0 {
			t.Error("Expected no data to be copied")
		}
	})

	t.Run("Cancellation during copy", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())

		largeData := make([]byte, 1024*1024)
		for i := range largeData {
			largeData[i] = byte(i % 256)
		}

		dst := &slowWriter{delay: 10 * time.Millisecond}

		go func() {
			time.Sleep(50 * time.Millisecond)
			cancel()
		}()

		n, err := copyWithContext(ctx, dst, bytes.NewReader(largeData), nil, func(int64) {})

		if !errors.Is(err, context.Canceled) {
			t.Errorf("Expected context.Canceled error, got %v", err)
		}
		if n == 0 {
			t.Error("Expected some bytes to be copied before cancellation")
		}
		if n >= int64(len(largeData)) {
			t.Error("Expected copy to be interrupted before completion")
		}
		t.Logf("Copied %d bytes before cancellation (out of %d total)", n, len(largeData))
	})

	t.Run("Successful copy without cancellation", func(t *testing.T) {
		ctx := context.Background()

		src := []byte("complete data transfer")
		dst := &bytes.Buffer{}

		n, err := copyWithContext(ctx, dst, bytes.NewReader(src), nil, func(int64) {})

		if err != nil {
			t.Errorf("Expected no error, got %v", err)
		}
		if n != int64(len(src)) {
			t.Errorf("Expected %d bytes copied, got %d", len(src), n)
		}
		if dst.String() != string(src) {
			t.Error("Data mismatch")
		}
	})

	t.Run("Custom buffer size", func(t *testing.T) {
		ctx := context.Background()

		src := []byte("test with custom buffer")
		dst := &bytes.Buffer{}
		customBuf := make([]byte, 8) // Small buffer

		n, err := copyWithContext(ctx, dst, bytes.NewReader(src), customBuf, func(int64) {})

		if err != nil {
			t.Errorf("Expected no error, got %v", err)
		}
		if n != int64(len(src)) {
			t.Errorf("Expected %d bytes copied, got %d", len(src), n)
		}
		if dst.String() != string(src) {
			t.Error("Data mismatch with custom buffer")
		}
	})
}

// slowWriter simulates a slow writer to test cancellation during long copies
type slowWriter struct {
	bytes.Buffer
	delay time.Duration
}

func (sw *slowWriter) Write(p []byte) (n int, err error) {
	if sw.delay > 0 {
		time.Sleep(sw.delay)
	}
	return sw.Buffer.Write(p)
}

// Exercise real SSH channels and SFTP without connecting to a remote host.
func directoryTestTransfer(t *testing.T, stallSizeCheck bool) *Client {
	t.Helper()
	dialer, fingerprint := testfixture.TransferDialer(t, stallSizeCheck)
	callback, err := remote.PinnedHostKeyCallback(fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	client, err := remote.DialWithDeadline(context.Background(), dialer, "tcp", "test.example:22", &ssh.ClientConfig{
		User: "test", HostKeyCallback: callback, Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	transfer, err := New(client, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = transfer.Close() })
	return transfer
}

func TestTransferDirectoryAndUploadDestinationDecisions(t *testing.T) {
	transfer := directoryTestTransfer(t, false)
	directory := t.TempDir()
	file := filepath.Join(directory, "existing.txt")
	if err := os.WriteFile(file, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	if isDir, err := transfer.IsDirectory(directory); err != nil || !isDir {
		t.Fatalf("directory detection=%t, %v", isDir, err)
	}
	if isDir, err := transfer.IsDirectory(file); err != nil || isDir {
		t.Fatalf("file detection=%t, %v", isDir, err)
	}
	missing := filepath.Join(directory, "missing")
	if _, err := transfer.IsDirectory(missing); err == nil {
		t.Fatal("missing remote path accepted")
	}
	for _, test := range []struct{ remote, want string }{
		{directory, filepath.Join(directory, "input.txt")},
		{directory + "/", directory + "/input.txt"},
		{"./relative/", "./relative/input.txt"},
		{file, file}, {missing, missing},
	} {
		if got := transfer.ResolveUploadDestination("/local/input.txt", test.remote); got != test.want {
			t.Fatalf("upload destination=%q, want %q", got, test.want)
		}
	}
	if _, err := (&Client{}).IsDirectory(directory); err == nil {
		t.Fatal("missing SFTP client accepted")
	}
}

func TestDirectorySizeCheckHonorsCancellation(t *testing.T) {
	transfer := directoryTestTransfer(t, true)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err := transfer.directorySizeCheck(ctx, remote.Command{Text: "du -sk -- /fixture"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want deadline exceeded", err)
	}
	if time.Since(started) > time.Second {
		t.Fatal("size check did not stop promptly")
	}
}

func TestDownloadDirectoryContinuesAfterSizeCheckTimeout(t *testing.T) {
	transfer := directoryTestTransfer(t, true)
	source := t.TempDir()
	if err := os.WriteFile(filepath.Join(source, "data.txt"), []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	destination := filepath.Join(transfer.sessionDir, "download")
	results, err := transfer.DownloadDirectory(ctx, source, destination, nil, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || !results[0].Success {
		t.Fatalf("unexpected results: %+v", results)
	}
	data, err := os.ReadFile(filepath.Join(destination, "data.txt")) //nolint:gosec // test reads from t.TempDir()
	if err != nil || string(data) != "data" {
		t.Fatalf("download = %q, %v", data, err)
	}
}

func TestDownloadDirectorySkipsSymlinks(t *testing.T) {
	transfer := directoryTestTransfer(t, false)
	source := t.TempDir()
	if err := os.WriteFile(filepath.Join(source, "data.txt"), []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("data.txt", filepath.Join(source, "link")); err != nil {
		t.Skip(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	destination := filepath.Join(transfer.sessionDir, "download")
	results, err := transfer.DownloadDirectory(ctx, source, destination, nil, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	var downloaded, skipped int
	for _, result := range results {
		if result.Success {
			downloaded++
		}
		if result.Skipped && result.SkipReason == "not a regular file" {
			skipped++
		}
	}
	if downloaded != 1 || skipped != 1 {
		t.Fatalf("downloaded=%d skipped=%d", downloaded, skipped)
	}
	if _, err := os.Lstat(filepath.Join(destination, "link")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("symlink was materialized: %v", err)
	}
}

func TestParseDirectorySize(t *testing.T) {
	cases := []struct {
		name     string
		output   string
		wantOK   bool
		wantByte int64
	}{
		{"plain kilobytes", "2048\n", true, 2048 * 1024},
		{"trailing whitespace", "  512  \n", true, 512 * 1024},
		{"empty", "", false, 0},
		{"non-numeric only", "du: cannot read directory\n", false, 0},
		{"error line before summary", "du: cannot read '/x/y': Permission denied\n4096\n", true, 4096 * 1024},
		{"path starting with digit is rejected", "12ab\n", false, 0},
		{"last numeric line wins", "10\n20\n", true, 20 * 1024},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := parseDirectorySize([]byte(tc.output))
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if ok && got != tc.wantByte {
				t.Fatalf("bytes = %d, want %d", got, tc.wantByte)
			}
		})
	}
}

func TestDuSizeShellCommandIsBusyBoxCompatible(t *testing.T) {
	cmd := duSizeShellCommand("/var/log")
	if strings.Contains(cmd, "-sb") {
		t.Fatalf("du -sb is not accepted by BusyBox du: %q", cmd)
	}
	if !strings.Contains(cmd, "du -sk") {
		t.Fatalf("expected du -sk, got %q", cmd)
	}
}

func TestSummarize(t *testing.T) {
	results := []*Result{
		{Success: true, SizeBytes: 100},
		{Success: true, SizeBytes: 50},
		{Skipped: true, SkipReason: "exists"},
		{Skipped: true, SkipReason: SkipUnchanged},
		{Success: false, Error: errors.New("transfer failed")},
		nil,
	}
	got := Summarize(results)
	want := Summary{Succeeded: 2, Skipped: 2, Unchanged: 1, Failed: 1, TotalSize: 150}
	if got != want {
		t.Fatalf("Summarize() = %+v, want %+v", got, want)
	}
	if empty := Summarize(nil); empty != (Summary{}) {
		t.Fatalf("Summarize(nil) = %+v, want zero", empty)
	}
}

func TestTransferProgressResetsBytesAndClockForEachFile(t *testing.T) {
	client := directoryTestTransfer(t, false)
	if progress := client.GetProgress(); progress.Elapsed != 0 || progress.RateMiBps != 0 {
		t.Fatalf("idle client has transfer time/rate: %+v", progress)
	}
	for index, size := range []int{32 * 1024, 1024} {
		source := filepath.Join(t.TempDir(), "source")
		if err := os.WriteFile(source, bytes.Repeat([]byte("x"), size), 0600); err != nil {
			t.Fatal(err)
		}
		client.progress.StartTime = time.Now().Add(-time.Hour)
		destination := filepath.Join(client.sessionDir, "destination")
		var result *Result
		var err error
		if index == 0 {
			result, err = client.DownloadFile(context.Background(), source, destination, 0)
		} else {
			result, err = client.UploadFile(context.Background(), source, destination)
		}
		if err != nil || !result.Success {
			t.Fatalf("transfer result=%+v error=%v", result, err)
		}
		progress := client.GetProgress()
		if progress.CurrentFile != source || progress.CurrentBytes != int64(size) || progress.TotalBytes != int64(size) || progress.Elapsed > time.Minute {
			t.Fatalf("transfer retained previous file bytes/clock: %+v", progress)
		}
		var wantRate float64
		if progress.Elapsed > 0 {
			wantRate = float64(size) / progress.Elapsed.Seconds() / 1024 / 1024
		}
		if progress.RateMiBps != wantRate {
			t.Fatalf("rate=%f want current-file average=%f", progress.RateMiBps, wantRate)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _ = client.DownloadFile(ctx, "/next-file", "unused", 0)
	if progress := client.GetProgress(); progress.CurrentFile != "/next-file" || progress.CurrentBytes != 0 || progress.TotalBytes != 0 {
		t.Fatalf("next file preflight retained stale progress: %+v", progress)
	}
}

func TestRemotePathHelpersPreservePlatformSeparators(t *testing.T) {
	if got := remotePathJoin("/var/tmp/dest", "sub/file.txt"); got != "/var/tmp/dest/sub/file.txt" {
		t.Fatalf("remotePathJoin(posix) = %q", got)
	}
	if got := remotePathJoin("/var/tmp/dest", "."); got != "/var/tmp/dest" {
		t.Fatalf("remotePathJoin(posix dot) = %q", got)
	}
	if got := remotePathJoin(`C:\Users\dest`, "sub/file.txt"); got != `C:\Users\dest\sub\file.txt` {
		t.Fatalf("remotePathJoin(windows) = %q", got)
	}
	if got := remotePathDir("/var/tmp/dest/file.txt"); got != "/var/tmp/dest" {
		t.Fatalf("remotePathDir(posix) = %q", got)
	}
}
