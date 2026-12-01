package importer

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/store"
	"github.com/ahmmz/corsac/internal/store/storetest"
	"github.com/ahmmz/corsac/internal/testfixture"
)

func credentialCount(t *testing.T, database *store.DB) int {
	t.Helper()
	var count int
	if err := database.Get(&count, "SELECT COUNT(*) FROM credentials"); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestImportCredentialsCommitsPartialFileResults(t *testing.T) {
	db := storetest.OpenDB(t)
	dir := t.TempDir()
	passwords := filepath.Join(dir, "passwords")
	malformed := filepath.Join(dir, "malformed")
	encrypted := filepath.Join(dir, "encrypted")
	key := filepath.Join(dir, "key")
	for path, content := range map[string]string{passwords: "root:fixture\n", malformed: "-----BEGIN invalid", encrypted: testfixture.EncryptedPrivateKey, key: testfixture.PrivateKey} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	paths := []string{passwords, malformed, encrypted, filepath.Join(dir, "missing"), key}
	opts := Options{DefaultUser: "operator", SourceHost: "source", Database: db}
	result, err := Import(context.Background(), db, paths, opts)
	if err != nil {
		t.Fatal(err)
	}
	if result.Added.Passwords != 1 || result.Added.SSHKeys != 1 || result.Added.Total() != 2 || len(result.Rejected) != 2 || len(result.Failed) != 1 || len(result.Items) != 2 {
		t.Fatalf("unexpected result: %+v", result)
	}
	if !reflect.DeepEqual(result.Sources, paths) || result.User != "operator" || result.Items[0].Path != passwords || result.Items[1].Path != key || result.Items[1].Fingerprint == "" {
		t.Fatalf("source/item metadata changed: %+v", result)
	}
	if !strings.Contains(result.Rejected[0].Reason, "invalid") || result.Rejected[1].Reason != "encrypted SSH key needs a passphrase" {
		t.Fatalf("rejection classifications: %v", result.Rejected)
	}
	if credentialCount(t, db) != 2 {
		t.Fatal("partial file problems rolled back valid credentials")
	}
	opts.Notes = "changed metadata"
	result, err = Import(context.Background(), db, []string{passwords, key}, opts)
	if err != nil || result.Updated.Total() != 2 || result.Added.Total() != 0 {
		t.Fatalf("updated result=%+v error=%v", result, err)
	}
	result, err = Import(context.Background(), db, []string{passwords, key}, opts)
	if err != nil || result.Unchanged.Total() != 2 {
		t.Fatalf("unchanged result=%+v error=%v", result, err)
	}
}

func TestImportCredentialsDatabaseFailureRollsBackEarlierWrites(t *testing.T) {
	db := storetest.OpenDB(t)
	// The trigger's predicate proves a prior row was written inside this transaction.
	if _, err := db.Exec(`CREATE TRIGGER reject_second BEFORE INSERT ON credentials
 WHEN NEW.user = 'second' AND EXISTS (SELECT 1 FROM credentials WHERE user = 'first')
 BEGIN SELECT RAISE(ABORT, 'fixture database failure after first write'); END`); err != nil {
		t.Fatal(err)
	}
	opts := Options{Input: strings.NewReader("first:one\nsecond:two\nthird:three\n"), Database: db}
	result, err := Import(context.Background(), db, []string{"-"}, opts)
	if err == nil || !strings.Contains(err.Error(), "fixture database failure after first write") {
		t.Fatalf("expected trigger failure: %v", err)
	}
	if !reflect.DeepEqual(result, Result{}) {
		t.Fatalf("rolled-back import returned success data: %+v", result)
	}
	if credentialCount(t, db) != 0 {
		t.Fatal("earlier write survived database failure")
	}
}

// ReadLinesWithContext uses an unbuffered channel. The second line's delivery
// completes only after the first line's persistence callback returned. The next
// read therefore cancels after at least one write, before import can commit.
type cancelAfterImportLines struct {
	cancel   context.CancelFunc
	started  bool
	canceled bool
}

func (r *cancelAfterImportLines) Read(p []byte) (int, error) {
	if !r.started {
		r.started = true
		return copy(p, "first:one\nsecond:two\n"), nil
	}
	r.canceled = true
	r.cancel()
	return 0, io.EOF
}

func TestImportCredentialsCancellationMidstreamRollsBack(t *testing.T) {
	db := storetest.OpenDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	input := &cancelAfterImportLines{cancel: cancel}
	result, err := Import(ctx, db, []string{"-"}, Options{Input: input, Database: db})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("midstream cancellation: %v", err)
	}
	if !input.canceled {
		t.Fatal("did not reach the read after successful credential processing")
	}
	if !reflect.DeepEqual(result, Result{}) {
		t.Fatalf("canceled import returned success data: %+v", result)
	}
	if credentialCount(t, db) != 0 {
		t.Fatal("earlier write survived cancellation")
	}
}

func TestCredentialImportResultUnknownStatusIsUnchanged(t *testing.T) {
	var result Result
	result.addCredentialResult(Match{Kind: KindPassword, Path: "fixture", Credential: credential.Entry{User: "root"}}, "unknown")
	if result.Unchanged.Passwords != 1 || result.Items[0].Status != "unchanged" {
		t.Fatalf("unknown status classification: %+v", result)
	}
}
