package spray

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/remote"
	"github.com/ahmmz/corsac/internal/store/storetest"
	"github.com/ahmmz/corsac/internal/target"
	"github.com/ahmmz/corsac/internal/workspace"
)

func TestExecuteRequestsAggregatesAndCallsBackAfterCommit(t *testing.T) {
	database := storetest.OpenDB(t)
	store := &workspace.Store{DB: database}
	const address = "192.0.2.50:22"
	if _, err := database.Exec(`INSERT INTO hosts
		(address, proxy_scope, version, seen_first, seen_last)
		VALUES (?, 'local', 'SSH-2.0-test', datetime('now'), datetime('now'))`, address); err != nil {
		t.Fatal(err)
	}

	successCredential := credential.Entry{User: "root", Secret: "success-secret", CredType: "password"}
	rejectedCredential := credential.Entry{User: "root", Secret: "rejected-secret", CredType: "password"}
	errorCredential := credential.Entry{User: "root", Secret: "error-secret", CredType: "password"}
	untestedCredential := credential.Entry{User: "root", Secret: "untested-secret", CredType: "password"}
	results := []attemptResult{
		newSuccessResult(address, target.LocalScopeID, successCredential, "exec", credential.Privilege{HasSudo: true, Hostname: "target"}),
		newRejectedResult(address, target.LocalScopeID, rejectedCredential),
		newErrorResult(address, target.LocalScopeID, errorCredential, errors.New("connection refused")),
		newUntestedResult(address, target.LocalScopeID, untestedCredential),
	}
	runner := func(context.Context, remote.Dialer, int, []attemptRequest, time.Duration, bool, time.Duration, <-chan time.Time) chan attemptResult {
		output := make(chan attemptResult, len(results))
		for _, result := range results {
			output <- result
		}
		close(output)
		return output
	}

	callbackCount := 0
	progressEvents := make([]Progress, 0)
	cfg := Options{
		Context:     context.Background(),
		Concurrency: 1,
		OnAuthSuccess: func(access credential.Access) {
			callbackCount++
			persisted, err := database.GetValidCredentials(target.LocalScopeID)
			if err != nil {
				t.Errorf("callback could not query committed state: %v", err)
			} else if len(persisted) != 1 || persisted[0].Secret != successCredential.Secret {
				t.Errorf("callback observed uncommitted or incorrect state: %#v", persisted)
			}
			if access.ProxyScope != target.LocalScopeID {
				t.Errorf("callback scope = %q", access.ProxyScope)
			}
		},
		OnProgress: func(progress Progress) {
			progressEvents = append(progressEvents, progress)
			if !progress.Done {
				persisted, err := database.GetValidCredentials(target.LocalScopeID)
				if err != nil || len(persisted) != 1 {
					t.Errorf("progress callback ran before commit: %#v, %v", persisted, err)
				}
			}
		},
	}
	summary, err := executeRequestsWithRunner(store, cfg, nil, len(results), "test", runner)
	if err != nil {
		t.Fatal(err)
	}
	summary.DurationMs = 0
	if summary != (Summary{
		Total: 3, Rejected: 1, Accepted: 1, AcceptedHosts: 1, Errors: 1, Pending: 1,
		PendingHosts: 1, UnreachableHosts: 1, UnreachableAttempts: 1,
	}) {
		t.Fatalf("summary = %#v", summary)
	}
	if callbackCount != 1 {
		t.Fatalf("callbacks = %d, want 1", callbackCount)
	}
	if len(progressEvents) != 4 || !progressEvents[len(progressEvents)-1].Done {
		t.Fatalf("progress events = %#v", progressEvents)
	}
}

func TestExecuteRequestsEmitsInitialProgressBeforeFirstBatch(t *testing.T) {
	database := storetest.OpenDB(t)
	store := &workspace.Store{DB: database}
	const address = "192.0.2.51:22"
	runner := func(context.Context, remote.Dialer, int, []attemptRequest, time.Duration, bool, time.Duration, <-chan time.Time) chan attemptResult {
		output := make(chan attemptResult)
		close(output)
		return output
	}

	var events []Progress
	cfg := Options{
		Context:     context.Background(),
		Concurrency: 1,
		OnProgress: func(progress Progress) {
			events = append(events, progress)
		},
	}
	requests := []attemptRequest{{address: address, proxyScope: target.LocalScopeID}}
	if _, err := executeRequestsWithRunner(store, cfg, requests, 5, "test", runner); err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0] != (Progress{Completed: 0, Total: 5, Address: address}) || !events[1].Done {
		t.Fatalf("unexpected progress sequence: %#v", events)
	}
}

func TestExecuteRequestsEmitsCooldownCountdownBeforeAttempts(t *testing.T) {
	database := storetest.OpenDB(t)
	store := &workspace.Store{DB: database}
	const address = "192.0.2.52:22"
	runner := func(context.Context, remote.Dialer, int, []attemptRequest, time.Duration, bool, time.Duration, <-chan time.Time) chan attemptResult {
		output := make(chan attemptResult)
		go func() {
			time.Sleep(130 * time.Millisecond)
			close(output)
		}()
		return output
	}

	var events []Progress
	cfg := Options{
		Context:     context.Background(),
		Concurrency: 1,
		OnProgress: func(progress Progress) {
			events = append(events, progress)
		},
	}
	requests := []attemptRequest{{address: address, proxyScope: target.LocalScopeID}}
	cooldown := 90 * time.Millisecond
	if _, err := executeRequestsWithRunnerAndCooldown(store, cfg, requests, 5, "test", cooldown, runner); err != nil {
		t.Fatal(err)
	}
	if len(events) < 3 {
		t.Fatalf("expected cooldown ticks, ready transition, and done: %#v", events)
	}
	if events[0].CooldownRemaining != cooldown || events[0].CooldownTotal != cooldown || events[0].Total != 5 || events[0].Address != address {
		t.Fatalf("unexpected initial cooldown event: %#v", events[0])
	}
	sawReady := false
	for _, ev := range events[1 : len(events)-1] {
		if ev.CooldownRemaining == 0 && !ev.Done && ev.Total == 5 {
			sawReady = true
		}
	}
	if !sawReady {
		t.Fatalf("cooldown did not transition to active testing: %#v", events)
	}
	if !events[len(events)-1].Done {
		t.Fatalf("missing final Done event: %#v", events)
	}
}

func TestCredentialDisplayAlwaysRedactsReusableMaterial(t *testing.T) {
	if got := credentialDisplay(credential.Entry{CredType: "password", Secret: "secret"}); got != "[REDACTED]" {
		t.Fatalf("password display = %q", got)
	}
	if got := credentialDisplay(credential.Entry{CredType: "key", Secret: "private key"}); got != "[SSH_KEY]" {
		t.Fatalf("key display = %q", got)
	}
}
