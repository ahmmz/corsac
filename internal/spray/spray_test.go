package spray

import (
	"context"
	"testing"
	"time"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/remote"
	"github.com/ahmmz/corsac/internal/target"
)

// TestStopOnFirstSuccessControlsHunting checks the per-host stop rule. The first
// credential is an ordinary success, the second gives privilege, the third would
// follow. By default (stopOnFirstSuccess=false) the worker keeps hunting past the
// ordinary success and stops at the privileged one, so it makes two attempts.
// With stopOnFirstSuccess=true it stops at the first success, so it makes one.
func TestStopOnFirstSuccessControlsHunting(t *testing.T) {
	for _, tc := range []struct {
		name string
		priv credential.Privilege
	}{
		{name: "root", priv: credential.Privilege{IsRoot: true}},
		{name: "sudo", priv: credential.Privilege{HasSudo: true}},
	} {
		for _, stopOnFirstSuccess := range []bool{false, true} {
			name := tc.name + "/hunt"
			if stopOnFirstSuccess {
				name = tc.name + "/stop-first"
			}
			t.Run(name, func(t *testing.T) {
				credentials := []credential.Entry{
					{User: "ordinary", Secret: "secret", CredType: "password"},
					{User: "privileged", Secret: "secret", CredType: "password"},
					{User: "remaining", Secret: "secret", CredType: "password"},
				}
				jobs := make(chan attemptRequest, 2)
				jobs <- attemptRequest{address: "192.0.2.1:22", proxyScope: target.LocalScopeID, credentials: credentials}
				jobs <- attemptRequest{address: "192.0.2.2:22", proxyScope: target.LocalScopeID, credentials: credentials[:1]}
				close(jobs)
				results := make(chan attemptResult, 4)
				authenticate := func(_ context.Context, _ remote.Dialer, _, user, _, _ string, _ time.Duration) (string, credential.Privilege, error) {
					if user == "privileged" {
						return "exec", tc.priv, nil
					}
					return "exec", credential.Privilege{}, nil
				}
				attemptWorkerWithAuthenticator(context.Background(), remote.NewDirectDialer(), jobs, results,
					time.Second, stopOnFirstSuccess, 0, nil, 0, authenticate, remote.NewPenaltyLimiter())
				close(results)
				var firstHost, secondHost int
				for result := range results {
					if !result.Succeeded() {
						t.Fatalf("unexpected result: %v", result.Status())
					}
					if result.Addr() == "192.0.2.1:22" {
						firstHost++
					} else {
						secondHost++
					}
				}
				// stopOnFirstSuccess stops at the ordinary success (1 attempt).
				// Hunting continues to the privileged credential (2 attempts).
				wantFirst := 2
				if stopOnFirstSuccess {
					wantFirst = 1
				}
				if firstHost != wantFirst || secondHost != 1 {
					t.Fatalf("attempts: first host=%d, second host=%d; want %d and 1", firstHost, secondHost, wantFirst)
				}
			})
		}
	}
}

// TestOrdinaryAccessDoesNotStopHost checks that, in the default hunting mode
// (stopOnFirstSuccess=false), an ordinary success keeps the worker testing the
// remaining credentials. Only root or sudo access stops a host early.
func TestOrdinaryAccessDoesNotStopHost(t *testing.T) {
	credentials := []credential.Entry{
		{User: "first", Secret: "secret", CredType: "password"},
		{User: "second", Secret: "secret", CredType: "password"},
	}
	jobs := make(chan attemptRequest, 1)
	jobs <- attemptRequest{address: "192.0.2.1:22", proxyScope: target.LocalScopeID, credentials: credentials}
	close(jobs)
	results := make(chan attemptResult, len(credentials))
	authenticate := func(context.Context, remote.Dialer, string, string, string, string, time.Duration) (string, credential.Privilege, error) {
		return "exec", credential.Privilege{}, nil
	}
	attemptWorkerWithAuthenticator(context.Background(), remote.NewDirectDialer(), jobs, results,
		time.Second, false, 0, nil, 0, authenticate, remote.NewPenaltyLimiter())
	close(results)

	attempted := 0
	for result := range results {
		if !result.Succeeded() {
			t.Fatalf("unexpected result status: %s", result.Status())
		}
		attempted++
	}
	if attempted != len(credentials) {
		t.Fatalf("attempted %d credentials, want %d; ordinary access must not stop the host", attempted, len(credentials))
	}
}

// TestRejectedCredentialsDoNotStopHost checks that a rejected credential does
// not stop the worker. Every credential on the host must be attempted and
// reported as rejected.
func TestRejectedCredentialsDoNotStopHost(t *testing.T) {
	credentials := []credential.Entry{
		{User: "a", Secret: "x", CredType: "password"},
		{User: "b", Secret: "y", CredType: "password"},
		{User: "c", Secret: "z", CredType: "password"},
	}
	jobs := make(chan attemptRequest, 1)
	jobs <- attemptRequest{address: "192.0.2.1:22", proxyScope: target.LocalScopeID, credentials: credentials}
	close(jobs)
	results := make(chan attemptResult, len(credentials))
	authenticate := func(context.Context, remote.Dialer, string, string, string, string, time.Duration) (string, credential.Privilege, error) {
		// An empty level with no error means the server rejected the credential
		return "", credential.Privilege{}, nil
	}
	attemptWorkerWithAuthenticator(context.Background(), remote.NewDirectDialer(), jobs, results,
		time.Second, false, 0, nil, 0, authenticate, remote.NewPenaltyLimiter())
	close(results)

	rejected := 0
	for result := range results {
		if result.Status() != credential.AttemptRejected {
			t.Fatalf("got status %s, want %s", result.Status(), credential.AttemptRejected)
		}
		rejected++
	}
	if rejected != len(credentials) {
		t.Fatalf("got %d rejected results, want %d; every credential must be attempted", rejected, len(credentials))
	}
}
