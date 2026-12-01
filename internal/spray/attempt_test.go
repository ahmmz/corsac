package spray

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/remote"
)

func TestResultConstructors(t *testing.T) {
	addr := "192.168.1.100:22"
	cred := credential.Entry{
		User:     "root",
		Secret:   "password123",
		CredType: "password",
	}
	testErr := errors.New("connection refused")
	priv := credential.Privilege{
		IsRoot:     true,
		HasSudo:    false,
		SudoNoPass: false,
	}

	t.Run("newErrorResult", func(t *testing.T) {
		result := newErrorResult(addr, "local", cred, testErr)

		if result.Error() == nil {
			t.Error("Expected error to be set")
		}
		if !errors.Is(result.Error(), testErr) {
			t.Errorf("Expected error %v, got %v", testErr, result.Error())
		}

		if result.access != nil {
			t.Error("Expected access to be nil for error result")
		}

		if result.Succeeded() {
			t.Error("Error result should not report success")
		}
		if result.Rejected() {
			t.Error("Error result should not report failure (auth was not attempted)")
		}

		if result.Addr() != addr {
			t.Errorf("Expected addr %s, got %s", addr, result.Addr())
		}
		if result.Credential().User != cred.User {
			t.Errorf("Expected user %s, got %s", cred.User, result.Credential().User)
		}
	})

	t.Run("newRejectedResult", func(t *testing.T) {
		result := newRejectedResult(addr, "local", cred)

		if result.Error() != nil {
			t.Errorf("Expected no error, got %v", result.Error())
		}

		if result.access != nil {
			t.Error("Expected access to be nil for failure result")
		}

		if !result.Rejected() {
			t.Error("Failure result should report Failed() = true")
		}
		if result.Succeeded() {
			t.Error("Failure result should report Succeeded() = false")
		}

		if result.Addr() != addr {
			t.Errorf("Expected addr %s, got %s", addr, result.Addr())
		}
		if result.Credential().User != cred.User {
			t.Errorf("Expected user %s, got %s", cred.User, result.Credential().User)
		}
	})

	t.Run("newSuccessResult", func(t *testing.T) {
		result := newSuccessResult(addr, "local", cred, "exec", priv)

		if result.Error() != nil {
			t.Errorf("Expected no error, got %v", result.Error())
		}

		if result.access == nil {
			t.Fatal("Expected access to be set for success result")
		}

		if !result.Succeeded() {
			t.Error("Succeeded result should report Succeeded() = true")
		}
		if result.Rejected() {
			t.Error("Rejected result should report Failed() = false")
		}

		level, accessPriv, ok := result.Access()
		if !ok {
			t.Fatal("Expected Access() to return ok=true")
		}
		if level != "exec" {
			t.Errorf("Expected level 'exec', got '%s'", level)
		}
		if accessPriv.IsRoot != priv.IsRoot {
			t.Errorf("Expected IsRoot %v, got %v", priv.IsRoot, accessPriv.IsRoot)
		}

		if result.Addr() != addr {
			t.Errorf("Expected addr %s, got %s", addr, result.Addr())
		}
		if result.Credential().User != cred.User {
			t.Errorf("Expected user %s, got %s", cred.User, result.Credential().User)
		}
	})
}

func TestResultStatus(t *testing.T) {
	entry := credential.Entry{User: "root", Secret: "secret", CredType: "password"}
	tests := []struct {
		name   string
		result attemptResult
		want   credential.AttemptStatus
	}{
		{
			name:   "authentication accepted",
			result: newSuccessResult("192.0.2.1:22", "local", entry, "exec", credential.Privilege{}),
			want:   credential.AttemptAccepted,
		},
		{
			name:   "authentication rejected",
			result: newRejectedResult("192.0.2.1:22", "local", entry),
			want:   credential.AttemptRejected,
		},
		{
			name:   "network failure",
			result: newErrorResult("192.0.2.1:22", "local", entry, errors.New("connection refused")),
			want:   credential.AttemptRetryableError,
		},
		{
			name:   "deadline failure",
			result: newErrorResult("192.0.2.1:22", "local", entry, context.DeadlineExceeded),
			want:   credential.AttemptRetryableError,
		},
		{
			name:   "host-key trust failure",
			result: newErrorResult("192.0.2.1:22", "local", entry, remote.ErrHostKeyFingerprintRequired),
			want:   credential.AttemptTrustError,
		},
		{
			name:   "wrapped cancellation",
			result: newErrorResult("192.0.2.1:22", "local", entry, fmt.Errorf("dial stopped: %w", context.Canceled)),
			want:   credential.AttemptCancelled,
		},
		{
			name:   "circuit-open leaves credential untested",
			result: newUntestedResult("192.0.2.1:22", "local", entry),
			want:   credential.AttemptUntested,
		},
		{
			name:   "source-penalty leaves credential untested",
			result: newErrorResult("192.0.2.1:22", "local", entry, fmt.Errorf("grab: %w", remote.ErrSourcePenalty)),
			want:   credential.AttemptUntested,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := test.result.Status(); got != test.want {
				t.Fatalf("got status %q, want %q", got, test.want)
			}
		})
	}
}

func TestCircuitBreakerLeavesUnattemptedCredentialsUntested(t *testing.T) {
	credentials := make([]credential.Entry, 6)
	for index := range credentials {
		credentials[index] = credential.Entry{
			User: "user" + fmt.Sprint(index), Secret: "secret", CredType: "password",
		}
	}
	jobs := make(chan attemptRequest, 1)
	jobs <- attemptRequest{address: "192.0.2.1:22", proxyScope: "local", hostFingerprint: "SHA256:test", credentials: credentials}
	close(jobs)
	results := make(chan attemptResult, len(credentials))
	testCalls := 0
	test := func(context.Context, remote.Dialer, string, string, string, string, time.Duration) (string, credential.Privilege, error) {
		testCalls++
		return "", credential.Privilege{}, errors.New("connection refused")
	}

	attemptWorkerWithAuthenticator(
		context.Background(), remote.NewDirectDialer(), jobs, results, time.Second, true, 0, nil,
		0, test, remote.NewPenaltyLimiter(),
	)

	if testCalls != 4 {
		t.Fatalf("made %d credential test calls, want 4 before circuit opened", testCalls)
	}
	if len(results) != len(credentials) {
		t.Fatalf("produced %d results, want %d durable results", len(results), len(credentials))
	}
	var retryable, untested int
	for range credentials {
		switch result := <-results; result.Status() {
		case credential.AttemptRetryableError:
			retryable++
		case credential.AttemptUntested:
			untested++
		default:
			t.Fatalf("unexpected circuit-breaker status: %s", result.Status())
		}
	}
	if retryable != 4 || untested != 2 {
		t.Fatalf("got retryable=%d untested=%d, want retryable=4 untested=2", retryable, untested)
	}
}

func TestSourcePenaltyLeavesRemainingCredentialsUntested(t *testing.T) {
	credentials := make([]credential.Entry, 5)
	for index := range credentials {
		credentials[index] = credential.Entry{
			User: "user" + fmt.Sprint(index), Secret: "secret", CredType: "password",
		}
	}
	jobs := make(chan attemptRequest, 1)
	jobs <- attemptRequest{address: "192.0.2.1:22", proxyScope: "local", hostFingerprint: "SHA256:test", credentials: credentials}
	close(jobs)
	results := make(chan attemptResult, len(credentials))

	testCalls := 0
	test := func(context.Context, remote.Dialer, string, string, string, string, time.Duration) (string, credential.Privilege, error) {
		testCalls++
		// The first credential is cleanly rejected. The second hits a source penalty
		if testCalls == 1 {
			return "", credential.Privilege{}, nil
		}
		return "", credential.Privilege{}, fmt.Errorf("reset: %w", remote.ErrSourcePenalty)
	}

	attemptWorkerWithAuthenticator(
		context.Background(), remote.NewDirectDialer(), jobs, results, time.Second, true, 0, nil,
		0, test, remote.NewPenaltyLimiter(),
	)

	// The worker must stop connecting once it is penalised. It makes two calls,
	// one rejection and one penalised attempt, and never all five.
	if testCalls != 2 {
		t.Fatalf("made %d test calls, want 2 before the penalty stopped further attempts", testCalls)
	}
	if len(results) != len(credentials) {
		t.Fatalf("produced %d results, want %d durable results", len(results), len(credentials))
	}

	var rejected, untested int
	for range credentials {
		switch result := <-results; result.Status() {
		case credential.AttemptRejected:
			rejected++
		case credential.AttemptUntested:
			untested++
		default:
			t.Fatalf("unexpected status under source penalty: %s", result.Status())
		}
	}
	// Entry 0 is rejected. Entry 1 hits the penalty, and credentials 2
	// to 4 are then left untested. That is 1 rejected and 4 untested.
	if rejected != 1 || untested != 4 {
		t.Fatalf("got rejected=%d untested=%d, want rejected=1 untested=4", rejected, untested)
	}
}

// TestResultQueryMethods tests the query methods in detail
func TestResultQueryMethods(t *testing.T) {
	addr := "10.0.0.1:22"
	cred := credential.Entry{
		User:     "admin",
		Secret:   "admin123",
		CredType: "password",
	}

	t.Run("Failed method", func(t *testing.T) {
		// Failure result should return true
		failure := newRejectedResult(addr, "local", cred)
		if !failure.Rejected() {
			t.Error("newRejectedResult should produce Failed() = true")
		}

		// Error result should return false (not a failure, it's an error)
		errorResult := newErrorResult(addr, "local", cred, errors.New("timeout"))
		if errorResult.Rejected() {
			t.Error("newErrorResult should produce Failed() = false")
		}

		// Success result should return false
		success := newSuccessResult(addr, "local", cred, "exec", credential.Privilege{})
		if success.Rejected() {
			t.Error("newSuccessResult should produce Failed() = false")
		}
	})

	t.Run("Succeeded method", func(t *testing.T) {
		// Success result should return true
		success := newSuccessResult(addr, "local", cred, "tunnel", credential.Privilege{})
		if !success.Succeeded() {
			t.Error("newSuccessResult should produce Succeeded() = true")
		}

		// Failure result should return false
		failure := newRejectedResult(addr, "local", cred)
		if failure.Succeeded() {
			t.Error("newRejectedResult should produce Succeeded() = false")
		}

		// Error result should return false
		errorResult := newErrorResult(addr, "local", cred, errors.New("network error"))
		if errorResult.Succeeded() {
			t.Error("newErrorResult should produce Succeeded() = false")
		}
	})

	t.Run("Error method", func(t *testing.T) {
		testErr := errors.New("connection timeout")

		// Error result should return the error
		errorResult := newErrorResult(addr, "local", cred, testErr)
		if !errors.Is(errorResult.Error(), testErr) {
			t.Errorf("Expected error %v, got %v", testErr, errorResult.Error())
		}

		// Success result should return nil
		success := newSuccessResult(addr, "local", cred, "auth", credential.Privilege{})
		if success.Error() != nil {
			t.Errorf("Expected no error, got %v", success.Error())
		}

		// Failure result should return nil
		failure := newRejectedResult(addr, "local", cred)
		if failure.Error() != nil {
			t.Errorf("Expected no error, got %v", failure.Error())
		}
	})

	t.Run("Access method", func(t *testing.T) {
		// Success result should return access details
		priv := credential.Privilege{
			IsRoot:     false,
			HasSudo:    true,
			SudoNoPass: true,
		}
		success := newSuccessResult(addr, "local", cred, "exec", priv)
		level, accessPriv, ok := success.Access()
		if !ok {
			t.Fatal("Expected Access() to return ok=true for success")
		}
		if level != "exec" {
			t.Errorf("Expected level 'exec', got '%s'", level)
		}
		if accessPriv.HasSudo != true || accessPriv.SudoNoPass != true {
			t.Error("Expected privilege info to match")
		}

		// Failure result should return ok=false
		failure := newRejectedResult(addr, "local", cred)
		_, _, ok = failure.Access()
		if ok {
			t.Error("Expected Access() to return ok=false for failure")
		}

		// Error result should return ok=false
		errorResult := newErrorResult(addr, "local", cred, errors.New("error"))
		_, _, ok = errorResult.Access()
		if ok {
			t.Error("Expected Access() to return ok=false for error")
		}
	})

	t.Run("Addr method", func(t *testing.T) {
		testAddr := "192.168.100.50:2222"
		result := newRejectedResult(testAddr, "local", cred)
		if result.Addr() != testAddr {
			t.Errorf("Expected addr %s, got %s", testAddr, result.Addr())
		}
	})

	t.Run("Credential method", func(t *testing.T) {
		testCred := credential.Entry{
			User:     "testuser",
			Secret:   "testpass",
			CredType: "password",
		}
		result := newSuccessResult(addr, "local", testCred, "tunnel", credential.Privilege{})
		gotCred := result.Credential()
		if gotCred.User != testCred.User || gotCred.Secret != testCred.Secret {
			t.Errorf("Expected credential %+v, got %+v", testCred, gotCred)
		}
	})
}

// TestResultAccessLevels tests different access levels
func TestResultAccessLevels(t *testing.T) {
	addr := "172.16.0.10:22"
	cred := credential.Entry{User: "test", Secret: "test", CredType: "password"}

	testCases := []struct {
		name  string
		level string
		priv  credential.Privilege
	}{
		{
			name:  "exec access",
			level: "exec",
			priv:  credential.Privilege{IsRoot: true, HasSudo: false, SudoNoPass: false},
		},
		{
			name:  "tunnel access",
			level: "tunnel",
			priv:  credential.Privilege{},
		},
		{
			name:  "auth only access",
			level: "auth",
			priv:  credential.Privilege{},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := newSuccessResult(addr, "local", cred, tc.level, tc.priv)

			if !result.Succeeded() {
				t.Error("Expected Succeeded() = true")
			}

			level, priv, ok := result.Access()
			if !ok {
				t.Fatal("Expected Access() to return ok=true")
			}

			if level != tc.level {
				t.Errorf("Expected level '%s', got '%s'", tc.level, level)
			}

			if tc.level == "exec" {
				// For exec, privilege should match
				if priv.IsRoot != tc.priv.IsRoot {
					t.Errorf("Expected IsRoot %v, got %v", tc.priv.IsRoot, priv.IsRoot)
				}
			}
		})
	}
}

// TestResultStateInvariants tests that invalid states cannot exist
func TestResultStateInvariants(t *testing.T) {
	addr := "10.1.1.1:22"
	cred := credential.Entry{User: "root", Secret: "root", CredType: "password"}

	t.Run("Cannot have both error and access", func(t *testing.T) {
		// Error results should never have access
		errorResult := newErrorResult(addr, "local", cred, errors.New("test error"))
		if errorResult.access != nil {
			t.Error("Error result should have access = nil")
		}
		if errorResult.Succeeded() {
			t.Error("Error result should not report success")
		}
	})

	t.Run("Cannot have neither error nor access and not be failure", func(t *testing.T) {
		// Failure results should have no error and no access
		failure := newRejectedResult(addr, "local", cred)
		if failure.Error() != nil {
			t.Error("Failure result should have error = nil")
		}
		if failure.access != nil {
			t.Error("Failure result should have access = nil")
		}
		if !failure.Rejected() {
			t.Error("Result with no error and no access should be a failure")
		}
	})

	t.Run("Success must have access", func(t *testing.T) {
		// Success results must have access
		success := newSuccessResult(addr, "local", cred, "exec", credential.Privilege{IsRoot: true})
		if success.access == nil {
			t.Fatal("Success result must have access != nil")
		}
		if success.Error() != nil {
			t.Error("Success result should have error = nil")
		}
		if !success.Succeeded() {
			t.Error("Result with access should report success")
		}
	})

	t.Run("Mutually exclusive states", func(t *testing.T) {
		// A result can only be in ONE state: error, failure, or success

		// Error state
		errorResult := newErrorResult(addr, "local", cred, errors.New("error"))
		errorCount := 0
		if errorResult.Error() != nil {
			errorCount++
		}
		if errorResult.Rejected() {
			errorCount++
		}
		if errorResult.Succeeded() {
			errorCount++
		}
		if errorCount != 1 {
			t.Errorf("Error result should be in exactly 1 state, got %d", errorCount)
		}

		// Failure state
		failure := newRejectedResult(addr, "local", cred)
		failureCount := 0
		if failure.Error() != nil {
			failureCount++
		}
		if failure.Rejected() {
			failureCount++
		}
		if failure.Succeeded() {
			failureCount++
		}
		if failureCount != 1 {
			t.Errorf("Failure result should be in exactly 1 state, got %d", failureCount)
		}

		// Success state
		success := newSuccessResult(addr, "local", cred, "tunnel", credential.Privilege{})
		successCount := 0
		if success.Error() != nil {
			successCount++
		}
		if success.Rejected() {
			successCount++
		}
		if success.Succeeded() {
			successCount++
		}
		if successCount != 1 {
			t.Errorf("Success result should be in exactly 1 state, got %d", successCount)
		}
	})
}

// TestResultPrivilegeInfoHandling tests privilege info is handled correctly
func TestResultPrivilegeInfoHandling(t *testing.T) {
	addr := "192.168.1.1:22"
	cred := credential.Entry{User: "admin", Secret: "admin", CredType: "password"}

	t.Run("Privilege info only meaningful for exec", func(t *testing.T) {
		// For exec access, privilege info should be preserved
		execPriv := credential.Privilege{
			IsRoot:     true,
			HasSudo:    true,
			SudoNoPass: false,
		}
		execResult := newSuccessResult(addr, "local", cred, "exec", execPriv)
		level, priv, ok := execResult.Access()
		if !ok {
			t.Fatal("Expected access for exec result")
		}
		if level != "exec" {
			t.Errorf("Expected level 'exec', got '%s'", level)
		}
		if priv.IsRoot != true || priv.HasSudo != true {
			t.Error("Expected privilege info to be preserved for exec")
		}

		// For tunnel/auth, privilege info is not applicable (but stored anyway)
		tunnelResult := newSuccessResult(addr, "local", cred, "tunnel", credential.Privilege{})
		level, priv, ok = tunnelResult.Access()
		if !ok {
			t.Fatal("Expected access for tunnel result")
		}
		if level != "tunnel" {
			t.Errorf("Expected level 'tunnel', got '%s'", level)
		}
		// Privilege should be empty for non-exec
		if priv.IsRoot || priv.HasSudo || priv.SudoNoPass {
			t.Error("Expected empty privilege for tunnel access")
		}
	})

	t.Run("Failure has no privilege info", func(t *testing.T) {
		failure := newRejectedResult(addr, "local", cred)
		_, priv, ok := failure.Access()
		if ok {
			t.Error("Failure should not have access info")
		}
		// Returned privilege should be zero value
		if priv.IsRoot || priv.HasSudo || priv.SudoNoPass {
			t.Error("Expected zero privilege for failure")
		}
	})

	t.Run("Error has no privilege info", func(t *testing.T) {
		errorResult := newErrorResult(addr, "local", cred, errors.New("error"))
		_, priv, ok := errorResult.Access()
		if ok {
			t.Error("Error should not have access info")
		}
		// Returned privilege should be zero value
		if priv.IsRoot || priv.HasSudo || priv.SudoNoPass {
			t.Error("Expected zero privilege for error")
		}
	})
}

// TestResultWithSSHKeyCredentials tests results with SSH keys
func TestResultWithSSHKeyCredentials(t *testing.T) {
	addr := "10.0.0.5:22"
	keyCred := credential.Entry{
		User:     "deploy",
		Secret:   credential.Secret(strings.Join([]string{"-----BEGIN RSA", " PRIVATE KEY-----\ntest\n-----END RSA PRIVATE KEY-----"}, "")),
		CredType: "key",
	}

	t.Run("SSH key success", func(t *testing.T) {
		result := newSuccessResult(addr, "local", keyCred, "exec", credential.Privilege{IsRoot: false})
		if !result.Succeeded() {
			t.Error("Expected success with SSH key")
		}
		cred := result.Credential()
		if cred.CredType != "key" {
			t.Errorf("Expected CredType 'key', got '%s'", cred.CredType)
		}
	})

	t.Run("SSH key failure", func(t *testing.T) {
		result := newRejectedResult(addr, "local", keyCred)
		if !result.Rejected() {
			t.Error("Expected failure with SSH key")
		}
		cred := result.Credential()
		if cred.CredType != "key" {
			t.Errorf("Expected CredType 'key', got '%s'", cred.CredType)
		}
	})
}
