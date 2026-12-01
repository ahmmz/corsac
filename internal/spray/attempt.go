package spray

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/remote"
)

const (
	// penaltyResetDelay waits at the start of a spray worker so the discover
	// phase's PerSourcePenalties total drops below the server's block threshold
	// before spraying. PenaltyLimiter paces each attempt during the spray.
	penaltyResetDelay = 15 * time.Second
)

type attemptRequest struct {
	address         string
	proxyScope      string
	hostFingerprint string
	credentials     []credential.Entry
}

type accessResult struct {
	level     string               // "exec", "tunnel", "auth"
	privilege credential.Privilege // only valid for "exec" level
}

var errHostCircuitOpen = errors.New("credential left untested because host is unreachable")

type attempt struct {
	address    string
	proxyScope string
	credential credential.Entry
}

// attemptResult holds the outcome of one attempt. A non-nil err is a connection
// or system error, nil err with nil access is an auth rejection, and non-nil
// access with nil err is a successful login.
type attemptResult struct {
	attempt
	access *accessResult // nil if authentication failed or error occurred
	err    error         // nil if no error (including auth failures)
}

func newErrorResult(addr, proxyScope string, cred credential.Entry, err error) attemptResult {
	return attemptResult{
		attempt: attempt{address: addr, proxyScope: proxyScope, credential: cred},
		access:  nil,
		err:     err,
	}
}

// newUntestedResult marks a credential that was not tested because the host
// circuit is open. It stays in the queue and is served again on the next run.
func newUntestedResult(addr, proxyScope string, cred credential.Entry) attemptResult {
	return newErrorResult(addr, proxyScope, cred, errHostCircuitOpen)
}

func newRejectedResult(addr, proxyScope string, cred credential.Entry) attemptResult {
	return attemptResult{
		attempt: attempt{address: addr, proxyScope: proxyScope, credential: cred},
		access:  nil,
		err:     nil,
	}
}

func newSuccessResult(addr, proxyScope string, cred credential.Entry, level string, priv credential.Privilege) attemptResult {
	return attemptResult{
		attempt: attempt{address: addr, proxyScope: proxyScope, credential: cred},
		access:  &accessResult{level: level, privilege: priv},
		err:     nil,
	}
}

// Rejected reports a rejected credential (wrong credentials, no error),
// excluding operational errors.
func (result attemptResult) Rejected() bool {
	return result.err == nil && result.access == nil
}

func (result attemptResult) Succeeded() bool {
	return result.err == nil && result.access != nil
}

func (result attemptResult) Error() error {
	return result.err
}

func (result attemptResult) Access() (level string, priv credential.Privilege, ok bool) {
	if result.access == nil {
		return "", credential.Privilege{}, false
	}
	return result.access.level, result.access.privilege, true
}

func (result attemptResult) Addr() string {
	return result.address
}

func (result attemptResult) ProxyScope() string {
	return result.proxyScope
}

func (result attemptResult) Credential() credential.Entry {
	return result.credential
}

// Status classifies the attempt from its access details and error. A deadline
// failure stays retryable, while caller cancellation is separate.
func (result attemptResult) Status() credential.AttemptStatus {
	if errors.Is(result.err, errHostCircuitOpen) || errors.Is(result.err, remote.ErrSourcePenalty) {
		return credential.AttemptUntested
	}
	if errors.Is(result.err, context.Canceled) {
		return credential.AttemptCancelled
	}
	if remote.IsHostKeyTrustError(result.err) {
		return credential.AttemptTrustError
	}
	if result.err != nil {
		return credential.AttemptRetryableError
	}
	if result.access == nil {
		return credential.AttemptRejected
	}
	return credential.AttemptAccepted
}

type attemptFunc func(context.Context, remote.Dialer, string, string, string, string, time.Duration) (string, credential.Privilege, error)

func attemptWorker(ctx context.Context, dialer remote.Dialer, jobs <-chan attemptRequest, results chan<- attemptResult, timeout time.Duration, stopOnFirstSuccess bool, delay time.Duration, rateLimit <-chan time.Time, limiter *remote.PenaltyLimiter) {
	attemptWorkerWithAuthenticator(ctx, dialer, jobs, results, timeout, stopOnFirstSuccess, delay, rateLimit,
		penaltyResetDelay+time.Second, remote.SSHAuthAttempt, limiter)
}

func attemptWorkerWithAuthenticator(
	ctx context.Context,
	dialer remote.Dialer,
	jobs <-chan attemptRequest,
	results chan<- attemptResult,
	timeout time.Duration,
	stopOnFirstSuccess bool,
	delay time.Duration,
	rateLimit <-chan time.Time,
	initialDelay time.Duration,
	test attemptFunc,
	limiter *remote.PenaltyLimiter,
) {
	for {
		var request attemptRequest
		var ok bool
		select {
		case <-ctx.Done():
			return
		case request, ok = <-jobs:
			if !ok {
				return
			}
		}

		// Panic wrapper so a bug on one host cannot kill the worker goroutine,
		// allowing it to loop back for the next host.
		func(request attemptRequest) {
			defer func() {
				if r := recover(); r != nil {
					log.Error().Interface("panic", r).Str("host", request.address).Msg("credential test worker panicked")
				}
			}()

			// Wait so the PerSourcePenalties total drops: discover's host-key grab
			// uses a fake user (+5s penalty), and 16s brings it below the 15s block
			// threshold.
			if !remote.Sleep(ctx, initialDelay) {
				return
			}

			failures := 0
			penaltyKey := request.address + "|" + request.proxyScope
			for i, credential := range request.credentials {
				select {
				case <-ctx.Done():
					return
				default:
				}

				if rateLimit != nil {
					select {
					case <-ctx.Done():
						return
					case <-rateLimit:
					}
				}

				// After repeated connection errors, hold remaining work: these
				// credentials were not attempted and must stay pending.
				if failures > 3 {
					for _, remainingCred := range request.credentials[i:] {
						res := newUntestedResult(request.address, request.proxyScope, remainingCred)
						select {
						case <-ctx.Done():
							return
						case results <- res:
						}
					}
					break
				}

				// Pace against the destination's PerSourcePenalties total to stay
				// under the server's block threshold. Workers and the discover phase
				// share the limiter, so it reflects the whole source, not this worker.
				if limiter != nil {
					if wait := limiter.Pause(penaltyKey); wait > 0 {
						log.Debug().Str("host", request.address).Dur("wait", wait).Msg("pacing to stay under source penalty threshold")
						if !remote.Sleep(ctx, wait) {
							return
						}
					}
				}

				level, priv, err := test(ctx, dialer, request.address, credential.User, credential.Secret.Reveal(), request.hostFingerprint, timeout)

				// Record what the server saw so shared pacing stays correct: a
				// rejected credential is a failed auth (~5s penalty), a connection
				// error costs the lighter no-auth amount.
				if limiter != nil {
					if err == nil && level == "" {
						limiter.Record(penaltyKey, remote.PenaltyAuthFailure)
					} else if err != nil && !errors.Is(err, remote.ErrSourcePenalty) {
						limiter.Record(penaltyKey, remote.PenaltyNoAuth)
					}
				}

				// A source penalty blocks every connection from the source during the
				// penalty period, and more connections extend the block. Stop testing
				// this host and mark this and the remaining credentials untested so a
				// later run retries them after the configured delay.
				if errors.Is(err, remote.ErrSourcePenalty) {
					log.Debug().Str("host", request.address).Msg("source penalty detected, holding remaining credentials for host")
					if limiter != nil {
						limiter.Blocked(penaltyKey)
					}
					for _, remainingCred := range request.credentials[i:] {
						res := newUntestedResult(request.address, request.proxyScope, remainingCred)
						select {
						case <-ctx.Done():
							return
						case results <- res:
						}
					}
					break
				}

				var res attemptResult
				if err != nil {
					res = newErrorResult(request.address, request.proxyScope, credential, err)
					failures++
				} else if level == "" {
					res = newRejectedResult(request.address, request.proxyScope, credential)
				} else {
					res = newSuccessResult(request.address, request.proxyScope, credential, level, priv)
				}

				select {
				case <-ctx.Done():
					return
				case results <- res:
				}

				// Stop testing this host once it yields the wanted access. By default
				// stop only on a root or sudo login and keep trying after an ordinary
				// login, while stopOnFirstSuccess stops on the first login of any kind.
				if res.Succeeded() {
					if stopOnFirstSuccess {
						log.Debug().Str("host", request.address).Str("user", credential.User).Msg("credential testing stopped after first success")
						break
					}
					if priv.IsRoot || priv.HasSudo {
						log.Debug().Str("host", request.address).Str("user", credential.User).Msg("credential testing stopped after privileged access")
						break
					}
				}

				if !remote.Sleep(ctx, delay) {
					return
				}
			}
		}(request)
	}
}

func executeWorkers(ctx context.Context, dialer remote.Dialer, numWorkers int, requests []attemptRequest, timeout time.Duration, stopOnFirstSuccess bool, delay time.Duration, rateLimit <-chan time.Time) chan attemptResult {
	var wg sync.WaitGroup

	if numWorkers < 1 {
		numWorkers = 1
	}

	requestChan := make(chan attemptRequest, numWorkers)

	go func() {
		defer close(requestChan)
		for _, request := range requests {
			select {
			case <-ctx.Done():
				return
			case requestChan <- request:
			}
		}
	}()

	// Scale buffer with concurrency to reduce blocking.
	bufferSize := max(numWorkers*100, 1000)
	results := make(chan attemptResult, bufferSize)

	// All workers share one limiter so each destination's penalty count reflects
	// the whole source, not one worker.
	limiter := remote.NewPenaltyLimiter()

	for range numWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			attemptWorker(ctx, dialer, requestChan, results, timeout, stopOnFirstSuccess, delay, rateLimit, limiter)
		}()
	}

	go func() {
		wg.Wait()
		close(results)
	}()

	return results
}
