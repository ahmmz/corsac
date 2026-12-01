package spray

import (
	"context"
	"crypto/rand"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/ahmmz/corsac/internal/batch"
	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/host"
	"github.com/ahmmz/corsac/internal/remote"
	"github.com/ahmmz/corsac/internal/store"
	"github.com/ahmmz/corsac/internal/workspace"
)

// executeRequests is the single execution and persistence path for queued and
// retest credential-test requests.
func executeRequests(ds *workspace.Store, cfg Options, requests []attemptRequest, totalCredentials int, runLabel string) (Summary, error) {
	return executeRequestsWithRunnerAndCooldown(ds, cfg, requests, totalCredentials, runLabel, penaltyResetDelay+time.Second, executeWorkers)
}

type resultsFunc func(context.Context, remote.Dialer, int, []attemptRequest, time.Duration, bool, time.Duration, <-chan time.Time) chan attemptResult

func executeRequestsWithRunner(ds *workspace.Store, cfg Options, requests []attemptRequest, totalCredentials int, runLabel string, run resultsFunc) (Summary, error) {
	return executeRequestsWithRunnerAndCooldown(ds, cfg, requests, totalCredentials, runLabel, 0, run)
}

func executeRequestsWithRunnerAndCooldown(ds *workspace.Store, cfg Options, requests []attemptRequest, totalCredentials int, runLabel string, initialCooldown time.Duration, run resultsFunc) (summary Summary, err error) {
	started := time.Now()
	summary.Hosts = len(requests)
	defer func() {
		summary.DurationMs = time.Since(started).Milliseconds()
	}()
	ctx := cfg.Context
	if ctx == nil {
		ctx = context.Background()
	}

	if cfg.Randomize {
		if err := shuffleRequests(requests); err != nil {
			return summary, fmt.Errorf("randomize credential-test requests: %w", err)
		}
	}

	var rateLimiter <-chan time.Time
	if cfg.MaxRate > 0 {
		log.Debug().Int("connections_per_second", cfg.MaxRate).Msg("global connection rate limit enabled")
		ticker := time.NewTicker(time.Second / time.Duration(cfg.MaxRate))
		defer ticker.Stop()
		rateLimiter = ticker.C
	}

	results := run(ctx, cfg.Dialer, cfg.Concurrency, requests, cfg.AuthTimeout, cfg.StopOnFirstSuccess, cfg.Delay, rateLimiter)
	var stopCooldown func()
	if len(requests) > 0 {
		stopCooldown = startInitialCooldownProgress(ctx, cfg.OnProgress, totalCredentials, requests[0].address, initialCooldown)
		defer stopCooldown()
	}
	unreachableHosts := make(map[string]int)
	pendingHosts := make(map[string]int)
	acceptedHosts := make(map[string]struct{})

	resultBatches, err := batch.Group(ctx, results, batch.DefaultSize, batch.DefaultTimeout)
	if err != nil {
		return summary, fmt.Errorf("start result batching: %w", err)
	}
	for resultBatch := range resultBatches {
		if stopCooldown != nil {
			stopCooldown()
		}
		successfulAuthentications := make([]credential.Access, 0)
		attemptErrors := make([]AttemptError, 0)
		progressEvents := make([]Progress, 0, len(resultBatch))
		err := ds.DB.WithTx(ctx, func(store *store.DB) error {
			for _, result := range resultBatch {
				entry := result.Credential()
				status := result.Status()

				switch {
				case status == credential.AttemptUntested:
					pendingHosts[result.Addr()]++
					summary.Pending++
				case result.Error() != nil:
					if isUnreachableError(result.Error()) {
						unreachableHosts[result.Addr()]++
					} else {
						attemptErrors = append(attemptErrors, AttemptError{
							Address: result.Addr(), User: entry.User,
							CredentialType: entry.CredType, Error: result.Error(),
						})
					}
					summary.Errors++
				case result.Rejected():
					log.Debug().Str("run", runLabel).Str("host", result.Addr()).Str("user", entry.User).
						Str("credential", credentialDisplay(entry)).Str("credential_type", entry.CredType).
						Msg("SSH authentication rejected")
					summary.Rejected++
				case result.Succeeded():
					level, privilege, _ := result.Access()
					if privilege.Hostname != "" || privilege.OSRelease != "" {
						if err := store.UpdateHostIdentity(result.Addr(), result.ProxyScope(), privilege.Hostname, privilege.OSRelease); err != nil {
							return fmt.Errorf("update host identity: %w", err)
						}
					}
					summary.Accepted++
					acceptedHosts[result.ProxyScope()+"\x00"+result.Addr()] = struct{}{}
					successfulAuthentications = append(successfulAuthentications, credential.Access{
						Address:    result.Addr(),
						ProxyScope: result.ProxyScope(),
						User:       entry.User,
						Secret:     entry.Secret,
						CredType:   entry.CredType,
						Result:     level,
						IsRoot:     privilege.IsRoot,
						HasSudo:    privilege.HasSudo,
						SudoNoPass: privilege.SudoNoPass,
						Record: host.Record{
							Address:    result.Addr(),
							ProxyScope: result.ProxyScope(),
							Hostname:   privilege.Hostname,
							OSRelease:  privilege.OSRelease,
						},
					})
				}

				if err := store.UpdateAttemptResult(result); err != nil {
					return err
				}
				if status != credential.AttemptUntested {
					summary.Total++
					progressEvents = append(progressEvents, Progress{
						Completed: summary.Total,
						Total:     totalCredentials,
						Succeeded: summary.Accepted,
						Failed:    summary.Rejected + summary.Errors,
						Address:   result.Addr(),
					})
				}
			}
			return nil
		})
		if err != nil {
			return summary, fmt.Errorf("persist credential test batch: %w", err)
		}
		if cfg.OnAuthSuccess != nil {
			for _, access := range successfulAuthentications {
				cfg.OnAuthSuccess(access)
			}
		}
		if cfg.OnAttemptError != nil {
			for _, attemptErr := range attemptErrors {
				cfg.OnAttemptError(attemptErr)
			}
		}
		if cfg.OnProgress != nil {
			for _, event := range progressEvents {
				cfg.OnProgress(event)
			}
		}
	}

	if stopCooldown != nil {
		stopCooldown()
	}
	if err := ctx.Err(); err != nil {
		return summary, err
	}
	if cfg.OnProgress != nil {
		cfg.OnProgress(Progress{
			Completed: summary.Total,
			Total:     totalCredentials,
			Succeeded: summary.Accepted,
			Failed:    summary.Rejected + summary.Errors,
			Done:      true,
		})
	}
	for _, failures := range unreachableHosts {
		summary.UnreachableAttempts += failures
	}
	summary.UnreachableHosts = len(unreachableHosts)
	summary.PendingHosts = len(pendingHosts)
	summary.AcceptedHosts = len(acceptedHosts)
	return summary, nil
}

// startInitialCooldownProgress emits live countdown ticks during the workers'
// initial PerSourcePenalties sleep and joins cleanly before result callbacks run.
func startInitialCooldownProgress(ctx context.Context, onProgress func(Progress), totalCredentials int, firstAddress string, cooldown time.Duration) func() {
	if onProgress == nil || totalCredentials <= 0 {
		return func() {}
	}
	if cooldown <= 0 {
		onProgress(Progress{
			Completed: 0,
			Total:     totalCredentials,
			Address:   firstAddress,
		})
		return func() {}
	}

	stop := make(chan struct{})
	done := make(chan struct{})
	deadline := time.Now().Add(cooldown)
	onProgress(Progress{
		Total:             totalCredentials,
		Address:           firstAddress,
		CooldownRemaining: cooldown,
		CooldownTotal:     cooldown,
	})

	tick := time.Second
	if cooldown < tick {
		tick = max(10*time.Millisecond, cooldown/3)
	}
	go func() {
		defer close(done)
		ticker := time.NewTicker(tick)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-stop:
				return
			case now := <-ticker.C:
				remaining := deadline.Sub(now)
				if remaining <= 0 {
					onProgress(Progress{
						Completed: 0,
						Total:     totalCredentials,
						Address:   firstAddress,
					})
					return
				}
				onProgress(Progress{
					Total:             totalCredentials,
					Address:           firstAddress,
					CooldownRemaining: remaining,
					CooldownTotal:     cooldown,
				})
			}
		}
	}()

	var once sync.Once
	return func() {
		once.Do(func() {
			close(stop)
			<-done
		})
	}
}

func shuffleRequests(requests []attemptRequest) error {
	for i := len(requests) - 1; i > 0; i-- {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return err
		}
		j := int(n.Int64())
		requests[i], requests[j] = requests[j], requests[i]
	}
	return nil
}

func credentialDisplay(entry credential.Entry) string {
	if entry.CredType == "key" {
		return "[SSH_KEY]"
	}
	return "[REDACTED]"
}

func isUnreachableError(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "connection refused") ||
		strings.Contains(message, "timeout") ||
		strings.Contains(message, "no route to host") ||
		strings.Contains(message, "proxy_scope is unreachable")
}
