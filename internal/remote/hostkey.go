package remote

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/crypto/ssh"

	"github.com/ahmmz/corsac/internal/target"
)

type HostKeyResult struct {
	Target      target.Endpoint
	Fingerprint string
	IsHoneypot  bool
	Err         error
}

// ScanResult preserves banner and host-key results until the persistence
// boundary so discovery failures are not represented as empty SSH hosts.
type ScanResult struct {
	Target      target.Endpoint
	Status      ScanStatus
	Banner      string
	Fingerprint string
	IsHoneypot  bool
	Err         error
}

// hostKeyGrabAttempts caps redials for MaxStartups bursts or transient drops.
const (
	hostKeyGrabAttempts  = 5
	hostKeyGrabBaseDelay = 200 * time.Millisecond
	hostKeyGrabMaxDelay  = 2 * time.Second
)

func hostKeyGrabRetryDelay(attempt int, rng func(int64) int64) time.Duration {
	jitterRange := hostKeyGrabBaseDelay << (attempt - 1)
	if jitterRange > hostKeyGrabMaxDelay || jitterRange <= 0 {
		jitterRange = hostKeyGrabMaxDelay
	}
	return time.Duration(rng(int64(jitterRange)))
}

// isTransientHandshakeError reports whether a failed handshake looks like a
// short pre-auth disconnect (rate limiting, MaxStartups drop, reset) that a
// retry can clear.
func isTransientHandshakeError(err error) bool {
	if err == nil {
		return false
	}
	errStr := err.Error()
	if !strings.Contains(errStr, "ssh: handshake failed") {
		return false
	}
	return strings.Contains(errStr, "EOF") || strings.Contains(errStr, "connection reset")
}

// errHostKeyCaptured stops the handshake from inside HostKeyCallback as soon as
// the fingerprint is captured, keeping a plain grab at the cheap no-auth penalty.
var errHostKeyCaptured = errors.New("host key captured")

// GrabHostKey captures the server's SSH host key. When authProbe is true, it
// also sends a dummy credential and flags servers that accept it as honeypots.
func GrabHostKey(ctx context.Context, dialer Dialer, endpoint target.Endpoint, timeout time.Duration, authProbe bool) HostKeyResult {
	result := HostKeyResult{Target: endpoint}

	captureFingerprint := func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		result.Fingerprint = ssh.FingerprintSHA256(key)
		if !authProbe {
			return errHostKeyCaptured
		}
		return nil
	}

	user := "scan"
	if endpoint.Address != "" {
		user = fmt.Sprintf("scan-%s", endpoint.Address)
	}

	config := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.Password("scan")},
		HostKeyCallback: captureFingerprint,
		Timeout:         timeout,
		ClientVersion:   OpSecSSHClientVersion,
	}

	var err error
	for attempt := 1; attempt <= hostKeyGrabAttempts; attempt++ {
		var client *ssh.Client
		client, err = DialWithDeadline(ctx, dialer, "tcp", endpoint.HostPort(), config)
		if err == nil {
			_ = client.Close()
			result.IsHoneypot = true
		}

		if result.Fingerprint != "" || !isTransientHandshakeError(err) {
			break
		}
		if attempt < hostKeyGrabAttempts {
			delay := hostKeyGrabRetryDelay(attempt, rand.Int64N)
			log.Debug().Err(err).Str("host", endpoint.HostPort()).Int("attempt", attempt).
				Dur("backoff", delay).Msg("SSH host-key retrieval hit a transient disconnect; retrying")
			if !Sleep(ctx, delay) {
				err = ctx.Err()
				break
			}
		}
	}

	if result.Fingerprint == "" {
		if isTransientHandshakeError(err) {
			err = fmt.Errorf("%w: %w", ErrSourcePenalty, err)
			log.Debug().Str("host", endpoint.HostPort()).Msg("SSH host-key retrieval exhausted retries on transient resets; treating as source penalty")
		} else {
			log.Debug().Err(err).Str("host", endpoint.HostPort()).Msg("SSH host-key retrieval failed")
		}
		result.Err = err
	}
	return result
}

func hostKeyWorker(ctx context.Context, dialer Dialer, jobs <-chan BannerResult, results chan<- ScanResult, timeout time.Duration, limiter *PenaltyLimiter, honeypotAuthProbe bool) {
	for {
		select {
		case <-ctx.Done():
			return
		case host, ok := <-jobs:
			if !ok {
				return
			}
			result := ScanResult{
				Target: host.Target,
				Status: host.Status,
				Banner: host.Banner,
				Err:    host.Err,
			}
			if host.Status == ScanSSH {
				penaltyKey := host.Target.HostPort()
				if limiter != nil {
					if wait := limiter.Pause(penaltyKey); wait > 0 {
						if !Sleep(ctx, wait) {
							return
						}
					}
				}
				authProbe := honeypotAuthProbe || isSuspiciousBanner(host.Banner)
				hostKey := GrabHostKey(ctx, dialer, host.Target, timeout, authProbe)
				result.Fingerprint = hostKey.Fingerprint
				result.IsHoneypot = hostKey.IsHoneypot || isSuspiciousBanner(host.Banner)
				result.Err = hostKey.Err
				if hostKey.Fingerprint == "" {
					if errors.Is(hostKey.Err, ErrSourcePenalty) {
						result.Status = ScanSourcePenalty
						if limiter != nil {
							limiter.Blocked(penaltyKey)
						}
					} else {
						result.Status = ScanHostKeyFailure
					}
				} else {
					if limiter != nil {
						if authProbe {
							limiter.Record(penaltyKey, PenaltyAuthFailure)
						} else {
							limiter.Record(penaltyKey, PenaltyNoAuth)
						}
					}
					if !result.IsHoneypot && bannerClaimsOpenSSH(host.Banner) {
						if limiter != nil {
							if wait := limiter.Pause(penaltyKey); wait > 0 {
								if !Sleep(ctx, wait) {
									return
								}
							}
						}
						hassh, hasshErr := grabHASSH(ctx, dialer, host.Target, timeout)
						if hasshErr == nil {
							if limiter != nil {
								limiter.Record(penaltyKey, PenaltyNoAuth)
							}
							if isHoneypotByHASSH(host.Banner, hassh) {
								result.IsHoneypot = true
							}
						}
					}
				}
			}
			select {
			case <-ctx.Done():
				return
			case results <- result:
			}
		}
	}
}

func FetchHostKeys(ctx context.Context, dialer Dialer, numWorkers int, scanResults <-chan BannerResult, timeout time.Duration, honeypotAuthProbe bool) <-chan ScanResult {
	if numWorkers < 1 {
		numWorkers = 1
	}
	var wg sync.WaitGroup

	bufferSize := max(numWorkers*128, 1024)
	results := make(chan ScanResult, bufferSize)
	limiter := NewPenaltyLimiter()

	for range numWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			hostKeyWorker(ctx, dialer, scanResults, results, timeout, limiter, honeypotAuthProbe)
		}()
	}

	go func() {
		wg.Wait()
		close(results)
	}()

	return results
}
