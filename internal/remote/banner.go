package remote

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ahmmz/corsac/internal/target"
)

const (
	maxBannerLineBytes = 255
	maxPreBannerLines  = 4
)

type ScanStatus string

const (
	ScanNetworkFailure ScanStatus = "network_failure"
	ScanTimeout        ScanStatus = "timeout"
	ScanRefused        ScanStatus = "refused"
	ScanUnreachable    ScanStatus = "unreachable"
	ScanCancelled      ScanStatus = "cancelled"
	ScanTCP            ScanStatus = "tcp_open"
	ScanSSH            ScanStatus = "ssh"
	ScanHostKeyFailure ScanStatus = "host_key_failure"
	// ScanSourcePenalty marks a host that answered but then refused the source IP
	// under OpenSSH PerSourcePenalties. Short-lived: retry after the penalty
	// period rather than recording a failure.
	ScanSourcePenalty ScanStatus = "source_penalty"
)

// BannerResult is the first scan stage: the outcome of grabbing an SSH
// protocol banner from a target, before host-key verification.
type BannerResult struct {
	Target target.Endpoint
	Status ScanStatus
	Banner string
	Err    error
}

// GrabBanner establishes one connection and accepts only an SSH protocol
// identification line. Arbitrary TCP services do not advance to host-key
// scanning.
func grabBanner(ctx context.Context, dialer Dialer, endpoint target.Endpoint, connectTimeout, readTimeout time.Duration) BannerResult {
	result := BannerResult{Target: endpoint, Status: ScanNetworkFailure}
	conn, err := dialContext(ctx, dialer, "tcp", endpoint.HostPort(), connectTimeout)
	if err != nil {
		result.Status = classifyScanError(ctx, err)
		result.Err = err
		return result
	}
	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(readTimeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	// SSH jump-host channels do not implement net.Conn deadlines. Closing the
	// connection from a timed context still bounds the read and also handles
	// cancellation for both direct and proxied connections.
	readContext, cancelRead := context.WithDeadline(ctx, deadline)
	defer cancelRead()
	_ = conn.SetReadDeadline(deadline)
	stopRead := context.AfterFunc(readContext, func() { _ = conn.Close() })
	defer stopRead()

	reader := bufio.NewReaderSize(conn, maxBannerLineBytes+2)
	for range maxPreBannerLines + 1 {
		line, readErr := reader.ReadSlice('\n')
		if errors.Is(readErr, bufio.ErrBufferFull) || len(line) > maxBannerLineBytes+2 {
			result.Status = ScanTCP
			result.Err = errors.New("SSH identification line exceeds 255 bytes")
			return result
		}

		line = []byte(strings.TrimRight(string(line), "\r\n"))
		if len(line) > maxBannerLineBytes {
			result.Status = ScanTCP
			result.Err = errors.New("SSH identification line exceeds 255 bytes")
			return result
		}
		if strings.HasPrefix(string(line), "SSH-") {
			if validSSHIdentification(string(line)) {
				result.Status = ScanSSH
				result.Banner = string(line)
				return result
			}
			result.Status = ScanTCP
			result.Err = errors.New("malformed SSH identification line")
			return result
		}

		if readErr != nil {
			if readContext.Err() != nil {
				result.Status = classifyScanError(ctx, readContext.Err())
				result.Err = readContext.Err()
				return result
			}
			result.Status = ScanTCP
			if !errors.Is(readErr, io.EOF) {
				result.Status = classifyScanError(ctx, readErr)
				result.Err = readErr
			}
			return result
		}
	}

	result.Status = ScanTCP
	result.Err = errors.New("SSH identification not found within pre-banner line limit")
	return result
}

func validSSHIdentification(line string) bool {
	for _, character := range line {
		if character < 0x20 || character == 0x7f {
			return false
		}
	}
	identity := strings.SplitN(line, " ", 2)[0]
	parts := strings.SplitN(identity, "-", 3)
	if len(parts) != 3 || parts[0] != "SSH" || parts[2] == "" {
		return false
	}
	protocol := strings.Split(parts[1], ".")
	if len(protocol) != 2 || protocol[0] == "" || protocol[1] == "" {
		return false
	}
	for _, component := range protocol {
		for _, character := range component {
			if character < '0' || character > '9' {
				return false
			}
		}
	}
	return true
}

func dialContext(ctx context.Context, dialer Dialer, network, address string, timeout time.Duration) (net.Conn, error) {
	if contextDialer, ok := dialer.(interface {
		DialContext(context.Context, string, string, time.Duration) (net.Conn, error)
	}); ok {
		return contextDialer.DialContext(ctx, network, address, timeout)
	}
	return dialAsync(ctx, func() (net.Conn, error) {
		return dialer.DialTimeout(network, address, timeout)
	})
}

func classifyScanError(ctx context.Context, err error) ScanStatus {
	if ctx.Err() != nil || errors.Is(err, context.Canceled) {
		return ScanCancelled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ScanTimeout
	}
	var networkError net.Error
	if errors.As(err, &networkError) && networkError.Timeout() {
		return ScanTimeout
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return ScanRefused
	}
	// EHOSTUNREACH/ENETUNREACH mean no machine answered at that address (ARP
	// resolution failed or no route exists), not a transient network fault.
	if errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) {
		return ScanUnreachable
	}
	return ScanNetworkFailure
}

func bannerWorker(ctx context.Context, dialer Dialer, jobs <-chan target.Endpoint, results chan<- BannerResult, connectTimeout, readTimeout time.Duration) {
	for {
		select {
		case <-ctx.Done():
			return
		case target, ok := <-jobs:
			if !ok {
				return
			}
			result := grabBanner(ctx, dialer, target, connectTimeout, readTimeout)
			select {
			case <-ctx.Done():
				return
			case results <- result:
			}
		}
	}
}

func FetchBanners(ctx context.Context, dialer Dialer, numWorkers int, targets <-chan target.Endpoint, connectTimeout, readTimeout time.Duration) <-chan BannerResult {
	if numWorkers < 1 {
		numWorkers = 1
	}
	var workers sync.WaitGroup
	results := make(chan BannerResult, max(numWorkers*2, 1))

	for range numWorkers {
		workers.Add(1)
		go func() {
			defer workers.Done()
			bannerWorker(ctx, dialer, targets, results, connectTimeout, readTimeout)
		}()
	}

	go func() {
		workers.Wait()
		close(results)
	}()
	return results
}
