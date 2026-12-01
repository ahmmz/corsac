package remote

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ahmmz/corsac/internal/target"
	"github.com/ahmmz/corsac/internal/testfixture"
)

type unsupportedReadDeadlineConn struct{ net.Conn }

func (unsupportedReadDeadlineConn) SetReadDeadline(time.Time) error {
	return errors.New("ssh: tcpChan: deadline not supported")
}

type unsupportedReadDeadlineDialer struct{ *testfixture.PipeDialer }

func (dialer unsupportedReadDeadlineDialer) DialTimeout(network, address string, timeout time.Duration) (net.Conn, error) {
	conn, err := dialer.PipeDialer.DialTimeout(network, address, timeout)
	if err != nil {
		return nil, err
	}
	return unsupportedReadDeadlineConn{conn}, nil
}

func testScanTarget(t *testing.T) target.Endpoint {
	t.Helper()
	target, err := target.New("example.test", 22, "local")
	if err != nil {
		t.Fatal(err)
	}
	return target
}

func TestScanBannerAcceptsSSHIdentification(t *testing.T) {
	dialer := &testfixture.PipeDialer{Serve: func(conn net.Conn) {
		_, _ = io.WriteString(conn, "notice\r\nSSH-2.0-OpenSSH_9.9\r\n")
	}}
	result := grabBanner(context.Background(), dialer, testScanTarget(t), time.Second, time.Second)
	if result.Status != ScanSSH || result.Banner != "SSH-2.0-OpenSSH_9.9" || result.Err != nil {
		t.Fatalf("unexpected scan result: %+v", result)
	}
}

func TestScanBannerThroughConnectionWithoutDeadlines(t *testing.T) {
	dialer := unsupportedReadDeadlineDialer{&testfixture.PipeDialer{Serve: func(conn net.Conn) {
		_, _ = io.WriteString(conn, "SSH-2.0-OpenSSH_9.9\r\n")
	}}}
	result := grabBanner(context.Background(), dialer, testScanTarget(t), time.Second, time.Second)
	if result.Status != ScanSSH || result.Err != nil {
		t.Fatalf("proxied banner scan failed: %+v", result)
	}
}

func TestScanBannerWithoutDeadlinesStillTimesOut(t *testing.T) {
	dialer := unsupportedReadDeadlineDialer{&testfixture.PipeDialer{Serve: func(conn net.Conn) {
		_, _ = io.Copy(io.Discard, conn)
	}}}
	result := grabBanner(context.Background(), dialer, testScanTarget(t), time.Second, 30*time.Millisecond)
	if result.Status != ScanTimeout || !errors.Is(result.Err, context.DeadlineExceeded) {
		t.Fatalf("proxied banner scan did not time out: %+v", result)
	}
}

func TestScanBannerDoesNotPromoteArbitraryTCPService(t *testing.T) {
	dialer := &testfixture.PipeDialer{Serve: func(conn net.Conn) {
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\n")
	}}
	result := grabBanner(context.Background(), dialer, testScanTarget(t), time.Second, time.Second)
	if result.Status != ScanTCP {
		t.Fatalf("unexpected scan kind: %s", result.Status)
	}
}

func TestScanBannerRejectsOversizedIdentification(t *testing.T) {
	dialer := &testfixture.PipeDialer{Serve: func(conn net.Conn) {
		_, _ = io.WriteString(conn, strings.Repeat("A", 300)+"\n")
	}}
	result := grabBanner(context.Background(), dialer, testScanTarget(t), time.Second, time.Second)
	if result.Status != ScanTCP || result.Err == nil {
		t.Fatalf("unexpected oversized-banner result: %+v", result)
	}
}

func TestScanBannerRejectsMalformedSSHIdentification(t *testing.T) {
	dialer := &testfixture.PipeDialer{Serve: func(conn net.Conn) {
		_, _ = io.WriteString(conn, "SSH-not-a-version-server\r\n")
	}}
	result := grabBanner(context.Background(), dialer, testScanTarget(t), time.Second, time.Second)
	if result.Status != ScanTCP || result.Err == nil {
		t.Fatalf("unexpected malformed-banner result: %+v", result)
	}
}

func TestScanBannerCancellationInterruptsReadAndClosesConnection(t *testing.T) {
	dialer := &testfixture.PipeDialer{Serve: func(conn net.Conn) {
		_, _ = io.Copy(io.Discard, conn)
	}}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(10*time.Millisecond, cancel)
	started := time.Now()
	result := grabBanner(ctx, dialer, testScanTarget(t), time.Second, time.Second)
	if result.Status != ScanCancelled {
		t.Fatalf("unexpected cancellation result: %+v", result)
	}
	if time.Since(started) > 500*time.Millisecond {
		t.Fatal("cancellation did not interrupt the banner read promptly")
	}
	deadline := time.After(time.Second)
	for !dialer.Closed.Load() {
		select {
		case <-deadline:
			t.Fatal("scan connection was not closed")
		default:
			time.Sleep(time.Millisecond)
		}
	}
}

func TestScanBannerClassifiesRefusedConnection(t *testing.T) {
	dialer := &testfixture.PipeDialer{DialError: syscall.ECONNREFUSED}
	result := grabBanner(context.Background(), dialer, testScanTarget(t), time.Second, time.Second)
	if result.Status != ScanRefused || !errors.Is(result.Err, syscall.ECONNREFUSED) {
		t.Fatalf("unexpected refused result: %+v", result)
	}
}

func TestScanBannerClassifiesUnreachableHost(t *testing.T) {
	for _, dialError := range []error{syscall.EHOSTUNREACH, syscall.ENETUNREACH} {
		dialer := &testfixture.PipeDialer{DialError: dialError}
		result := grabBanner(context.Background(), dialer, testScanTarget(t), time.Second, time.Second)
		if result.Status != ScanUnreachable || !errors.Is(result.Err, dialError) {
			t.Fatalf("unexpected unreachable result for %v: %+v", dialError, result)
		}
	}
}

func TestScanHostKeyCancellationInterruptsHandshake(t *testing.T) {
	dialer := &testfixture.PipeDialer{Serve: func(conn net.Conn) {
		_, _ = io.Copy(io.Discard, conn)
	}}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(10*time.Millisecond, cancel)
	started := time.Now()
	result := GrabHostKey(ctx, dialer, testScanTarget(t), time.Second, false)
	if result.Err == nil {
		t.Fatal("host-key scan unexpectedly succeeded")
	}
	if time.Since(started) > 500*time.Millisecond {
		t.Fatal("cancellation did not interrupt the SSH handshake promptly")
	}
}

func TestScanHostKeyCapturesKeyFromRejectedAuthentication(t *testing.T) {
	signer, err := ssh.ParsePrivateKey([]byte(testfixture.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	serverConfig := &ssh.ServerConfig{
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			return nil, errors.New("authentication rejected")
		},
	}
	serverConfig.AddHostKey(signer)
	dialer := &testfixture.PipeDialer{Buffered: true, Serve: func(conn net.Conn) {
		_, _, _, handshakeErr := ssh.NewServerConn(conn, serverConfig)
		_ = handshakeErr
	}}

	result := GrabHostKey(context.Background(), dialer, testScanTarget(t), time.Second, true)
	wantFingerprint := ssh.FingerprintSHA256(signer.PublicKey())
	if result.Fingerprint != wantFingerprint || result.Err != nil || result.IsHoneypot {
		t.Fatalf("unexpected host-key result: %+v", result)
	}
}

func TestScanHostKeyAbortsBeforeAuthByDefault(t *testing.T) {
	signer, err := ssh.ParsePrivateKey([]byte(testfixture.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	// A server that accepts any credential. This is a honeypot
	var authAttempts atomic.Int32
	serverConfig := &ssh.ServerConfig{
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			authAttempts.Add(1)
			return nil, nil
		},
	}
	serverConfig.AddHostKey(signer)
	dialer := &testfixture.PipeDialer{Buffered: true, Serve: func(conn net.Conn) {
		conn2, _, _, handshakeErr := ssh.NewServerConn(conn, serverConfig)
		if conn2 != nil {
			_ = conn2.Close()
		}
		_ = handshakeErr
	}}

	// Default grab: capture the key, abort before presenting a credential
	result := GrabHostKey(context.Background(), dialer, testScanTarget(t), time.Second, false)
	wantFingerprint := ssh.FingerprintSHA256(signer.PublicKey())
	if result.Fingerprint != wantFingerprint || result.Err != nil {
		t.Fatalf("expected fingerprint captured without error, got %+v", result)
	}
	if result.IsHoneypot {
		t.Error("plain grab must not flag honeypot: it never attempts auth")
	}
	if authAttempts.Load() != 0 {
		t.Errorf("plain grab attempted auth %d times, want 0", authAttempts.Load())
	}
}

func TestScanHostKeyProbeFlagsAcceptAnythingHoneypot(t *testing.T) {
	signer, err := ssh.ParsePrivateKey([]byte(testfixture.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	serverConfig := &ssh.ServerConfig{
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			return nil, nil // accept anything
		},
	}
	serverConfig.AddHostKey(signer)
	dialer := &testfixture.PipeDialer{Buffered: true, Serve: func(conn net.Conn) {
		conn2, chans, reqs, handshakeErr := ssh.NewServerConn(conn, serverConfig)
		if handshakeErr != nil {
			return
		}
		go ssh.DiscardRequests(reqs)
		go func() {
			for nc := range chans {
				_ = nc.Reject(ssh.Prohibited, "closed")
			}
		}()
		// Keep the connection alive briefly so the client observes a successful
		// authentication before the close, as a real accept-anything server would.
		time.Sleep(50 * time.Millisecond)
		_ = conn2.Close()
	}}

	result := GrabHostKey(context.Background(), dialer, testScanTarget(t), time.Second, true)
	if !result.IsHoneypot {
		t.Errorf("probe must flag a server that accepts any credential as honeypot, got %+v", result)
	}
}

func TestScanHostKeyRetriesTransientDisconnect(t *testing.T) {
	signer, err := ssh.ParsePrivateKey([]byte(testfixture.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	serverConfig := &ssh.ServerConfig{
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			return nil, errors.New("authentication rejected")
		},
	}
	serverConfig.AddHostKey(signer)

	var attempts atomic.Int32
	dialer := &testfixture.PipeDialer{Buffered: true, Serve: func(conn net.Conn) {
		// Reset the connection before key exchange on every dial but the last, as
		// a throttled server would, then complete the handshake on the final try.
		if attempts.Add(1) < hostKeyGrabAttempts {
			_ = conn.Close()
			return
		}
		_, _, _, handshakeErr := ssh.NewServerConn(conn, serverConfig)
		_ = handshakeErr
	}}

	result := GrabHostKey(context.Background(), dialer, testScanTarget(t), time.Second, false)
	if got := attempts.Load(); got != hostKeyGrabAttempts {
		t.Fatalf("expected %d dials, got %d", hostKeyGrabAttempts, got)
	}
	wantFingerprint := ssh.FingerprintSHA256(signer.PublicKey())
	if result.Fingerprint != wantFingerprint || result.Err != nil {
		t.Fatalf("expected fingerprint recovered after retry, got: %+v", result)
	}
}

func TestScanHostKeyReportsSourcePenaltyWhenResetsPersist(t *testing.T) {
	var attempts atomic.Int32
	dialer := &testfixture.PipeDialer{Buffered: true, Serve: func(conn net.Conn) {
		// Reset before key exchange on every attempt, as a penalised source sees
		attempts.Add(1)
		_ = conn.Close()
	}}

	result := GrabHostKey(context.Background(), dialer, testScanTarget(t), time.Second, false)
	if got := attempts.Load(); got != hostKeyGrabAttempts {
		t.Fatalf("expected %d dials before giving up, got %d", hostKeyGrabAttempts, got)
	}
	if result.Fingerprint != "" {
		t.Fatalf("expected no fingerprint under persistent resets, got %q", result.Fingerprint)
	}
	if !errors.Is(result.Err, ErrSourcePenalty) {
		t.Fatalf("expected ErrSourcePenalty after exhausting retries on resets, got %v", result.Err)
	}
}

func TestScanHostKeyDoesNotRetryStableFailure(t *testing.T) {
	var attempts atomic.Int32
	dialer := &testfixture.PipeDialer{DialError: errors.New("dial tcp 10.0.0.1:22: connect: connection refused")}
	// DialError short-circuits before Serve, so count via a wrapper dial
	countingDialer := &countingScanDialer{PipeDialer: dialer, count: &attempts}

	result := GrabHostKey(context.Background(), countingDialer, testScanTarget(t), time.Second, false)
	if got := attempts.Load(); got != 1 {
		t.Fatalf("a refused connection must not be retried; got %d dials", got)
	}
	if result.Err == nil {
		t.Fatal("expected an error for a refused connection")
	}
}

func TestHostKeyGrabRetryDelay(t *testing.T) {
	// identity picks the top of the jitter range, so the pre-jitter cap is
	// observable. rng receives the range and must return a value from that range.
	identity := func(n int64) int64 { return n - 1 }

	// Delays grow exponentially from the base until they reach the cap
	if got := hostKeyGrabRetryDelay(1, identity); got != hostKeyGrabBaseDelay-1 {
		t.Errorf("attempt 1: got %v, want ~%v", got, hostKeyGrabBaseDelay)
	}
	if got := hostKeyGrabRetryDelay(2, identity); got != hostKeyGrabBaseDelay*2-1 {
		t.Errorf("attempt 2: got %v, want ~%v", got, hostKeyGrabBaseDelay*2)
	}

	// A large attempt count must saturate at the cap, never overflow negative
	for attempt := 1; attempt <= 64; attempt++ {
		got := hostKeyGrabRetryDelay(attempt, identity)
		if got < 0 || got >= hostKeyGrabMaxDelay {
			t.Fatalf("attempt %d: delay %v outside [0, %v)", attempt, got, hostKeyGrabMaxDelay)
		}
	}

	// Full jitter: a zero draw yields no delay, keeping fast hosts fast
	if got := hostKeyGrabRetryDelay(3, func(int64) int64 { return 0 }); got != 0 {
		t.Errorf("zero jitter draw: got %v, want 0", got)
	}
}

type countingScanDialer struct {
	*testfixture.PipeDialer
	count *atomic.Int32
}

func (d *countingScanDialer) DialTimeout(network, addr string, timeout time.Duration) (net.Conn, error) {
	d.count.Add(1)
	return d.PipeDialer.DialTimeout(network, addr, timeout)
}

func TestHostKeyFetcherPreservesNonSSHResult(t *testing.T) {
	wantErr := errors.New("not SSH")
	input := make(chan BannerResult, 1)
	input <- BannerResult{Target: testScanTarget(t), Status: ScanTCP, Err: wantErr}
	close(input)

	results := FetchHostKeys(context.Background(), &testfixture.PipeDialer{DialError: errors.New("must not dial")}, 1, input, time.Second, false)
	result, ok := <-results
	if !ok {
		t.Fatal("host-key result channel closed without preserving the scan result")
	}
	if result.Status != ScanTCP || !errors.Is(result.Err, wantErr) {
		t.Fatalf("unexpected preserved result: %+v", result)
	}
	if _, ok := <-results; ok {
		t.Fatal("host-key result channel produced an extra result")
	}
}
