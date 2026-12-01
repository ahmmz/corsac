// Package remote provides SSH dialing, scanning and command execution.
package remote

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/crypto/ssh"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/target"
)

// EffectiveProxyHost uses a stored nonlocal scope when no proxy was selected.
func EffectiveProxyHost(explicitProxy, storedScope string) string {
	if explicitProxy == "" && storedScope != "" && storedScope != target.LocalScopeID {
		return storedScope
	}
	return explicitProxy
}

func GetConfiguredDialer(ctx context.Context, proxyHost, proxyUser, proxyPass, proxyKey, proxyFingerprint string, lookupProxyCredentials func(host, scopeID string) (*credential.Access, error), concurrency int) (Dialer, string, error) {
	if proxyHost == "" {
		return NewDirectDialer(), target.LocalScopeID, nil
	}

	user := proxyUser
	if user == "" {
		user = "root"
	}

	var authMethods []ssh.AuthMethod

	if proxyPass != "" {
		authMethods = append(authMethods, ssh.Password(proxyPass))
	}
	if proxyKey != "" {
		keyBytes, err := os.ReadFile(proxyKey) //nolint:gosec // The operator supplies the proxy private-key path.
		if err != nil {
			return nil, "", fmt.Errorf("failed to read proxy key: %w", err)
		}
		signer, err := ssh.ParsePrivateKey(keyBytes)
		if err != nil {
			return nil, "", fmt.Errorf("failed to parse proxy key: %w", err)
		}
		authMethods = append(authMethods, ssh.PublicKeys(signer))
	}

	if len(authMethods) == 0 {
		if lookupProxyCredentials == nil {
			return nil, "", errors.New("no proxy credentials provided and database not initialized")
		}

		access, err := lookupProxyCredentials(proxyHost, target.LocalScopeID)
		if errors.Is(err, sql.ErrNoRows) {
			access, err = nil, nil
		}
		if err != nil {
			return nil, "", fmt.Errorf("failed to find credentials for proxy %s in database: %w", proxyHost, err)
		}
		if access == nil {
			return nil, "", fmt.Errorf("no credentials found for proxy %s", proxyHost)
		}

		user = access.User
		if proxyFingerprint == "" {
			proxyFingerprint = access.Fingerprint
		}

		if access.CredType == "key" {
			signer, err := ssh.ParsePrivateKey([]byte(access.Secret.Reveal()))
			if err != nil {
				return nil, "", fmt.Errorf("failed to parse proxy key from db: %w", err)
			}
			authMethods = append(authMethods, ssh.PublicKeys(signer))
		} else {
			authMethods = append(authMethods, ssh.Password(access.Secret.Reveal()))
		}
	}

	// Scale proxy connections with requested concurrency (e.g. 10 -> 2).
	baseConnections := concurrency / 5
	if baseConnections < 1 {
		baseConnections = 1
	}
	if baseConnections > 10 {
		baseConnections = 10
	}

	pd, err := NewProxyDialer(ctx, proxyHost, user, authMethods, proxyFingerprint, baseConnections)
	if err != nil {
		return nil, "", err
	}

	log.Debug().Str("host", proxyHost).Str("user", user).Msg("proxy routing enabled")

	return pd, proxyHost, nil
}

// Dialer abstracts network connections and command execution for both direct
// local access and proxy jump hosts.
type Dialer interface {
	DialTimeout(network, addr string, timeout time.Duration) (net.Conn, error)
	Exec(ctx context.Context, cmd string) ([]byte, error)
}

type DirectDialer struct{}

func NewDirectDialer() *DirectDialer {
	return &DirectDialer{}
}

func (d *DirectDialer) DialTimeout(network, addr string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout(network, addr, timeout)
}

// DialContext lets discovery cancellation interrupt an in-progress direct dial.
func (d *DirectDialer) DialContext(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
	dialer := net.Dialer{Timeout: timeout}
	return dialer.DialContext(ctx, network, addr)
}

func (d *DirectDialer) Exec(ctx context.Context, cmd string) ([]byte, error) {
	return exec.CommandContext(ctx, "sh", "-c", cmd).CombinedOutput() //nolint:gosec // Commands come from Corsac discovery definitions.
}

// ProxyDialer multiplexes connections through a pool of SSH clients to a jump host.
type ProxyDialer struct {
	mu         sync.Mutex
	clients    []*ssh.Client
	nextClient int
}

// NewProxyDialer creates a proxy dialer and lets cancellation interrupt
// creation of its initial SSH connection pool.
func NewProxyDialer(ctx context.Context, host, user string, auth []ssh.AuthMethod, expectedFingerprint string, baseConnections int) (*ProxyDialer, error) {
	hostKeyCallback, err := PinnedHostKeyCallback(expectedFingerprint)
	if err != nil {
		return nil, fmt.Errorf("configure host-key trust for proxy %s: %w", host, err)
	}
	config := &ssh.ClientConfig{
		User:            user,
		Auth:            auth,
		HostKeyCallback: hostKeyCallback,
		Timeout:         10 * time.Second,
	}

	pd := &ProxyDialer{
		clients: make([]*ssh.Client, 0, baseConnections),
	}

	for i := 0; i < baseConnections; i++ {
		client, err := DialWithDeadline(ctx, NewDirectDialer(), "tcp", host, config)
		if err != nil {
			// Clean up connections opened before this failure.
			_ = pd.Close()
			return nil, fmt.Errorf("failed to establish SSH connection %d to proxy %s: %w", i+1, host, err)
		}
		pd.clients = append(pd.clients, client)
	}

	return pd, nil
}

func (d *ProxyDialer) DialTimeout(network, addr string, timeout time.Duration) (net.Conn, error) {
	ctx := context.Background()
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	return d.DialContext(ctx, network, addr, timeout)
}

// DialContext establishes a proxied connection that observes cancellation.
func (d *ProxyDialer) DialContext(ctx context.Context, network, addr string, _ time.Duration) (net.Conn, error) {
	// Round-robin over the base SSH clients.
	d.mu.Lock()
	if len(d.clients) == 0 {
		d.mu.Unlock()
		return nil, errors.New("no active proxy connections")
	}
	client := d.clients[d.nextClient]
	d.nextClient = (d.nextClient + 1) % len(d.clients)
	d.mu.Unlock()

	return dialAsync(ctx, func() (net.Conn, error) {
		// Requests a direct-tcpip channel over the SSH connection.
		return client.Dial(network, addr)
	})
}

type dialResult struct {
	conn net.Conn
	err  error
}

func dialAsync(ctx context.Context, dial func() (net.Conn, error)) (net.Conn, error) {
	resCh := make(chan dialResult)
	go func() {
		conn, err := dial()
		select {
		case resCh <- dialResult{conn: conn, err: err}:
		case <-ctx.Done():
			if conn != nil {
				_ = conn.Close()
			}
		}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-resCh:
		return res.conn, res.err
	}
}

func (d *ProxyDialer) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()

	var lastErr error
	for _, client := range d.clients {
		if err := client.Close(); err != nil {
			lastErr = err
		}
	}
	d.clients = nil
	return lastErr
}

func (d *ProxyDialer) Exec(ctx context.Context, cmd string) ([]byte, error) {
	d.mu.Lock()
	if len(d.clients) == 0 {
		d.mu.Unlock()
		return nil, errors.New("no active proxy connections")
	}
	client := d.clients[d.nextClient]
	d.nextClient = (d.nextClient + 1) % len(d.clients)
	d.mu.Unlock()

	session, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	defer func() { _ = session.Close() }()

	stopCancellation := context.AfterFunc(ctx, func() { _ = session.Close() })
	defer stopCancellation()

	return session.CombinedOutput(cmd)
}
