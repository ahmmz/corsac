package remote

import (
	"context"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ahmmz/corsac/internal/credential"
)

const (
	OpSecSSHClientVersion = "SSH-2.0-OpenSSH_8.9"
	OpSecSSHTimeout       = 10 * time.Second
)

// DialWithDeadline makes both dialing and the SSH handshake responsive
// to cancellation while retaining the configured deadline behavior.
func DialWithDeadline(ctx context.Context, dialer Dialer, network, addr string, config *ssh.ClientConfig) (*ssh.Client, error) {
	conn, err := dialContext(ctx, dialer, network, addr, config.Timeout)
	if err != nil {
		return nil, err
	}
	stopCancellation := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancellation()

	if config.Timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(config.Timeout))
	}

	c, chans, reqs, err := ssh.NewClientConn(conn, addr, config)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	// Clear the deadline after a successful handshake.
	if config.Timeout > 0 {
		_ = conn.SetDeadline(time.Time{})
	}

	return ssh.NewClient(c, chans, reqs), nil
}

// SSHConfigForCredential builds a client config with pinned host-key trust.
func SSHConfigForCredential(access credential.Access) (*ssh.ClientConfig, error) {
	var auth ssh.AuthMethod
	switch access.CredType {
	case "key":
		signer, err := ssh.ParsePrivateKey([]byte(access.Secret.Reveal()))
		if err != nil {
			return nil, fmt.Errorf("parse private key: %w", err)
		}
		auth = ssh.PublicKeys(signer)
	case "password":
		auth = ssh.Password(access.Secret.Reveal())
	default:
		return nil, fmt.Errorf("unsupported credential type: %s", access.CredType)
	}
	callback, err := PinnedHostKeyCallback(access.Fingerprint)
	if err != nil {
		return nil, fmt.Errorf("configure host-key trust for %s: %w", access.Address, err)
	}
	return &ssh.ClientConfig{
		User: access.User, Auth: []ssh.AuthMethod{auth}, HostKeyCallback: callback,
		Timeout: OpSecSSHTimeout, ClientVersion: OpSecSSHClientVersion,
	}, nil
}

// ConnectToHost establishes an SSH connection with cancellation.
func ConnectToHost(ctx context.Context, dialer Dialer, access credential.Access) (*ssh.Client, error) {
	sshConfig, err := SSHConfigForCredential(access)
	if err != nil {
		return nil, err
	}

	client, err := DialWithDeadline(ctx, dialer, "tcp", access.Address, sshConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to %s: %w", access.Address, err)
	}

	return client, nil
}
