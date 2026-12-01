package remote

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/crypto/ssh"

	"github.com/ahmmz/corsac/internal/credential"
)

// falsePositiveBanners lists id-command output that indicates an embedded
// gateway accepted any credential and printed a canned banner instead of a shell.
var falsePositiveBanners = [...]string{
	"Auth User/Pass with PS...fail...Please reconnect",
}

func isFalsePositiveBanner(output string) bool {
	for _, b := range falsePositiveBanners {
		if strings.Contains(output, b) {
			return true
		}
	}
	return false
}

// IsSFTPOnly reports whether an SSH banner indicates an SFTP-only server with no
// shell access.
func IsSFTPOnly(banner string) bool {
	sftpOnlyIndicators := []string{
		"mod_sftp",
		"CrushFTP",
		"Serv-U",
		"WS_FTP",
		"CompleteFTP",
		"FileZilla",
		"Bitvise_WinSSHD",
		"TitanFTP",
		"CerberusFTP",
		"SolarWinds",
		"Syncplify",
		"JSCAPE",
		"GoAnywhere",
		"MOVEit",
	}

	for _, indicator := range sftpOnlyIndicators {
		if strings.Contains(banner, indicator) {
			return true
		}
	}

	return false
}

func runSSHCommand(client *ssh.Client, command string) ([]byte, error) {
	session, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	defer func() { _ = session.Close() }()
	return session.CombinedOutput(command)
}

func checkCommandExecution(client *ssh.Client) bool {
	out, err := runSSHCommand(client, "id")
	if err != nil {
		log.Error().Msg("SSH authentication succeeded but identity check failed")
		return false
	}
	if isFalsePositiveBanner(string(out)) {
		log.Error().Msg("SSH identity check returned unexpected output")
		return false
	}
	return true
}

func detectPrivileges(client *ssh.Client, secret string) credential.Privilege {
	priv := credential.Privilege{}

	if out, err := runSSHCommand(client, "id"); err == nil {
		output := string(out)
		priv.IsRoot = strings.Contains(output, "uid=0(root)") || strings.Contains(output, "uid=0")
	}

	if out, err := runSSHCommand(client, "cat /etc/hostname 2>/dev/null || hostname"); err == nil {
		priv.Hostname = strings.TrimSpace(string(out))
	}

	if out, err := runSSHCommand(client, "cat /etc/os-release 2>/dev/null | grep PRETTY_NAME | cut -d '\"' -f 2"); err == nil {
		priv.OSRelease = strings.TrimSpace(string(out))
	}

	if _, err := runSSHCommand(client, "sudo -n -l >/dev/null 2>&1"); err == nil {
		priv.SudoNoPass = true
		priv.HasSudo = true
	}

	if !priv.SudoNoPass && !priv.IsRoot && !credential.IsPrivateKey(secret) && secret != "" {
		session, err := client.NewSession()
		if err == nil {
			session.Stdin = strings.NewReader(secret + "\n")
			err = session.Run("sudo -S -p '' -l >/dev/null 2>&1")
			_ = session.Close()
			if err == nil {
				priv.HasSudo = true
			}
		}
	}

	return priv
}

func checkTCPForwarding(client *ssh.Client, destination string) bool {
	for _, target := range forwardingDestinations(destination) {
		conn, err := client.Dial("tcp", target)
		if err == nil {
			_ = conn.Close()
			return true
		}
		log.Error().Err(err).Str("dest", target).Msg("SSH tunnel verification failed")
	}
	return false
}

func forwardingDestinations(destination string) []string {
	targets := []string{destination}
	_, port, err := net.SplitHostPort(destination)
	if err != nil {
		log.Error().Err(err).Msg("SSH verification received an invalid destination port")
		return targets
	}
	if loopback := net.JoinHostPort("127.0.0.1", port); loopback != destination {
		targets = append(targets, loopback)
	}
	return targets
}

// isRejectedCredentialError distinguishes normal credential rejection (including
// post-auth drops such as "PermitRootLogin no") from pre-auth transient errors.
func isRejectedCredentialError(err error, authAttempted bool) bool {
	errStr := err.Error()
	if strings.Contains(errStr, "unable to authenticate") ||
		strings.Contains(errStr, "authentication failed") ||
		strings.Contains(errStr, "permission denied") {
		return true
	}
	return authAttempted && isTransientHandshakeError(err)
}

func buildAuthMethods(secret string) ([]ssh.AuthMethod, error) {
	if credential.IsPrivateKey(secret) {
		signer, err := ssh.ParsePrivateKey([]byte(secret))
		if err != nil {
			return []ssh.AuthMethod{}, err
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
	}
	// KeyboardInteractive is omitted because it causes protocol conflicts on
	// some servers (OpenSSH 10.0 on Alpine) when authentication fails.
	return []ssh.AuthMethod{ssh.Password(secret)}, nil
}

// SSHAuthAttempt performs one authentication and capability check with
// caller-controlled cancellation. Cancelling ctx closes an established client
// so capability and privilege probes cannot outlive the attempt.
func SSHAuthAttempt(ctx context.Context, dialer Dialer, dest, user, secret, expectedFingerprint string, timeout time.Duration) (string, credential.Privilege, error) {
	emptyPriv := credential.Privilege{}
	if ctx == nil {
		return "", emptyPriv, errors.New("SSH authentication context is nil")
	}
	if err := ctx.Err(); err != nil {
		return "", emptyPriv, err
	}

	authMethods, err := buildAuthMethods(secret)
	if err != nil {
		return "", emptyPriv, err
	}
	hostKeyCallback, err := PinnedHostKeyCallback(expectedFingerprint)
	if err != nil {
		return "", emptyPriv, err
	}
	var authAttempted bool
	config := &ssh.ClientConfig{
		User:            user,
		Auth:            authMethods,
		HostKeyCallback: hostKeyCallback,
		AuthCallback: func(*ssh.ClientAuthContext) (ssh.AuthMethod, error) {
			authAttempted = true
			return nil, nil
		},
		Timeout:       timeout,
		ClientVersion: OpSecSSHClientVersion,
	}

	client, err := DialWithDeadline(ctx, dialer, "tcp", dest, config)
	if err != nil {
		log.Debug().Err(err).Str("user", user).Str("host", dest).Msg("SSH connection failed")
		if isRejectedCredentialError(err, authAttempted) {
			return "", emptyPriv, nil
		}
		if !authAttempted && isTransientHandshakeError(err) {
			return "", emptyPriv, fmt.Errorf("%w: %w", ErrSourcePenalty, err)
		}
		return "", emptyPriv, err
	}
	log.Debug().Str("user", user).Str("host", dest).Msg("SSH authentication succeeded")
	defer func() { _ = client.Close() }()
	stopCancellation := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stopCancellation()

	return determineAccess(ctx, client, dest, secret)
}

func determineAccess(ctx context.Context, client *ssh.Client, dest, secret string) (string, credential.Privilege, error) {
	emptyPriv := credential.Privilege{}

	if checkCommandExecution(client) {
		if err := ctx.Err(); err != nil {
			return "", emptyPriv, err
		}
		priv := detectPrivileges(client, secret)
		if err := ctx.Err(); err != nil {
			return "", emptyPriv, err
		}
		return "exec", priv, nil
	}
	if err := ctx.Err(); err != nil {
		return "", emptyPriv, err
	}

	if checkTCPForwarding(client, dest) {
		if err := ctx.Err(); err != nil {
			return "", emptyPriv, err
		}
		return "tunnel", emptyPriv, nil
	}
	if err := ctx.Err(); err != nil {
		return "", emptyPriv, err
	}
	return "auth", emptyPriv, nil
}
