package remote

import (
	"errors"
	"fmt"
	"net"
	"strings"

	"golang.org/x/crypto/ssh"
)

var ErrHostKeyFingerprintRequired = errors.New("SSH host-key fingerprint is required")

// ErrSourcePenalty marks a failure that looks like an OpenSSH PerSourcePenalties
// block. PerSourcePenalties is on by default since OpenSSH 9.8: after repeated
// failed or unauthenticated handshakes from a source IP, the server resets
// connections before authentication for ~15-20 seconds.
var ErrSourcePenalty = errors.New("SSH source penalised by server (PerSourcePenalties), will retry host after the penalty period")

// HostKeyMismatchError reports a server key that does not match the pinned
// SHA-256 fingerprint captured during discovery or supplied by the operator.
type HostKeyMismatchError struct {
	Hostname string
	Expected string
	Actual   string
}

func (err *HostKeyMismatchError) Error() string {
	return fmt.Sprintf("SSH host key mismatch for %s: expected %s, received %s", err.Hostname, err.Expected, err.Actual)
}

// PinnedHostKeyCallback accepts only the exact SHA-256 fingerprint supplied by
// the caller. Authentication paths must not silently trust an unknown key.
func PinnedHostKeyCallback(expectedFingerprint string) (ssh.HostKeyCallback, error) {
	expectedFingerprint = strings.TrimSpace(expectedFingerprint)
	if expectedFingerprint == "" {
		return nil, ErrHostKeyFingerprintRequired
	}

	return func(hostname string, _ net.Addr, key ssh.PublicKey) error {
		actualFingerprint := ssh.FingerprintSHA256(key)
		if actualFingerprint != expectedFingerprint {
			return &HostKeyMismatchError{
				Hostname: hostname,
				Expected: expectedFingerprint,
				Actual:   actualFingerprint,
			}
		}
		return nil
	}, nil
}

func IsHostKeyTrustError(err error) bool {
	if errors.Is(err, ErrHostKeyFingerprintRequired) {
		return true
	}
	var mismatch *HostKeyMismatchError
	return errors.As(err, &mismatch)
}
