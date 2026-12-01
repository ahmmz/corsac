//go:build windows

package shell

import (
	"golang.org/x/crypto/ssh"
)

func monitorWindowResize(_ *ssh.Session) func() {
	return func() {}
}
