//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package shell

import (
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

func monitorWindowResize(session *ssh.Session) func() {
	resizeSignals := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(resizeSignals, syscall.SIGWINCH)

	go func() {
		for {
			select {
			case <-resizeSignals:
				if width, height, err := term.GetSize(int(os.Stdin.Fd())); err == nil {
					_ = session.WindowChange(height, width)
				}
			case <-done:
				return
			}
		}
	}()

	return func() {
		signal.Stop(resizeSignals)
		close(done)
	}
}
