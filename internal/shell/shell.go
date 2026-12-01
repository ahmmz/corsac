// Package shell runs interactive SSH sessions and their file transfer server.
package shell

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/rs/zerolog/log"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
	"mvdan.cc/sh/v3/syntax"

	"github.com/ahmmz/corsac/internal/remote"
)

type Config struct {
	InitScript   string      // init script content (DefaultInitScript if empty)
	Shell        string      // shell to use (defaults to bash)
	SudoPassword string      // sudo password (empty for passwordless or no sudo)
	SudoNoPasswd bool        // user has passwordless sudo configured
	UseSudo      bool        // elevate with sudo
	OnIssue      func(Issue) // optional command-layer issue callback
}

type IssueKind string

const (
	IssueTransferUnavailable IssueKind = "transfer_unavailable"
	IssueInitFallback        IssueKind = "init_fallback"
)

type Issue struct {
	Kind IssueKind
	Err  error
}

func reportShellIssue(config *Config, kind IssueKind, err error) {
	if config.OnIssue != nil {
		config.OnIssue(Issue{Kind: kind, Err: err})
	}
}

func DefaultConfig() *Config {
	return &Config{
		InitScript: DefaultInitScript,
		Shell:      "bash",
	}
}

// Interactive drops into an interactive shell on the remote host with a
// custom environment, aliases, and functions. uploadDir holds files served for
// download, while downloadDir receives uploaded files.
func Interactive(client *ssh.Client, config *Config, uploadDir, downloadDir string) error {
	if config == nil {
		config = DefaultConfig()
	}

	if config.Shell == "" {
		config.Shell = "bash"
	}
	if config.InitScript == "" {
		config.InitScript = DefaultInitScript
	}

	transferServer, err := NewTransferHTTPServer(uploadDir, downloadDir)
	if err != nil {
		return fmt.Errorf("failed to create transfer server: %w", err)
	}

	if err := transferServer.Start(); err != nil {
		return fmt.Errorf("failed to start transfer server: %w", err)
	}
	defer func() { _ = transferServer.Stop() }()

	transferPort := transferServer.GetPort()
	log.Debug().Int("port", transferPort).Msg("transfer server started")

	// Remote port forward lets the remote reach the local HTTP server.
	if err := SetupRemotePortForward(client, transferPort); err != nil {
		reportShellIssue(config, IssueTransferUnavailable, err)
		log.Debug().Err(err).Msg("remote port forward unavailable")
	} else {
		log.Debug().Int("port", transferPort).Msg("remote port forward established")
	}

	initScript := strings.ReplaceAll(config.InitScript, "{{PORT}}", fmt.Sprintf("%d", transferPort))

	minifiedScript, err := minifyShellScript(initScript)
	if err != nil {
		reportShellIssue(config, IssueInitFallback, err)
		log.Debug().Err(err).Msg("original init script retained")
		minifiedScript = initScript
	} else {
		originalSize := len(initScript)
		minifiedSize := len(minifiedScript)
		reduction := float64(originalSize-minifiedSize) / float64(originalSize) * 100
		log.Debug().Int("original_bytes", originalSize).Int("minified_bytes", minifiedSize).
			Float64("reduction_percent", reduction).Msg("init script minified")
	}

	session, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("failed to create SSH session: %w", err)
	}
	defer func() { _ = session.Close() }()

	initPath, err := uploadInitScript(client, minifiedScript)
	if err != nil {
		return fmt.Errorf("failed to upload init script: %w", err)
	}

	termWidth, termHeight := 80, 24
	if fd := int(os.Stdin.Fd()); term.IsTerminal(fd) {
		if w, h, err := term.GetSize(fd); err == nil {
			termWidth, termHeight = w, h
		}
	}

	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}

	if err := session.RequestPty("xterm-256color", termHeight, termWidth, modes); err != nil {
		return fmt.Errorf("failed to request PTY: %w", err)
	}

	session.Stdin = os.Stdin
	session.Stdout = os.Stdout
	session.Stderr = os.Stderr

	oldState, err := term.MakeRaw(int(os.Stdin.Fd()))
	if err != nil {
		return fmt.Errorf("failed to set terminal to raw mode: %w", err)
	}
	defer func() { _ = term.Restore(int(os.Stdin.Fd()), oldState) }()

	stopWindowResize := monitorWindowResize(session)
	defer stopWindowResize()

	// The -i flag can make sudo spawn a duplicate process in SSH PTY sessions, but
	// it is needed for interactive features, so the cosmetic duplicate is accepted.
	var shellCmd string
	transferTokenEnv := "CORSAC_TRANSFER_TOKEN=" + remote.ShellQuote(transferServer.transferToken)

	if config.UseSudo {
		if config.SudoNoPasswd {
			shellCmd = fmt.Sprintf("exec sudo env %s %s --init-file %s -i", transferTokenEnv, config.Shell, initPath)
		} else if config.SudoPassword != "" {
			// SUDO_ASKPASS wrapper supplies the password without echoing it.
			wrapperPath := fmt.Sprintf("/tmp/.sww_%d", os.Getpid())
			escapedPassword := strings.ReplaceAll(config.SudoPassword, "'", "'\"'\"'")

			wrapperSession, err := client.NewSession()
			if err != nil {
				return fmt.Errorf("failed to create wrapper session: %w", err)
			}

			// Wrapper prints the password then deletes itself.
			wrapperScript := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' '%s'\nrm -f \"$0\"\n", escapedPassword)
			wrapperStdin, err := wrapperSession.StdinPipe()
			if err != nil {
				_ = wrapperSession.Close()
				return fmt.Errorf("failed to get wrapper stdin: %w", err)
			}

			if err := wrapperSession.Start(fmt.Sprintf("cat > %s && chmod 700 %s", wrapperPath, wrapperPath)); err != nil {
				_ = wrapperSession.Close()
				return fmt.Errorf("failed to start wrapper upload: %w", err)
			}

			if _, err := io.WriteString(wrapperStdin, wrapperScript); err != nil {
				_ = wrapperSession.Close()
				return fmt.Errorf("failed to write wrapper: %w", err)
			}
			if err := wrapperStdin.Close(); err != nil {
				_ = wrapperSession.Close()
				return fmt.Errorf("close wrapper input: %w", err)
			}

			if err := wrapperSession.Wait(); err != nil {
				return fmt.Errorf("failed to upload wrapper: %w", err)
			}
			_ = wrapperSession.Close()

			// -A avoids the terminal password prompt via SUDO_ASKPASS.
			shellCmd = fmt.Sprintf("exec env SUDO_ASKPASS=%s sudo -A env %s %s --init-file %s -i",
				wrapperPath, transferTokenEnv, config.Shell, initPath)
		} else {
			// No password available, so fall back to non-sudo.
			shellCmd = fmt.Sprintf("exec env %s %s --init-file %s -i", transferTokenEnv, config.Shell, initPath)
		}
	} else {
		shellCmd = fmt.Sprintf("exec env %s %s --init-file %s -i", transferTokenEnv, config.Shell, initPath)
	}

	if err := session.Start(shellCmd); err != nil {
		return fmt.Errorf("failed to start shell: %w", err)
	}

	err = session.Wait()

	_ = term.Restore(int(os.Stdin.Fd()), oldState)

	// A non-zero exit is a normal user command failure, not an error. Report
	// only actual SSH session errors, not the bash exit status.
	if err != nil {
		var exitErr *ssh.ExitError
		if errors.As(err, &exitErr) {
			log.Debug().Int("status", exitErr.ExitStatus()).Msg("shell exited")
			return nil
		}
		return err
	}

	return nil
}

func uploadInitScript(client *ssh.Client, script string) (string, error) {
	tempPath := fmt.Sprintf("/tmp/.sw_init_%d", os.Getpid())

	session, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer func() { _ = session.Close() }()

	stdin, err := session.StdinPipe()
	if err != nil {
		return "", err
	}

	if err := session.Start(fmt.Sprintf("cat > %s && chmod +x %s", tempPath, tempPath)); err != nil {
		return "", err
	}

	if _, err := io.WriteString(stdin, script); err != nil {
		return "", err
	}
	if err := stdin.Close(); err != nil {
		return "", fmt.Errorf("close init script input: %w", err)
	}

	if err := session.Wait(); err != nil {
		return "", err
	}

	return tempPath, nil
}

func minifyShellScript(script string) (string, error) {
	parser := syntax.NewParser()
	reader := strings.NewReader(script)
	file, err := parser.Parse(reader, "")
	if err != nil {
		return "", fmt.Errorf("failed to parse shell script: %w", err)
	}

	var buf bytes.Buffer
	printer := syntax.NewPrinter(syntax.Minify(true))
	if err := printer.Print(&buf, file); err != nil {
		return "", fmt.Errorf("failed to minify shell script: %w", err)
	}

	return buf.String(), nil
}
