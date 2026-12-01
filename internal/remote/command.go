package remote

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Remote commands avoid shell history and clean up temporary files.
const (
	OpSecAvoidHistory     = true
	OpSecCleanupTemp      = true
	OpSecRandomDelayMinMs = 100
	OpSecRandomDelayMaxMs = 500
	OpSecTempLocation     = "/dev/shm"
)

var ErrCommandTimeout = errors.New("command timed out")

// CommandExecutor runs remote commands with OpSec features.
type CommandExecutor struct {
	sshClient *ssh.Client
}

type CommandResult struct {
	Command  string
	ExitCode int // 0 = success
	Stdout   string
	Stderr   string
	Duration time.Duration
	Success  bool
	Error    error
	TimedOut bool
}

func NewCommandExecutor(sshClient *ssh.Client) *CommandExecutor {
	return &CommandExecutor{sshClient: sshClient}
}

// Execute runs a prepared command and supplies its input separately from
// its command text. This keeps credentials out of shell arguments.
func (ce *CommandExecutor) Execute(ctx context.Context, command Command, timeout time.Duration) (*CommandResult, error) {
	result := &CommandResult{
		Command: command.Text,
	}

	select {
	case <-ctx.Done():
		result.Error = ctx.Err()
		result.Success = false
		return result, result.Error
	default:
	}

	if OpSecRandomDelayMinMs > 0 {
		delay := randomDelay(OpSecRandomDelayMinMs, OpSecRandomDelayMaxMs)
		if !Sleep(ctx, delay) {
			result.Error = ctx.Err()
			result.Success = false
			return result, result.Error
		}
	}

	wrappedCmd := ce.wrapCommandWithOpSec(command.Text)

	session, err := ce.sshClient.NewSession()
	if err != nil {
		result.Error = fmt.Errorf("failed to create SSH session: %w", err)
		result.Success = false
		return result, err
	}
	defer func() { _ = session.Close() }()

	var stdoutBuf, stderrBuf bytes.Buffer
	session.Stdout = &stdoutBuf
	session.Stderr = &stderrBuf
	ApplyCommand(session, command)

	startTime := time.Now()
	cmdErr := ce.executeWithTimeout(ctx, session, wrappedCmd, timeout)
	result.Duration = time.Since(startTime)

	result.Stdout = stdoutBuf.String()
	result.Stderr = stderrBuf.String()

	if cmdErr == nil {
		result.ExitCode = 0
		result.Success = true
	} else {
		var exitErr *ssh.ExitError
		if errors.As(cmdErr, &exitErr) {
			result.ExitCode = exitErr.ExitStatus()
		} else if errors.Is(cmdErr, ErrCommandTimeout) {
			result.TimedOut = true
			result.ExitCode = -1
		} else {
			result.ExitCode = -1
		}
		result.Error = cmdErr
		result.Success = false
	}

	return result, nil
}

func (ce *CommandExecutor) wrapCommandWithOpSec(cmd string) string {
	var wrapped strings.Builder

	if OpSecAvoidHistory {
		wrapped.WriteString("HISTFILE=/dev/null ")
	}

	// Export TMPDIR so temp files land in the memory-backed location.
	if OpSecTempLocation != "" {
		wrapped.WriteString(fmt.Sprintf("TMPDIR=%s ", ShellQuote(OpSecTempLocation)))
	}

	wrapped.WriteString(cmd)

	// Clean up temp files, assuming one-shot recon commands need none to persist.
	// Capture the exit code before cleanup so it survives the rm.
	if OpSecCleanupTemp && OpSecTempLocation != "" {
		wrapped.WriteString(fmt.Sprintf(" ; _ec=$? ; rm -rf -- %s/.sw_* 2>/dev/null || true ; exit $_ec", ShellQuote(OpSecTempLocation)))
	}

	return wrapped.String()
}

func (ce *CommandExecutor) executeWithTimeout(ctx context.Context, session *ssh.Session, cmd string, timeout time.Duration) error {
	errChan := make(chan error, 1)

	go func() {
		errChan <- session.Run(cmd)
		close(errChan)
	}()

	var timeoutCh <-chan time.Time
	if timeout > 0 {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		timeoutCh = timer.C
	}

	select {
	case err := <-errChan:
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			return err
		}
	case <-timeoutCh:
		terminateSession(session, errChan)
		return ErrCommandTimeout
	case <-ctx.Done():
		terminateSession(session, errChan)
		return ctx.Err()
	}
}

func terminateSession(session *ssh.Session, errChan <-chan error) {
	_ = session.Signal(ssh.SIGTERM)
	select {
	case <-errChan:
		return
	case <-time.After(100 * time.Millisecond):
	}
	_ = session.Signal(ssh.SIGKILL)
	// Drain errChan to avoid a goroutine leak, and give up if still blocked.
	select {
	case <-errChan:
	case <-time.After(500 * time.Millisecond):
	}
}

func randomDelay(minMs, maxMs int) time.Duration {
	if minMs >= maxMs {
		return time.Duration(minMs) * time.Millisecond
	}
	now := time.Now().UnixNano()
	rangeMs := maxMs - minMs
	delayMs := minMs + int(now%int64(rangeMs))

	return time.Duration(delayMs) * time.Millisecond
}
