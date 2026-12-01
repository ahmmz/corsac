package remote

import (
	"strings"
	"testing"
	"time"
)

func TestCommandExecutorUnit(t *testing.T) {
	t.Run("WrapCommandWithOpSec", func(t *testing.T) {
		ce := &CommandExecutor{}

		cmd := "ls -la"
		wrapped := ce.wrapCommandWithOpSec(cmd)

		if !strings.Contains(wrapped, cmd) {
			t.Errorf("Wrapped command should contain original: %s", wrapped)
		}

		if OpSecAvoidHistory {
			if !strings.Contains(wrapped, "HISTFILE") {
				t.Error("Should have HISTFILE setting")
			}
		}

		t.Logf("Command wrapping: %s", wrapped)
	})

	t.Run("RandomDelay", func(t *testing.T) {
		minMs := 100
		maxMs := 500

		for i := 0; i < 10; i++ {
			delay := randomDelay(minMs, maxMs)

			if delay < time.Duration(minMs)*time.Millisecond {
				t.Errorf("Delay too short: %v", delay)
			}

			if delay > time.Duration(maxMs)*time.Millisecond {
				t.Errorf("Delay too long: %v", delay)
			}
		}

		t.Logf("Random delay generation working")
	})

	t.Run("CommandResult", func(t *testing.T) {
		result := &CommandResult{
			Success: true,
		}

		if !result.Success {
			t.Error("Result should be successful")
		}

		if result.TimedOut {
			t.Error("Result should not be timed out")
		}

		if result.ExitCode != 0 {
			t.Error("Exit code should be 0")
		}

		t.Logf("CommandResult structure working")
	})
}
