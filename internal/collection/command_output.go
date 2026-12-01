package collection

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/ahmmz/corsac/internal/files"
	"github.com/ahmmz/corsac/internal/remote"
	"github.com/ahmmz/corsac/internal/store"
)

// saveCommandResult writes command output before recording the collection item.
func saveCommandResult(db *store.DB, result *remote.CommandResult, itemID int64, outputDir string, commandName string, description string) error {
	if db == nil {
		return fmt.Errorf("no db available")
	}

	status := "success"
	errorMsg := ""
	if result.Error != nil {
		errorMsg = result.Error.Error()
	}
	if !result.Success {
		switch {
		case result.TimedOut:
			status = "timeout"
		case errors.Is(result.Error, context.Canceled), errors.Is(result.Error, context.DeadlineExceeded):
			status = "cancelled"
		case result.ExitCode == 127:
			status = "skipped"
			errorMsg = "command not available"
		default:
			status = "failed"
		}
	}

	outputSize := int64(len(result.Stdout) + len(result.Stderr))

	var outputPath string
	if result.Stdout != "" || result.Stderr != "" {
		commandsDir := filepath.Join(outputDir, "commands")

		safeName := commandName
		if safeName == "" {
			// Fall back to the first word of the command.
			fields := strings.Fields(result.Command)
			if len(fields) > 0 {
				safeName = fields[0]
				// Strip any path, so /usr/bin/ps becomes ps.
				if idx := strings.LastIndex(safeName, "/"); idx != -1 {
					safeName = safeName[idx+1:]
				}
			} else {
				safeName = "command"
			}
		}
		if err := files.ValidateOutputName(safeName); err != nil {
			return fmt.Errorf("invalid command output name: %w", err)
		}

		filename := fmt.Sprintf("%s.txt", safeName)
		resolvedPath, err := files.JoinWithinRoot(commandsDir, filename)
		if err != nil {
			return fmt.Errorf("resolve command output path: %w", err)
		}
		outputPath = resolvedPath

		var output strings.Builder
		output.WriteString("================================================================================\n")
		fmt.Fprintf(&output, "Command Name : %s\n", commandName)
		if description != "" {
			fmt.Fprintf(&output, "Description  : %s\n", description)
		}
		fmt.Fprintf(&output, "Executed Cmd : %s\n", result.Command)
		fmt.Fprintf(&output, "Exit Code    : %d\n", result.ExitCode)
		fmt.Fprintf(&output, "Duration     : %v\n", result.Duration)
		output.WriteString("================================================================================\n\n")

		if result.Stdout != "" {
			output.WriteString("--- STDOUT ---\n")
			output.WriteString(result.Stdout)
			if !strings.HasSuffix(result.Stdout, "\n") {
				output.WriteString("\n")
			}
			output.WriteString("\n")
		}

		if result.Stderr != "" {
			output.WriteString("--- STDERR ---\n")
			output.WriteString(result.Stderr)
			if !strings.HasSuffix(result.Stderr, "\n") {
				output.WriteString("\n")
			}
			output.WriteString("\n")
		}

		if err := files.AtomicWriteFileWithinRoot(outputDir, outputPath, []byte(output.String()), 0600); err != nil {
			return fmt.Errorf("failed to write command output: %w", err)
		}
	}

	return db.UpdateCollectionItem(itemID, status, outputSize, errorMsg)
}
