package cmd

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ahmmz/corsac/internal/render"
)

// UsageError marks invalid command input, distinct from runtime errors.
type UsageError struct {
	Command string
	Err     error
}

func (e *UsageError) Error() string { return e.Err.Error() }
func (e *UsageError) Unwrap() error { return e.Err }
func usageFailure(command *cobra.Command, err error) error {
	path := "corsac"
	if command != nil {
		path = command.CommandPath()
	}
	if _, ok := errors.AsType[*UsageError](err); ok {
		return err
	}
	return &UsageError{Command: path, Err: err}
}

// ExitCode maps an error to the process exit code shared by all commands.
func ExitCode(err error) int {
	if err == nil {
		return 0
	}
	if errors.Is(err, context.Canceled) {
		return 130
	}
	var misuse *UsageError
	if errors.As(err, &misuse) {
		return 2
	}
	return 1
}

type recoveryError struct {
	cause error
	help  string
}

func (e *recoveryError) Error() string          { return e.cause.Error() }
func (e *recoveryError) Unwrap() error          { return e.cause }
func withRecovery(err error, help string) error { return &recoveryError{cause: err, help: help} }

func validateArgs(check cobra.PositionalArgs) cobra.PositionalArgs {
	return func(command *cobra.Command, values []string) error {
		if err := check(command, values); err != nil {
			return usageFailure(command, err)
		}
		return nil
	}
}

// argCount accepts least to most positional arguments. A negative most means no upper limit.
func argCount(least, most int) cobra.PositionalArgs {
	return func(command *cobra.Command, args []string) error {
		n := len(args)
		if n >= least && (most < 0 || n <= most) {
			return nil
		}
		path := command.CommandPath()
		switch {
		case least == most:
			return fmt.Errorf("%q requires exactly %s", path, render.CountLabel(least, "argument", "arguments"))
		case most < 0:
			return fmt.Errorf("%q requires at least %s", path, render.CountLabel(least, "argument", "arguments"))
		case least == 0:
			return fmt.Errorf("%q accepts at most %s", path, render.CountLabel(most, "argument", "arguments"))
		case most == least+1:
			return fmt.Errorf("%q requires %d or %d arguments", path, least, most)
		default:
			return fmt.Errorf("%q requires %d to %d arguments", path, least, most)
		}
	}
}

func validateCommandFlags(command *cobra.Command) error {
	if quiet && verbose {
		return usageFailure(command, fmt.Errorf("the --quiet and --verbose flags cannot be used together"))
	}
	if flag := command.Flags().Lookup("concurrency"); flag != nil {
		value, _ := command.Flags().GetInt("concurrency")
		if value < 1 || value > 1024 {
			return usageFailure(command, fmt.Errorf("concurrency must be between 1 and 1024"))
		}
	}
	if flag := command.Flags().Lookup("limit"); flag != nil {
		value, _ := command.Flags().GetInt("limit")
		if value < 0 {
			return usageFailure(command, withRecovery(fmt.Errorf("the --limit value cannot be negative"), "Use --limit 0 to show all results"))
		}
	}
	return nil
}

func wantsJSON(command *cobra.Command) bool {
	if flag := command.Flags().Lookup("json"); flag != nil && flag.Value.String() == "true" {
		return true
	}
	return false
}

func addJSONFlag(command *cobra.Command) {
	command.Flags().Bool("json", false, "Output results as JSON")
}

// reportedError wraps an error the command already showed, so a higher caller
// does not print it again.
type reportedError struct {
	err error
}

func (e *reportedError) Error() string {
	return e.err.Error()
}

func (e *reportedError) Unwrap() error {
	return e.err
}

func markReported(err error) error {
	if err == nil || isReported(err) {
		return err
	}
	return &reportedError{err: err}
}

func isReported(err error) bool {
	var reported *reportedError
	return errors.As(err, &reported)
}

func commandContext(cmd *cobra.Command) context.Context {
	if ctx := cmd.Context(); ctx != nil {
		return ctx
	}
	return context.Background()
}

func reportExecutionError(printer *render.Terminal, err error) {
	if err == nil || isReported(err) {
		return
	}
	if errors.Is(err, context.Canceled) {
		printer.Warning("Operation canceled")
		return
	}
	message := err.Error()
	printer.Error(message)
	// A specific fix outranks the generic --help pointer, even for usage errors.
	if recovery, ok := errors.AsType[*recoveryError](err); ok {
		printer.Help(recovery.help)
		return
	}
	// Cobra usage errors carry no help pointer, so add the fix line here.
	if misuse, ok := errors.AsType[*UsageError](err); ok {
		printer.Help("Run \"" + misuse.Command + " --help\" to see valid flags and arguments")
		return
	}
	if isUsageError(message) {
		printer.Help("Run \"corsac --help\" to see valid flags and arguments")
		return
	}
	printer.RuntimeErrorHelp(message)
}

// isUsageError reports whether a message is a usage problem rather than a
// runtime failure, so only those get the help pointer.
func isUsageError(message string) bool {
	for _, marker := range []string{
		"unknown flag",
		"unknown shorthand flag",
		"unknown command",
		"invalid argument",
		"accepts",
		"requires",
		"unexpected argument",
		"flag needs an argument",
	} {
		if strings.HasPrefix(message, marker) {
			return true
		}
	}
	return false
}

func commandPrinter(cmd *cobra.Command) *render.Terminal {
	if p, ok := render.FromContext(cmd.Context()); ok {
		return p
	}
	return render.Auto(
		cmd.OutOrStdout(),
		cmd.ErrOrStderr(),
		quiet,
	)
}
