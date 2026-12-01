package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/ahmmz/corsac/internal/prompt"
	"github.com/ahmmz/corsac/internal/render"
)

type deletionConfirmation struct {
	DryRun bool
	Yes    bool
	Label  string
	Note   string
}

type confirmationReader interface {
	Interactive() bool
	Confirm(string) (bool, error)
}

func confirmDestructive(cmd *cobra.Command, printer *render.Terminal, options deletionConfirmation) (bool, error) {
	return readDeletionConfirmation(commandContext(cmd), printer, options, prompt.Auto(cmd.InOrStdin(), cmd.ErrOrStderr(), printer))
}

func readDeletionConfirmation(ctx context.Context, printer *render.Terminal, options deletionConfirmation, reader confirmationReader) (bool, error) {
	if err := printer.Err(); err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if options.DryRun {
		printer.Blank()
		printer.Empty("Dry run: no changes made")
		printer.Tip("Re-run without --dry-run to confirm, or pass --yes to delete")
		return false, printer.Err()
	}
	if options.Yes {
		return true, nil
	}
	if !reader.Interactive() {
		printer.Blank()
		return false, withRecovery(
			fmt.Errorf("deletion requires confirmation from an interactive terminal"),
			"Pass --yes to skip confirmation, or --dry-run to preview",
		)
	}
	if options.Note != "" {
		printer.Blank()
		printer.Warning(options.Note)
	}
	type answer struct {
		accepted bool
		err      error
	}
	// A buffered result lets cancellation return without closing shared stdin.
	answers := make(chan answer, 1)
	go func() {
		accepted, err := reader.Confirm(options.Label)
		answers <- answer{accepted: accepted, err: err}
	}()
	var accepted bool
	var err error
	select {
	case <-ctx.Done():
		return false, ctx.Err()
	case result := <-answers:
		accepted, err = result.accepted, result.err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return false, ctxErr
	}
	if errors.Is(err, io.EOF) {
		accepted = false
	} else if err != nil {
		return false, fmt.Errorf("could not read confirmation: %w", err)
	}
	if !accepted {
		printer.Empty("Deletion canceled: no changes made")
		return false, printer.Err()
	}
	return true, nil
}
