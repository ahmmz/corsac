package cmd

import (
	"io"

	"github.com/ahmmz/corsac/internal/reference"
)

// WriteCLIReference renders the registered command tree without executing it.
func WriteCLIReference(writer io.Writer) error {
	return reference.WriteCLI(writer, rootCmd)
}
