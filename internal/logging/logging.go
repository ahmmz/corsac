// Package logging configures process diagnostics.
package logging

import (
	"io"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// Configure sends diagnostics through the supplied status writer.
func Configure(debug, noColor bool, writer io.Writer) {
	if debug {
		zerolog.SetGlobalLevel(zerolog.DebugLevel)
	} else {
		zerolog.SetGlobalLevel(zerolog.WarnLevel)
	}

	zerolog.TimeFieldFormat = time.RFC3339

	// Diagnostics stay separate from command results: the view package owns
	// command colors and symbols, while zerolog formats debug diagnostics only.
	consoleWriter := zerolog.ConsoleWriter{
		Out:        writer,
		NoColor:    noColor,
		TimeFormat: "15:04:05",
	}
	if !debug {
		consoleWriter.FormatTimestamp = func(any) string { return "" }
	}

	log.Logger = log.Output(consoleWriter)
}
