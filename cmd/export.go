package cmd

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/ahmmz/corsac/internal/files"
	"github.com/ahmmz/corsac/internal/render"
	"github.com/ahmmz/corsac/internal/workspace"
)

var exportCmd = &cobra.Command{
	Aliases: []string{"e", "exp"},
	Args:    validateArgs(cobra.NoArgs),
	Use:     "export",
	Short:   "Export the datastore as a compressed archive",
	Long: `Package the database, collected files, and reports into a timestamped .tar.gz
archive (corsac-export-<timestamp>.tar.gz, or <name>-<timestamp>.tar.gz with --name).`,
	Example: `  corsac export
  corsac export --name redteam-2025
  corsac export --output /mnt/backup
  corsac export --name pentest-acme --output /tmp/exports`,
	RunE: runExport,
}

var (
	exportNamePrefix  string
	exportOutputDir   string
	exportCompression int
)

func init() {
	exportCmd.Flags().StringVarP(&exportNamePrefix, "name", "n", "", "Prefix for the archive filename")
	exportCmd.Flags().StringVarP(&exportOutputDir, "output", "o", "", "Output directory for archive (defaults to {data-dir}/temp)")
	exportCmd.Flags().IntVarP(&exportCompression, "compression", "c", 6, "Compression level from 1 to 9")
}

func runExport(cmd *cobra.Command, _ []string) error {
	printer := commandPrinter(cmd)
	if exportCompression < 1 || exportCompression > 9 {
		return usageFailure(cmd, fmt.Errorf("compression level must be between 1 and 9"))
	}
	if exportNamePrefix != "" {
		if err := files.ValidateOutputName(exportNamePrefix); err != nil {
			return usageFailure(cmd, fmt.Errorf("invalid filename prefix: %w", err))
		}
	}

	printer.Progress(render.Progress{
		Label:  "Creating Archive",
		Detail: fmt.Sprintf("Compression: level %d", exportCompression),
	})
	defer printer.FinishProgress()
	result, err := dataStore.Export(workspace.ExportOptions{
		NamePrefix:       exportNamePrefix,
		OutputDir:        exportOutputDir,
		CompressionLevel: exportCompression,
	})
	printer.FinishProgress()
	if err != nil {
		return err
	}

	return printer.Export(result, exportNamePrefix, exportCompression)
}
