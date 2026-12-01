package render

import (
	"fmt"

	"github.com/ahmmz/corsac/internal/files"
	"github.com/ahmmz/corsac/internal/workspace"
)

func exportContentsLabel(availability workspace.ExportAvailability) string {
	switch {
	case availability.Database && availability.Collection:
		return "database, collected files"
	case availability.Database:
		return "database"
	case availability.Collection:
		return "collected files"
	default:
		return "supporting files"
	}
}

func (p *Terminal) Export(result workspace.ExportResult, prefix string, compression int) error {
	if p.ResultInteractive() && p.verbose {
		p.Section("Data Export")
		p.Blank()
		fields := []field{
			{Label: "Timestamp", Value: result.Timestamp, Style: p.result.theme.Muted},
			{Label: "Source", Value: result.Source, Style: p.result.theme.Path},
			{Label: "Compression", Value: fmt.Sprintf("level %d", compression)},
		}
		if prefix != "" {
			fields = append([]field{{Label: "Filename Prefix", Value: prefix}}, fields...)
		}
		p.fields(fields...)
		p.Blank()
	} else {
		p.Blank()
	}

	p.outcome(outcome{
		Symbol:  p.result.symbols.Success,
		Tone:    p.result.theme.Success,
		Message: "Exported archive in " + formatDuration(result.Duration),
	})
	if p.ResultInteractive() {
		p.Blank()
	}
	p.fields(
		field{Label: "Contents", Value: exportContentsLabel(result.Availability)},
		field{Label: "Size", Value: files.HumanizeBytes(result.Size)},
		field{Label: "Output", Value: result.ArchivePath, Style: p.result.theme.Path},
	)
	p.Tip("Store this archive securely as it contains unredacted credentials")
	return p.Err()
}
