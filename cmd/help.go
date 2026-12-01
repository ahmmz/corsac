package cmd

import (
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/ahmmz/corsac/internal/render"
)

func formatHelp(cmd *cobra.Command, text string) string {
	width := 80
	p := commandPrinter(cmd)
	if p.ResultInteractive() {
		width = max(1, p.ResultWidth()-2)
	}
	formatted := render.HelpText(text, width)
	if p.ResultInteractive() {
		formatted = "  " + strings.ReplaceAll(formatted, "\n", "\n  ")
	}
	return formatted
}

func formatFlagUsages(cmd *cobra.Command, flags *pflag.FlagSet) string {
	return formatHelp(cmd, cleanFlagUsages(flags.FlagUsages()))
}

func cleanFlagUsages(usages string) string {
	rawLines := strings.Split(strings.TrimRight(usages, "\n"), "\n")
	type row struct {
		left  string
		right string
	}
	rows := make([]row, len(rawLines))
	maxLeft := 0
	for i, line := range rawLines {
		line = strings.ReplaceAll(line, "[=true|false]", "")
		trimmed := strings.TrimLeft(line, " ")
		indent := line[:len(line)-len(trimmed)]
		if idx := strings.Index(trimmed, "  "); idx >= 0 {
			left := indent + trimmed[:idx]
			right := strings.TrimLeft(trimmed[idx:], " ")
			rows[i] = row{left: left, right: right}
			if len(left) > maxLeft {
				maxLeft = len(left)
			}
		} else {
			rows[i] = row{left: line}
		}
	}
	out := make([]string, len(rows))
	for i, r := range rows {
		if r.right == "" {
			out[i] = r.left
			continue
		}
		pad := max(2, maxLeft-len(r.left)+3)
		out[i] = r.left + strings.Repeat(" ", pad) + r.right
	}
	return strings.Join(out, "\n")
}

func formatHelpHeading(cmd *cobra.Command, title string) string {
	return commandPrinter(cmd).FormatSection(title)
}

func formatHelpCommand(cmd *cobra.Command, text string) string {
	p := commandPrinter(cmd)
	if !p.ResultInteractive() {
		return text
	}
	return render.HelpCommand(text, p.ResultWidth())
}

const helpTemplate = `{{with (or .Long .Short)}}{{helpText $ . | trimTrailingWhitespaces}}

{{end}}{{if or .Runnable .HasSubCommands}}{{.UsageString}}{{end}}`

const usageTemplate = `{{$command := .}}{{helpHeading . "Usage:"}}{{if .Runnable}}
{{helpCommand . (printf "  %s" .UseLine)}}{{end}}{{if .HasAvailableSubCommands}}
{{helpCommand . (printf "  %s [command]" .CommandPath)}}{{end}}{{if gt (len .Aliases) 0}}

{{helpHeading . "Aliases:"}}
{{helpText . (printf "  %s" .NameAndAliases)}}{{end}}{{if .HasExample}}

{{helpHeading . "Examples:"}}
{{helpCommand . .Example}}{{end}}{{if .HasAvailableSubCommands}}{{$cmds := .Commands}}{{if eq (len .Groups) 0}}

{{helpHeading . "Available Commands:"}}{{range $cmds}}{{if (or .IsAvailableCommand (eq .Name "help"))}}
{{helpText $command (printf "  %s  %s" (rpad .Name .NamePadding) .Short)}}{{end}}{{end}}{{else}}{{range $group := .Groups}}

{{helpHeading $command .Title}}{{range $cmds}}{{if (and (eq .GroupID $group.ID) (or .IsAvailableCommand (eq .Name "help")))}}
{{helpText $command (printf "  %s  %s" (rpad .Name .NamePadding) .Short)}}{{end}}{{end}}{{end}}{{if not .AllChildCommandsHaveGroup}}

{{helpHeading . "Additional Commands:"}}{{range $cmds}}{{if (and (eq .GroupID "") (or .IsAvailableCommand (eq .Name "help")))}}
{{helpText $command (printf "  %s  %s" (rpad .Name .NamePadding) .Short)}}{{end}}{{end}}{{end}}{{end}}{{end}}{{if .HasAvailableLocalFlags}}

{{helpHeading . "Flags:"}}
{{flagUsages . .LocalFlags | trimTrailingWhitespaces}}{{end}}{{if .HasAvailableInheritedFlags}}

{{helpHeading . "Global Flags:"}}
{{flagUsages . .InheritedFlags | trimTrailingWhitespaces}}{{end}}{{if .HasHelpSubCommands}}

{{helpHeading . "Additional Help Topics:"}}{{range .Commands}}{{if .IsAdditionalHelpTopicCommand}}
{{helpText $command (printf "  %s  %s" (rpad .CommandPath .CommandPathPadding) .Short)}}{{end}}{{end}}{{end}}{{if .HasAvailableSubCommands}}

{{helpHeading . "Help:"}}
{{helpCommand . (printf "  %s [command] --help" .CommandPath)}}{{end}}
`
