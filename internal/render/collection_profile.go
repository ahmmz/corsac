package render

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"charm.land/lipgloss/v2"

	"github.com/ahmmz/corsac/internal/config"
)

type ProfileLoad struct {
	Name    string
	Profile *config.Profile
	Error   error
}

func (p *Terminal) Profile(profile *config.Profile) error {
	p.Section(fmt.Sprintf("Collection Profile: %s", profile.Name))
	p.detail(fmt.Sprintf("%s %s %s %s %s",
		CountLabel(len(profile.Files), "file", "files"), p.result.symbols.Dot,
		CountLabel(len(profile.Directories), "directory", "directories"), p.result.symbols.Dot,
		CountLabel(len(profile.Commands), "command", "commands"),
	))
	fields := make([]field, 0, 2)
	if profile.Description != "" {
		fields = append(fields, field{Label: "Description", Value: profile.Description})
	}
	if profile.Version != "" {
		fields = append(fields, field{Label: "Version", Value: profile.Version, Style: p.result.theme.Info})
	}
	if len(fields) > 0 {
		p.Blank()
		p.fields(fields...)
	}

	wrapTables := p.width() >= 60

	if len(profile.Files) > 0 {
		rows := make([][]string, 0, len(profile.Files))
		for _, file := range profile.Files {
			rows = append(rows, []string{file.Path, sizeLimit(file.MaxSizeMB), file.Description})
		}
		p.Blank()
		p.Section("File Artifacts")
		p.table(tableOptions{
			Headers:   []string{"Path", "Max Size", "Description"},
			Rows:      rows,
			AlignCols: map[int]lipgloss.Position{1: lipgloss.Right},
			Wrap:      wrapTables,
			CellTone: func(row, col int, val string) (lipgloss.Style, bool) {
				switch col {
				case 0:
					return p.result.theme.Path, true
				case 1:
					return p.result.theme.Muted, true
				}
				return lipgloss.Style{}, false
			},
		})
	}

	if len(profile.Directories) > 0 {
		rows := make([][]string, 0, len(profile.Directories))
		for _, directory := range profile.Directories {
			rows = append(rows, []string{directory.Path, sizeLimit(directory.MaxSizeMB), directory.Description})
		}
		p.Blank()
		p.Section("Directory Artifacts")
		p.table(tableOptions{
			Headers:   []string{"Path", "Max Size", "Description"},
			Rows:      rows,
			AlignCols: map[int]lipgloss.Position{1: lipgloss.Right},
			Wrap:      wrapTables,
			CellTone: func(row, col int, val string) (lipgloss.Style, bool) {
				switch col {
				case 0:
					return p.result.theme.Path, true
				case 1:
					return p.result.theme.Muted, true
				}
				return lipgloss.Style{}, false
			},
		})
	}

	if len(profile.Commands) > 0 {
		rows := make([][]string, 0, len(profile.Commands))
		for _, command := range profile.Commands {
			rows = append(rows, []string{command.Name, durationLimit(command.TimeoutSeconds), command.Description})
		}
		p.Blank()
		p.Section("Command Artifacts")
		p.table(tableOptions{
			Headers:   []string{"Name", "Timeout", "Description"},
			Rows:      rows,
			AlignCols: map[int]lipgloss.Position{1: lipgloss.Right},
			Wrap:      wrapTables,
			CellTone: func(row, col int, val string) (lipgloss.Style, bool) {
				switch col {
				case 0:
					return p.result.theme.Path, true
				case 1:
					return p.result.theme.Muted, true
				}
				return lipgloss.Style{}, false
			},
		})
	}

	if len(profile.Directories) > 0 || len(profile.Commands) > 0 {
		p.Tip("Pass --json to inspect raw command strings and exclude patterns")
	}
	return p.Err()
}

func (p *Terminal) ValidProfile(profile *config.Profile) error {
	p.Success("Profile is valid")
	if p.ResultInteractive() {
		p.Blank()
	}
	fields := []field{{Label: "Name", Value: profile.Name, Style: p.result.theme.Info.Bold(true)}}
	if profile.Version != "" {
		fields = append(fields, field{Label: "Version", Value: profile.Version, Style: p.result.theme.Muted})
	}
	fields = append(fields,
		field{Label: "Files", Value: strconv.Itoa(len(profile.Files))},
		field{Label: "Directories", Value: strconv.Itoa(len(profile.Directories))},
		field{Label: "Commands", Value: strconv.Itoa(len(profile.Commands))},
	)
	p.fields(fields...)
	p.Tip(fmt.Sprintf("Save under .corsac/profiles/ and run \"corsac collect --profile %s\"", profile.Name))
	return p.Err()
}

func (p *Terminal) Profiles(profiles []ProfileLoad, root string) error {
	if len(profiles) == 0 {
		p.Empty("No collection profiles found")
		p.neutral(fmt.Sprintf("Profile directory: %s/profiles", root))
		return p.Err()
	}

	rows := make([][]string, 0, len(profiles))
	var loadErrors []string
	invalid := 0
	for _, loaded := range profiles {
		if loaded.Error != nil {
			invalid++
		}
	}
	validStatus := "valid"
	invalidStatus := "invalid"
	if p.ResultInteractive() {
		validStatus = "Valid"
		invalidStatus = "Invalid"
	}
	for _, loaded := range profiles {
		profile, err := loaded.Profile, loaded.Error
		if err != nil {
			row := []string{loaded.Name, invalidStatus, "-", "-", "-", "-", "-"}
			issue := sanitize(strings.SplitN(err.Error(), "\n", 2)[0])
			row = append(row, issue)
			rows = append(rows, row)
			loadErrors = append(loadErrors, fmt.Sprintf("%s: %s", loaded.Name, err))
			continue
		}
		desc := profile.Description
		if desc == "" {
			desc = "-"
		}
		row := []string{profile.Name, validStatus, profile.Version, strconv.Itoa(len(profile.Files)),
			strconv.Itoa(len(profile.Directories)), strconv.Itoa(len(profile.Commands)), desc}
		if invalid > 0 {
			row = append(row, "-")
		}
		rows = append(rows, row)
	}
	var sectionMeta []string
	if invalid > 0 {
		sectionMeta = append(sectionMeta, fmt.Sprintf("%d valid", len(profiles)-invalid), fmt.Sprintf("%d invalid", invalid))
	}
	p.sectionCount("Collection Profiles", len(profiles), sectionMeta...)
	headers := []string{"Name", "Status", "Version", "Files", "Dirs", "Commands", "Description"}
	if invalid > 0 {
		headers = append(headers, "Issue")
	}
	p.table(tableOptions{
		Headers:   headers,
		Rows:      rows,
		Wrap:      p.width() >= 60,
		AlignCols: map[int]lipgloss.Position{3: lipgloss.Right, 4: lipgloss.Right, 5: lipgloss.Right},
		CellTone: func(row, col int, val string) (lipgloss.Style, bool) {
			switch col {
			case 0:
				return p.result.theme.Body.Bold(true), true
			case 1:
				if strings.EqualFold(val, "invalid") {
					return p.result.theme.Error, true
				}
				return p.result.theme.Success, true
			case 2:
				return p.result.theme.Muted, true
			case 3, 4, 5:
				if val == "0" || val == "-" {
					return p.result.theme.Muted, true
				}
				return p.result.theme.Body, true
			default:
				if invalid > 0 && col == len(headers)-1 {
					if val != "" && val != "-" {
						return p.result.theme.Error, true
					}
					return p.result.theme.Muted, true
				}
			}
			return lipgloss.Style{}, false
		},
	})
	for _, issue := range loadErrors {
		p.Warning(issue)
	}
	p.Tip("Inspect a profile with \"corsac collect profiles --name <name>\"")
	return p.Err()
}

func sizeLimit(megabytes int) string {
	if megabytes < 1 {
		return "-"
	}
	return fmt.Sprintf("%d MiB", megabytes)
}

func durationLimit(seconds int) string {
	if seconds < 1 {
		return "-"
	}
	return (time.Duration(seconds) * time.Second).String()
}
