package render

import (
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

type BuildInfo struct {
	Version  string
	Commit   string
	Date     string
	Go       string
	Platform string
}

func (p *Terminal) Version(info BuildInfo) error {
	version := formatVersionTag(sanitize(info.Version))
	commit := sanitize(info.Commit)
	date := sanitize(info.Date)
	goVer := sanitize(info.Go)
	platform := sanitize(info.Platform)

	nameText := p.result.theme.Body.Bold(true).Render("Corsac")
	vText := p.result.theme.Title.Render(version)

	var lines []string
	if !p.verbose {
		line := nameText + " " + vText
		if platform != "" {
			line += " " + p.result.theme.Muted.Render("("+platform+")")
		}
		lines = []string{line}
	} else {
		rows := []struct {
			label string
			value string
			style lipgloss.Style
		}{
			{label: "Commit:", value: commit, style: p.result.theme.Body},
			{label: "Built:", value: date, style: p.result.theme.Body},
			{label: "Platform:", value: platform, style: p.result.theme.Body},
			{label: "Go:", value: goVer, style: p.result.theme.Info},
		}
		maxLabel := 0
		for _, r := range rows {
			if w := ansi.StringWidth(r.label); w > maxLabel {
				maxLabel = w
			}
		}
		lines = make([]string, 0, len(rows)+1)
		lines = append(lines, nameText+" "+vText)
		for _, r := range rows {
			pad := strings.Repeat(" ", maxLabel-ansi.StringWidth(r.label)+1)
			lines = append(lines, p.result.theme.Muted.Render(r.label+pad)+r.style.Render(r.value))
		}
	}

	width := p.width()
	for _, l := range lines {
		if width > 0 && p.ResultInteractive() && ansi.StringWidth(l) > width {
			for _, wl := range wrapFieldLines(l, width) {
				p.writeResult(wl + "\n")
			}
		} else {
			p.writeResult(l + "\n")
		}
	}
	return p.Err()
}

func formatVersionTag(version string) string {
	if len(version) > 0 && version[0] >= '0' && version[0] <= '9' {
		return "v" + version
	}
	return version
}
