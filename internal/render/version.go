package render

import (
	"strings"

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
	version := sanitize(info.Version)
	commit := sanitize(info.Commit)
	date := sanitize(info.Date)
	goVer := sanitize(info.Go)
	platform := sanitize(info.Platform)

	nameText := p.result.theme.Body.Bold(true).Render("Corsac")
	vText := p.result.theme.Title.Render(version)
	if p.ResultInteractive() && p.result.unicode && p.width() >= 40 {
		header := "  " + p.result.theme.Title.Render(p.result.symbols.Sparkle+" ") + nameText + " " + vText + "\n"
		p.writeResult(header)
		p.Blank()
		fields := []field{
			{Label: "Commit", Value: commit, Style: p.result.theme.Path},
			{Label: "Built", Value: date, Style: p.result.theme.Body},
			{Label: "Platform", Value: platform, Style: p.result.theme.Body},
		}
		if p.verbose {
			fields = append(fields,
				field{Label: "Go", Value: goVer, Style: p.result.theme.Info},
			)
		}
		p.fields(fields...)
		return p.Err()
	}

	line1 := nameText + " " + vText

	sepStyled := p.result.theme.Muted.Render(" " + p.result.symbols.Separator + " ")
	meta1 := p.result.theme.Muted.Render("Commit ") + p.result.theme.Path.Render(commit) + sepStyled +
		p.result.theme.Muted.Render("Built ") + p.result.theme.Body.Render(date) + sepStyled +
		p.result.theme.Muted.Render("Platform ") + p.result.theme.Body.Render(platform)

	lines := []string{line1, meta1}
	if p.verbose {
		meta2 := p.result.theme.Muted.Render("Go ") + p.result.theme.Info.Render(goVer)
		lines = append(lines, meta2)
	}

	width := p.width()
	for _, l := range lines {
		if width > 0 && p.ResultInteractive() && ansi.StringWidth(l) > width {
			wrapped := ansi.Wrap(l, width, " ")
			for _, wl := range strings.Split(wrapped, "\n") {
				p.writeResult(wl + "\n")
			}
		} else {
			p.writeResult(l + "\n")
		}
	}
	return p.Err()
}
