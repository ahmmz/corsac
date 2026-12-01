package render

import (
	"image/color"
	"strings"

	"charm.land/lipgloss/v2"
)

// symbols holds the single-width text glyphs used across views, each with an
// ASCII fallback.
type symbols struct {
	Success  string
	Error    string
	Warning  string
	Critical string
	Info     string
	Pending  string
	Active   string
	Running  string
	Skipped  string
	Flag     string
	Target   string

	Rule      string
	Rail      string
	Separator string
	Dot       string
	Truncated string
	Bullet    string

	Chevron  string
	Start    string
	Triangle string
	Tip      string
	Help     string
	Question string

	Bash string

	Branch string
	Leaf   string

	Key       string
	Lock      string
	Command   string
	Agent     string
	Pin       string
	Sparkle   string
	Sparkle2  string
	Therefore string

	SpinnerFrames []string
}

var unicodeSymbols = symbols{
	Success:  "✔",
	Error:    "✘",
	Warning:  "▲",
	Critical: "◆",
	Info:     "ℹ",
	Pending:  "◇",
	Active:   "●",
	Running:  "⏺",
	Skipped:  "◌",
	Flag:     "⚑",
	Target:   "◎",

	Rule:      "─",
	Rail:      "│",
	Separator: "❘",
	Dot:       "·",
	Truncated: "⋯",
	Bullet:    "•",

	Chevron:  "›",
	Start:    "▶",
	Triangle: "▸",
	Tip:      "ϟ",
	Help:     "→",
	Question: "?",

	Bash: "$",

	Branch: "├─",
	Leaf:   "╰─",

	Key:       "⚷",
	Lock:      "⚲",
	Command:   "›",
	Agent:     "⬢",
	Pin:       "◈",
	Sparkle:   "✦",
	Sparkle2:  "✧",
	Therefore: "∴",

	SpinnerFrames: []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"},
}

var asciiSymbols = symbols{
	Success:  "v",
	Error:    "x",
	Warning:  "!",
	Critical: "!",
	Info:     "i",
	Pending:  ".",
	Active:   "*",
	Running:  "*",
	Skipped:  "-",
	Flag:     "!",
	Target:   "@",

	Rule:      "-",
	Rail:      "|",
	Separator: "|",
	Dot:       ".",
	Truncated: "~",
	Bullet:    "*",

	Chevron:  ">",
	Start:    ">",
	Triangle: ">",
	Tip:      ">",
	Help:     ">",
	Question: "?",

	Bash: "$",

	Branch: "|-",
	Leaf:   "'-",

	Key:       "k",
	Lock:      "#",
	Command:   "$",
	Agent:     "*",
	Pin:       "*",
	Sparkle:   "*",
	Sparkle2:  "*",
	Therefore: "*",

	SpinnerFrames: []string{"|", "/", "-", "\\"},
}

func pickSymbols(unicode bool) symbols {
	if unicode {
		return unicodeSymbols
	}
	return asciiSymbols
}

type theme struct {
	Name string

	Title lipgloss.Style
	Body  lipgloss.Style
	Muted lipgloss.Style
	Dim   lipgloss.Style

	Success   lipgloss.Style
	Warning   lipgloss.Style
	Error     lipgloss.Style
	Info      lipgloss.Style
	Path      lipgloss.Style
	Highlight lipgloss.Style

	Border      lipgloss.Style
	BorderColor color.Color
	Rule        lipgloss.Style

	BadgeRoot    lipgloss.Style
	BadgeSudo    lipgloss.Style
	BadgeWarning lipgloss.Style

	TableHeader lipgloss.Style
	TableCell   lipgloss.Style
}

func newGruvboxTheme() theme {
	fgTitle := lipgloss.Color("#fabd2f")
	fgBody := lipgloss.Color("#ebdbb2")
	fgMuted := lipgloss.Color("#a89984")
	borderRail := lipgloss.Color("#504945")

	cSuccess := lipgloss.Color("#b8bb26")
	cWarning := lipgloss.Color("#fe8019")
	cError := lipgloss.Color("#fb4934")
	cInfo := lipgloss.Color("#83a598")
	cPath := lipgloss.Color("#8ec07c")
	cHighlight := lipgloss.Color("#d3869b")

	return theme{
		Name:      "gruvbox",
		Title:     lipgloss.NewStyle().Foreground(fgTitle).Bold(true),
		Body:      lipgloss.NewStyle().Foreground(fgBody),
		Muted:     lipgloss.NewStyle().Foreground(fgMuted),
		Dim:       lipgloss.NewStyle().Foreground(borderRail),
		Success:   lipgloss.NewStyle().Foreground(cSuccess),
		Warning:   lipgloss.NewStyle().Foreground(cWarning),
		Error:     lipgloss.NewStyle().Foreground(cError),
		Info:      lipgloss.NewStyle().Foreground(cInfo),
		Path:      lipgloss.NewStyle().Foreground(cPath),
		Highlight: lipgloss.NewStyle().Foreground(cHighlight).Bold(true),

		Border:      lipgloss.NewStyle().Foreground(borderRail),
		BorderColor: borderRail,
		Rule:        lipgloss.NewStyle().Foreground(borderRail),

		BadgeRoot:    lipgloss.NewStyle().Foreground(cError).Bold(true),
		BadgeSudo:    lipgloss.NewStyle().Foreground(cSuccess).Bold(true),
		BadgeWarning: lipgloss.NewStyle().Foreground(fgTitle),

		TableHeader: lipgloss.NewStyle().Foreground(fgMuted).Bold(true),
		TableCell:   lipgloss.NewStyle().Foreground(fgBody),
	}
}

func newPlainTheme() theme {
	return theme{
		Name:         "plain",
		Title:        lipgloss.NewStyle(),
		Body:         lipgloss.NewStyle(),
		Muted:        lipgloss.NewStyle(),
		Dim:          lipgloss.NewStyle(),
		Success:      lipgloss.NewStyle(),
		Warning:      lipgloss.NewStyle(),
		Error:        lipgloss.NewStyle(),
		Info:         lipgloss.NewStyle(),
		Path:         lipgloss.NewStyle(),
		Highlight:    lipgloss.NewStyle(),
		Border:       lipgloss.NewStyle(),
		Rule:         lipgloss.NewStyle(),
		BadgeRoot:    lipgloss.NewStyle(),
		BadgeSudo:    lipgloss.NewStyle(),
		BadgeWarning: lipgloss.NewStyle(),
		TableHeader:  lipgloss.NewStyle(),
		TableCell:    lipgloss.NewStyle(),
	}
}

func pickTheme(colorEnabled bool) theme {
	if !colorEnabled {
		return newPlainTheme()
	}
	return newGruvboxTheme()
}

func privilegeStyle(t theme, privilege string) (lipgloss.Style, string, bool) {
	switch strings.ToLower(strings.TrimSpace(privilege)) {
	case "root":
		return t.BadgeRoot, "Root", true
	case "sudo (nopassword)", "sudo (no password)", "sudo (nopass)", "sudo nopass", "sudo nopasswd":
		return t.BadgeSudo, "Sudo NOPASSWD", true
	case "sudo":
		return t.BadgeWarning, "Sudo", true
	case "no sudo", "unprivileged", "regular user", "not checked", "none recorded", "none":
		return t.Muted, "", true
	default:
		return lipgloss.Style{}, "", false
	}
}

func privilegeBadge(t theme, privilege string) string {
	style, canonical, ok := privilegeStyle(t, privilege)
	if !ok || canonical == "" {
		return ""
	}
	if canonical == "Sudo NOPASSWD" {
		return t.BadgeWarning.Render("Sudo") + " " + t.BadgeSudo.Render("NOPASSWD")
	}
	return style.Render(canonical)
}
