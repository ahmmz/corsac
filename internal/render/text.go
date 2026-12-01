package render

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

// CountLabel formats a singular/plural item count.
func CountLabel(count int, singular, plural string) string {
	label := plural
	if count == 1 {
		label = singular
	}
	return fmt.Sprintf("%d %s", count, label)
}

func countMetric(count int, singular, plural string) Metric {
	label := plural
	if count == 1 {
		label = singular
	}
	return Metric{Value: strconv.Itoa(count), Label: label}
}

func formatDuration(d time.Duration) string {
	switch {
	case d >= time.Minute:
		return d.Round(time.Second).String()
	case d >= time.Second:
		return d.Round(100 * time.Millisecond).String()
	default:
		return d.Round(time.Millisecond).String()
	}
}

// SQLite timestamps may use its date layout or RFC3339. Keep unknown values intact.
func formatTimestamp(value string) (string, time.Time, bool) {
	for _, layout := range []string{timestampLayout, time.RFC3339, "2006-01-02T15:04:05"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.Format(timestampLayout), parsed, true
		}
	}
	return value, time.Time{}, false
}

func renderStyledFingerprint(t theme, fp string) string {
	return t.Muted.Render("Fingerprint: ") + t.Path.Render(sanitize(fp))
}

// sanitize escapes control and invisible format/bidi characters so untrusted
// values cannot inject terminal codes or spoof display order.
func sanitize(value string) string {
	firstEscape := -1
	for i := 0; i < len(value); {
		b := value[i]
		if b < utf8.RuneSelf {
			if b < 0x20 || b == 0x7f {
				firstEscape = i
				break
			}
			i++
			continue
		}
		char, size := utf8.DecodeRuneInString(value[i:])
		if (char == utf8.RuneError && size == 1) || unicode.IsControl(char) || unicode.Is(unicode.Cf, char) {
			firstEscape = i
			break
		}
		i += size
	}
	if firstEscape < 0 {
		return value
	}

	var result strings.Builder
	result.Grow(len(value) + 8)
	result.WriteString(value[:firstEscape])
	value = value[firstEscape:]
	for len(value) > 0 {
		char, size := utf8.DecodeRuneInString(value)
		if char == utf8.RuneError && size == 1 {
			fmt.Fprintf(&result, `\x%02x`, value[0])
			value = value[1:]
			continue
		}
		value = value[size:]
		switch char {
		case '\n':
			result.WriteString(`\n`)
		case '\r':
			result.WriteString(`\r`)
		case '\t':
			result.WriteString(`\t`)
		default:
			if unicode.IsControl(char) || unicode.Is(unicode.Cf, char) {
				fmt.Fprintf(&result, `\u%04x`, char)
				continue
			}
			result.WriteRune(char)
		}
	}
	return result.String()
}

func capitalize(s string) string {
	if s == "" {
		return ""
	}
	runes := []rune(s)
	runes[0] = unicode.ToUpper(runes[0])
	return string(runes)
}

func isCountWord(word string) bool {
	word = strings.TrimRight(word, ",;:")
	if word == "" {
		return false
	}
	slashes := 0
	for i := 0; i < len(word); i++ {
		c := word[i]
		if c == '/' {
			if i == 0 || i == len(word)-1 || slashes > 0 {
				return false
			}
			slashes++
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func styleCounts(text string, base, countStyle lipgloss.Style, color bool) string {
	if !color || text == "" {
		return base.Render(text)
	}
	var sb strings.Builder
	i := 0
	for i < len(text) {
		if text[i] == ' ' {
			start := i
			for i < len(text) && text[i] == ' ' {
				i++
			}
			sb.WriteString(base.Render(text[start:i]))
			continue
		}
		start := i
		for i < len(text) && text[i] != ' ' {
			i++
		}
		w := text[start:i]
		if isCountWord(w) && strings.TrimRight(w, ",;:") != "0" {
			trimmed := strings.TrimRight(w, ",;:")
			suffix := w[len(trimmed):]
			sb.WriteString(countStyle.Render(trimmed))
			if suffix != "" {
				sb.WriteString(base.Render(suffix))
			}
		} else if w == unicodeSymbols.Separator || w == asciiSymbols.Separator || w == unicodeSymbols.Dot {
			sb.WriteString(lipgloss.NewStyle().Foreground(lipgloss.Color("#504945")).Render(w))
		} else {
			sb.WriteString(base.Render(w))
		}
	}
	return sb.String()
}

func styleTipLine(line string, inQuotes *bool, base, code lipgloss.Style, color bool) string {
	if !color {
		return base.Render(line)
	}
	var sb strings.Builder
	start := 0
	for i := 0; i < len(line); i++ {
		if line[i] == '"' {
			if *inQuotes {
				sb.WriteString(code.Render(line[start : i+1]))
				*inQuotes = false
				start = i + 1
			} else {
				if i > start {
					sb.WriteString(base.Render(line[start:i]))
				}
				*inQuotes = true
				start = i
			}
		}
	}
	if start < len(line) {
		if *inQuotes {
			sb.WriteString(code.Render(line[start:]))
		} else {
			sb.WriteString(base.Render(line[start:]))
		}
	}
	return sb.String()
}

// HelpText lays out trusted help paragraphs, lists, and aligned descriptions.
// Source newlines supply structure, while other controls escape. Complete values wrap.
func HelpText(text string, width int) string {
	var lines []string
	paragraph, paragraphIndent := "", ""
	flush := func() {
		if paragraph != "" {
			lines = append(lines, wrapHelpWords(paragraph, width, paragraphIndent, paragraphIndent)...)
			paragraph = ""
		}
	}
	for _, source := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		line := sanitize(source)
		body := strings.TrimLeft(line, " ")
		indent := line[:len(line)-len(body)]
		if body == "" {
			flush()
			lines = append(lines, "")
			continue
		}
		if strings.HasPrefix(body, "- ") {
			flush()
			lines = append(lines, wrapHelpWords(body[2:], width, indent+"- ", indent+"  ")...)
			continue
		}
		if index := strings.Index(body, "  "); indent != "" && index >= 0 {
			flush()
			label := body[:index]
			description := strings.TrimLeft(body[index:], " ")
			prefix := line[:len(line)-len(description)]
			continuation := strings.Repeat(" ", ansi.StringWidth(prefix))
			if width-ansi.StringWidth(prefix) < 16 {
				lines = append(lines, strings.Split(strings.TrimSuffix(wrappedLine(label, "  ", width), "\n"), "\n")...)
				prefix = "    "
				continuation = prefix
			}
			lines = append(lines, wrapHelpWords(description, width, prefix, continuation)...)
			continue
		}
		if paragraph != "" && indent == paragraphIndent {
			paragraph += " " + body
		} else {
			flush()
			paragraph, paragraphIndent = body, indent
		}
	}
	flush()
	return strings.Join(lines, "\n")
}

func wrapHelpWords(text string, width int, first, continuation string) []string {
	wrapped := ansi.Wrap(strings.Join(strings.Fields(text), " "), max(1, width-ansi.StringWidth(first)), "")
	lines := strings.Split(wrapped, "\n")
	for i, line := range lines {
		prefix := continuation
		if i == 0 {
			prefix = first
		}
		lines[i] = prefix + strings.TrimRight(line, " ")
	}
	return lines
}

// HelpCommand wraps shell command examples with backslash continuations to fit width.
func HelpCommand(text string, width int) string {
	var lines []string
	for _, source := range strings.Split(text, "\n") {
		line := "    "
		words := helpCommandWords(source)
		for i, word := range words {
			reserve := 0
			if i < len(words)-1 {
				reserve = 2
			}
			if strings.TrimSpace(line) != "" && ansi.StringWidth(line)+1+ansi.StringWidth(word)+reserve > width {
				lines = append(lines, line+" \\")
				line = "      "
			}
			if strings.TrimSpace(line) == "" {
				if ansi.StringWidth(line)+ansi.StringWidth(word)+reserve > width {
					line = "  "
				}
				line += word
			} else {
				line += " " + word
			}
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

// Quoted and escaped arguments stay intact across shell continuation lines.
func helpCommandWords(line string) []string {
	var words []string
	start := -1
	var quote rune
	escaped := false
	for i, r := range line {
		if start < 0 {
			if unicode.IsSpace(r) {
				continue
			}
			start = i
		}
		if escaped {
			escaped = false
			continue
		}
		if r == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			}
		} else if r == '\'' || r == '"' {
			quote = r
		} else if unicode.IsSpace(r) {
			words = append(words, line[start:i])
			start = -1
		}
	}
	if start >= 0 {
		words = append(words, line[start:])
	}
	return words
}
