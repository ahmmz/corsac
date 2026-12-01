package render

import (
	"strconv"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

// Filter represents an active search or scope filter label/value pair.
type Filter struct{ Label, Value string }

// Metric represents a key-value metric pair.
type Metric struct {
	Label string
	Value string
}

type field struct {
	Label string
	Value string
	Style lipgloss.Style
}

type outcome struct {
	Symbol     string
	Tone       lipgloss.Style
	Message    string
	Metrics    []Metric
	Details    []string
	OpenBranch bool
}

func (p *Terminal) dotSep() string {
	return p.result.theme.Dim.Render(" " + p.result.symbols.Dot + " ")
}

func (p *Terminal) userStyle(user string, base lipgloss.Style) lipgloss.Style {
	if strings.EqualFold(user, "root") {
		return p.result.theme.BadgeRoot
	}
	return base
}

func (p *Terminal) scopeStyle(scope string) lipgloss.Style {
	if scope != "" && scope != "local" && scope != "direct" {
		return p.result.theme.Info
	}
	return p.result.theme.Muted
}

// Filters renders non-empty search and scope filters, and reports whether any were written.
func (p *Terminal) Filters(filters ...Filter) bool {
	var pills []string
	for _, filter := range filters {
		if filter.Value != "" {
			val := strconv.Quote(filter.Value)
			pill := p.result.theme.Muted.Render(sanitize(filter.Label)+"=") +
				p.result.theme.Info.Render(val)
			pills = append(pills, pill)
		}
	}
	if len(pills) == 0 {
		return false
	}
	prefix := "  " + p.result.theme.Muted.Render(p.result.symbols.Pin+" Filter: ")
	if p.ResultInteractive() {
		p.writeResult(wrappedLine(strings.Join(pills, p.dotSep()), prefix, p.width()))
		return true
	}

	p.writeResult(prefix + strings.Join(pills, p.dotSep()) + "\n")
	return true
}

func (p *Terminal) Section(title string) {
	p.section(title)
}

func (p *Terminal) sectionCount(title string, count int, meta ...string) {
	if p.Quiet() {
		return
	}
	if p.needsBlankSeparator() {
		p.Blank()
	}
	cleanTitle := strings.TrimSpace(sanitize(title))
	head := p.result.theme.Title.Render(cleanTitle) + " " +
		p.result.theme.Muted.Render("(") +
		p.result.theme.Highlight.Render(strconv.Itoa(count)) +
		p.result.theme.Muted.Render(")")
	p.writeSectionLine(head, meta...)
}

func (p *Terminal) section(title string, meta ...string) {
	if p.Quiet() {
		return
	}
	if p.needsBlankSeparator() {
		p.Blank()
	}
	if len(meta) == 0 {
		p.writeResult(renderTitledRule(p.result.theme, p.result.symbols, title, p.width(), p.ResultInteractive()))
		return
	}
	cleanTitle := strings.TrimSpace(sanitize(title))
	p.writeSectionLine(p.result.theme.Title.Render(cleanTitle), meta...)
}

func (p *Terminal) writeSectionLine(head string, meta ...string) {
	parts := make([]string, 0, len(meta)+1)
	parts = append(parts, head)
	for _, item := range meta {
		if trimmed := strings.TrimSpace(sanitize(item)); trimmed != "" {
			parts = append(parts, styleCounts(trimmed, p.result.theme.Muted, p.result.theme.Highlight, p.result.color))
		}
	}
	line := strings.Join(parts, p.dotSep())
	if !p.ResultInteractive() {
		p.writeResult(line + "\n")
		return
	}
	prefix := "  "
	if p.result.symbols.Sparkle != "" {
		prefix = "  " + p.result.theme.Title.Render(p.result.symbols.Sparkle+" ")
	}
	p.writeResult(wrappedLine(line, prefix, p.width()))
}

// FormatSection formats a heading for help templates without writing a result.
func (p *Terminal) FormatSection(title string) string {
	return strings.TrimSuffix(renderTitledRule(p.result.theme, p.result.symbols, title, p.width(), p.ResultInteractive()), "\n")
}

func (p *Terminal) notice(icon, title string, titleStyle lipgloss.Style, lines ...string) {
	p.writeResult(renderNotice(p.result.theme, p.result.symbols, icon, title, titleStyle, lines, p.width(), p.ResultInteractive()))
}

func (p *Terminal) table(opts tableOptions) {
	if len(opts.Rows) == 0 {
		return
	}
	if p.ResultInteractive() && p.needsBlankSeparator() {
		p.Blank()
	}
	if opts.Width <= 0 {
		opts.Width = p.width()
	}
	opts.Unicode = p.result.unicode
	p.writeResult(renderTable(p.result.theme, opts, p.ResultInteractive()))
}

func (p *Terminal) tree(root treeNode) {
	width := 0
	if p.ResultInteractive() {
		width = max(1, p.width()-2)
	}
	tr := renderTree(p.result.theme, p.result.symbols, root, p.result.unicode, width)
	if p.ResultInteractive() && tr != "" {
		tr = "  " + strings.ReplaceAll(strings.TrimSuffix(tr, "\n"), "\n", "\n  ") + "\n"
	}
	p.writeResult(tr)
}

func (p *Terminal) Banner(info BannerInfo) {
	if p.Quiet() || p.bannerShown {
		return
	}
	p.bannerShown = true
	p.writeResult(renderBanner(p.result.theme, p.result.symbols, info, p.width(), p.ResultInteractive()))
	p.Blank()
}

func (p *Terminal) Blank() {
	p.writeResult("\n")
}

func (p *Terminal) Success(message string) {
	if p.Quiet() {
		return
	}
	clean := sanitize(message)
	prefix := p.result.theme.Success.Render(p.result.symbols.Success + " ")
	if p.ResultInteractive() {
		p.writeResult(wrappedLine(p.result.theme.Body.Render(clean), "  "+prefix, p.width()))
		return
	}
	p.writeResult(prefix + p.result.theme.Body.Render(clean) + "\n")
}

// Warning renders a warning diagnostic to the status stream. The message keeps
// its case, so one that starts with a value such as a user or path is not altered.
func (p *Terminal) Warning(message string) {
	message = sanitize(message)
	prefix := p.status.theme.Warning.Render(p.status.symbols.Warning + " ")
	if p.status.interactive {
		p.writeStatus(wrappedLine(p.status.theme.Body.Render(message), "  "+prefix, p.statusWidth()))
		return
	}
	p.writeStatus(prefix + p.status.theme.Body.Render(message) + "\n")
}

// Error renders an error diagnostic to the status stream. Go error strings are
// lowercase, so the first letter is capitalized for display.
func (p *Terminal) Error(message string) {
	message = capitalize(sanitize(message))
	prefix := p.status.theme.Error.Render(p.status.symbols.Error + " ")
	if p.status.interactive {
		p.writeStatus(wrappedLine(p.status.theme.Body.Render(message), "  "+prefix, p.statusWidth()))
		return
	}
	p.writeStatus(prefix + p.status.theme.Body.Render(message) + "\n")
}

func (p *Terminal) partial(message string) {
	message = sanitize(message)
	prefix := p.result.theme.Warning.Render(p.result.symbols.Warning + " ")
	if p.ResultInteractive() {
		p.writeResult(wrappedLine(p.result.theme.Body.Render(message), "  "+prefix, p.width()))
		return
	}
	p.writeResult(prefix + p.result.theme.Body.Render(message) + "\n")
}

func (p *Terminal) Empty(message string) {
	if p.Quiet() {
		return
	}
	clean := sanitize(message)
	if p.ResultInteractive() {
		prefix := "  " + p.result.theme.Muted.Render(p.result.symbols.Pending+" ")
		p.writeResult(wrappedLine(p.result.theme.Muted.Render(clean), prefix, p.width()))
		return
	}
	p.writeResult(p.result.theme.Muted.Render(p.result.symbols.Pending+" "+clean) + "\n")
}

func (p *Terminal) neutral(message string) {
	clean := sanitize(message)
	line := "  " + p.result.theme.Muted.Render(clean) + "\n"
	if p.ResultInteractive() {
		line = wrappedLine(p.result.theme.Muted.Render(clean), "  "+p.result.theme.Muted.Render(p.result.symbols.Chevron+" "), p.width())
	}
	p.writeResult(line)
}

func (p *Terminal) Step(message string) {
	clean := sanitize(message)
	prefix := p.result.theme.Title.Render(p.result.symbols.Start + " ")
	if p.ResultInteractive() {
		p.writeResult(wrappedLine(p.result.theme.Body.Render(clean), "  "+prefix, p.width()))
		return
	}
	p.writeResult(prefix + p.result.theme.Body.Render(clean) + "\n")
}

func (p *Terminal) detail(message string) {
	clean := sanitize(message)
	line := "  " + p.result.theme.Muted.Render(clean) + "\n"
	if p.ResultInteractive() {
		body := styleCounts(clean, p.result.theme.Muted, p.result.theme.Body.Bold(true), p.result.color)
		line = wrappedLine(body, "  "+p.result.theme.Muted.Render(p.result.symbols.Bullet+" "), p.width())
	}
	p.writeResult(line)
}

func (p *Terminal) detailBranch(text string, terminal bool) {
	branch := p.result.symbols.Branch
	if terminal {
		branch = p.result.symbols.Leaf
	}
	prefix := "    " + p.result.theme.Border.Render(branch+" ")
	if !p.ResultInteractive() {
		p.writeResult(prefix + p.result.theme.Body.Render(text) + "\n")
		return
	}
	continuation := strings.Repeat(" ", ansi.StringWidth(prefix))
	if !terminal {
		continuation = "    " + p.result.theme.Border.Render(p.result.symbols.Rail) + strings.Repeat(" ", ansi.StringWidth(branch))
	}
	width := p.width()
	dotSep := p.dotSep()
	if width > 0 && ansi.StringWidth(prefix)+ansi.StringWidth(text) > width && strings.Contains(text, dotSep) {
		parts := strings.Split(text, dotSep)
		if width < 60 {
			for i, part := range parts {
				p.detailBranch(part, terminal && i == len(parts)-1)
			}
			return
		}
		avail := max(1, width-ansi.StringWidth(prefix))
		sepWidth := ansi.StringWidth(dotSep)
		var lines []string
		var cur []string
		curWidth := 0
		for _, part := range parts {
			pw := ansi.StringWidth(part)
			if len(cur) > 0 && curWidth+sepWidth+pw > avail {
				lines = append(lines, strings.Join(cur, dotSep))
				cur = []string{part}
				curWidth = pw
			} else {
				if len(cur) > 0 {
					curWidth += sepWidth
				}
				cur = append(cur, part)
				curWidth += pw
			}
		}
		if len(cur) > 0 {
			lines = append(lines, strings.Join(cur, dotSep))
		}
		if len(lines) > 1 {
			for i, line := range lines {
				linePrefix := continuation
				if i == 0 {
					linePrefix = prefix
				}
				p.writeResult(wrappedContinuation(p.result.theme.Body.Render(line), linePrefix, continuation, width))
			}
			return
		}
	}
	p.writeResult(wrappedContinuation(p.result.theme.Body.Render(text), prefix, continuation, width))
}

// Help renders a guidance message with a recovery marker to status (stderr).
func (p *Terminal) Help(message string) {
	message = sanitize(message)
	prefix := p.status.theme.Info.Render(p.status.symbols.Help + " ")
	if p.status.interactive {
		inQuotes := false
		body := styleTipLine(message, &inQuotes, p.status.theme.Muted, p.status.theme.Info, p.status.color)
		p.writeStatus(wrappedLine(body, "  "+prefix, p.statusWidth()))
		return
	}
	p.writeStatus(prefix + p.status.theme.Body.Render(message) + "\n")
}

// Tip renders a follow-up suggestion and optional example commands.
func (p *Terminal) Tip(message string, commands ...string) {
	if p.Quiet() {
		return
	}
	p.Blank()
	message = sanitize(message)
	prefix := p.result.theme.Title.Render(p.result.symbols.Tip+" ") + p.result.theme.Muted.Render("Tip: ")
	if p.ResultInteractive() {
		prefix = "  " + prefix
	}
	inQuotes := false
	body := styleTipLine(message, &inQuotes, p.result.theme.Muted, p.result.theme.Info, p.result.color)
	width := 0
	if p.ResultInteractive() {
		width = p.width()
	}
	p.writeResult(wrappedLine(body, prefix, width))
	for _, cmd := range commands {
		if strings.TrimSpace(cmd) == "" {
			continue
		}
		if p.ResultInteractive() {
			p.writeResult(wrappedLine(p.result.theme.Info.Render(sanitize(cmd)), "    "+p.result.theme.Muted.Render(p.result.symbols.Command+" "), p.width()))
		} else {
			p.writeResult("    " + p.result.symbols.Bash + " " + sanitize(cmd) + "\n")
		}
	}
}

func (p *Terminal) outcome(o outcome) {
	marker := sanitize(o.Symbol)
	message := sanitize(o.Message)

	if message != "" {
		var sb strings.Builder
		termWidth := 0
		if p.ResultInteractive() {
			termWidth = p.width() - 2
		}
		prefixWidth := 0
		if marker != "" {
			prefixWidth = ansi.StringWidth(marker) + 1
		}
		lines := []string{message}
		if termWidth > 0 && ansi.StringWidth(message) > termWidth-prefixWidth {
			lines = strings.Split(ansi.Wrap(message, max(1, termWidth-prefixWidth), ""), "\n")
		}
		contPrefix := ""
		if len(lines) > 1 && prefixWidth > 0 {
			contPrefix = strings.Repeat(" ", prefixWidth)
		}
		for idx, line := range lines {
			lineText := p.result.theme.Body.Render(line)
			if idx == 0 {
				if marker != "" {
					sb.WriteString(o.Tone.Render(marker))
					sb.WriteString(" ")
				}
				sb.WriteString(lineText)
				sb.WriteString("\n")
			} else {
				sb.WriteString(contPrefix)
				sb.WriteString(lineText)
				sb.WriteString("\n")
			}
		}
		text := sb.String()
		if p.ResultInteractive() {
			text = "  " + strings.ReplaceAll(strings.TrimSuffix(text, "\n"), "\n", "\n  ") + "\n"
		}
		p.writeResult(text)
	}

	var branches []string
	if len(o.Metrics) > 0 {
		var parts []string
		for _, m := range o.Metrics {
			val, lbl := sanitize(m.Value), sanitize(m.Label)
			if val == "" {
				continue
			}
			valueStyle := p.result.theme.Highlight
			if val == "0" || strings.HasPrefix(val, "0 ") {
				valueStyle = p.result.theme.Muted
			}
			part := valueStyle.Render(val)
			if lbl != "" {
				part += " " + p.result.theme.Muted.Render(lbl)
			}
			parts = append(parts, part)
		}
		if len(parts) > 0 {
			branches = append(branches, strings.Join(parts, p.dotSep()))
		}
	}
	for _, detail := range o.Details {
		d := sanitize(detail)
		if d == "" {
			continue
		}
		branches = append(branches, styleCounts(d, p.result.theme.Muted, p.result.theme.Highlight, p.result.color))
	}

	if message != "" {
		for i, branch := range branches {
			p.detailBranch(branch, !o.OpenBranch && i == len(branches)-1)
		}
		return
	}

	// Standalone notes without a headline use a chevron rather than an orphan tree elbow.
	termWidth := 0
	if p.ResultInteractive() {
		termWidth = p.width() - 2
	}
	var sb strings.Builder
	for _, line := range branches {
		prefix := "  "
		if p.ResultInteractive() {
			prefix = p.result.theme.Dim.Render(p.result.symbols.Chevron + " ")
		}
		sb.WriteString(wrappedLine(line, prefix, termWidth))
	}
	text := sb.String()
	if p.ResultInteractive() && text != "" {
		text = "  " + strings.ReplaceAll(strings.TrimSuffix(text, "\n"), "\n", "\n  ") + "\n"
	}
	p.writeResult(text)
}

func (p *Terminal) fields(fields ...field) {
	if len(fields) == 0 {
		return
	}
	maxLabel := 0
	for _, f := range fields {
		if l := ansi.StringWidth(sanitize(f.Label)); l > maxLabel {
			maxLabel = l
		}
	}
	var sb strings.Builder
	headRail := "  " + p.result.theme.Title.Render(p.result.symbols.Triangle+" ")
	bodyRail := "    "
	for fieldIndex, f := range fields {
		label := sanitize(f.Label)
		val := sanitize(f.Value)
		valStyle := f.Style.Inherit(p.result.theme.Body)
		pad := max(0, maxLabel-ansi.StringWidth(label))
		if p.ResultInteractive() {
			firstRail := bodyRail
			if fieldIndex == 0 {
				firstRail = headRail
			}
			railWidth := ansi.StringWidth(bodyRail)
			labelCol := label + strings.Repeat(" ", pad+2)
			prefix := firstRail + p.result.theme.Muted.Render(labelCol)
			prefixWidth := ansi.StringWidth(prefix)
			continuation := bodyRail + strings.Repeat(" ", ansi.StringWidth(labelCol))
			width := p.width()
			if width > 0 && prefixWidth >= width-4 {
				sb.WriteString(wrappedLine(p.result.theme.Muted.Render(label), firstRail, width))
				subPrefix := bodyRail + "  "
				subAvail := max(1, width-ansi.StringWidth(subPrefix))
				if railWidth >= width {
					subPrefix = ""
					subAvail = max(1, width)
				}
				for _, line := range wrapFieldLines(val, subAvail) {
					sb.WriteString(subPrefix)
					sb.WriteString(valStyle.Render(line))
					sb.WriteString("\n")
				}
				continue
			}
			avail := max(1, width-prefixWidth)
			lines := []string{val}
			if width > 0 {
				lines = wrapFieldLines(val, avail)
			}
			for i, line := range lines {
				if i == 0 {
					sb.WriteString(prefix)
				} else {
					sb.WriteString(continuation)
				}
				sb.WriteString(valStyle.Render(line))
				sb.WriteString("\n")
			}
			continue
		}
		sb.WriteString("  ")
		sb.WriteString(p.result.theme.Muted.Render(label))
		sb.WriteString(strings.Repeat(" ", pad+2))
		sb.WriteString(valStyle.Render(val))
		sb.WriteString("\n")
	}
	p.writeResult(sb.String())
}

func wrapFieldLines(text string, limit int) []string {
	if limit <= 0 || text == "" {
		return []string{text}
	}
	if hasTokenLongerThan(text, limit) {
		return strings.Split(ansi.Hardwrap(text, limit, true), "\n")
	}
	return strings.Split(ansi.Wrap(text, limit, ""), "\n")
}

func hasTokenLongerThan(text string, limit int) bool {
	if limit <= 0 {
		return false
	}
	for _, token := range strings.Fields(text) {
		if ansi.StringWidth(token) > limit {
			return true
		}
	}
	return false
}
