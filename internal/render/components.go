package render

import (
	"fmt"
	"strings"

	"charm.land/lipgloss/v2"
	"charm.land/lipgloss/v2/table"
	"charm.land/lipgloss/v2/tree"
	"github.com/charmbracelet/x/ansi"
)

func renderNotice(t theme, s symbols, icon, title string, titleStyle lipgloss.Style, lines []string, width int, interactive bool) string {
	var sb strings.Builder
	indent, lineIndent := "", "  "
	if interactive {
		indent = "  "
		if icon != "" {
			lineIndent = "  " + t.Dim.Render(s.Chevron+" ")
		} else {
			lineIndent = "  "
		}
	}
	header := title
	if icon != "" {
		header = icon + " " + title
	}
	if header != "" {
		if interactive && width > 0 {
			sb.WriteString(wrappedLine(titleStyle.Render(header), indent, width))
		} else {
			sb.WriteString(indent)
			sb.WriteString(titleStyle.Render(header))
			sb.WriteString("\n")
		}
	}
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		rendered := styleCounts(line, t.Muted, t.Highlight, t.Name != "plain")
		if interactive && width > 0 {
			sb.WriteString(wrappedLine(rendered, lineIndent, width))
		} else {
			sb.WriteString(lineIndent)
			sb.WriteString(rendered)
			sb.WriteString("\n")
		}
	}
	return sb.String()
}

func renderTitledRule(t theme, s symbols, title string, width int, interactive bool) string {
	if width <= 0 {
		width = 78
	}
	if width > 100 {
		width = 100
	}

	title = strings.TrimSpace(title)
	if title == "" {
		return t.Rule.Render(strings.Repeat(s.Rule, width)) + "\n"
	}

	if !interactive {
		return t.Title.Render(title) + "\n"
	}

	prefix := "  "
	if s.Sparkle != "" {
		prefix = "  " + t.Title.Render(s.Sparkle+" ")
	}
	return wrappedLine(t.Title.Render(title), prefix, width)
}

func renderMeter(t theme, current, total, width int, tone lipgloss.Style, unicode bool) string {
	if total <= 0 || width <= 0 {
		return ""
	}
	ratio := float64(current) / float64(total)
	if ratio < 0 {
		ratio = 0
	} else if ratio > 1.0 {
		ratio = 1.0
	}
	filled := int(ratio * float64(width))
	if current > 0 && filled == 0 {
		filled = 1
	}
	empty := width - filled

	fillChar, emptyChar := "━", "─"
	if !unicode {
		fillChar, emptyChar = "=", "-"
	}
	bar := tone.Render(strings.Repeat(fillChar, filled)) +
		t.Rule.Render(strings.Repeat(emptyChar, empty))
	pct := fmt.Sprintf("%.0f%%", ratio*100)
	percentageStyle := t.Body
	if t.Name != "plain" {
		percentageStyle = percentageStyle.Bold(true)
	}
	return bar + " " + percentageStyle.Render(pct)
}

type tableOptions struct {
	Headers    []string
	Rows       [][]string
	AlignCols  map[int]lipgloss.Position
	CellTone   func(row, col int, value string) (lipgloss.Style, bool)
	CellFormat func(row, col int, value string) (string, bool)
	Width      int
	Unicode    bool
	Wrap       bool
}

func tableNaturalWidths(headers []string, rows [][]string) (colSum, borders int) {
	lastCol := len(headers) - 1
	for i, h := range headers {
		w := ansi.StringWidth(sanitize(h))
		for _, row := range rows {
			if i < len(row) {
				if cw := ansi.StringWidth(sanitize(row[i])); cw > w {
					w = cw
				}
			}
		}
		pad := 2
		switch {
		case len(headers) == 1:
			pad = 0
		case i == 0 || i == lastCol:
			pad = 1
		}
		colSum += w + pad
	}
	if len(headers) > 1 {
		borders = len(headers) - 1
	}
	return colSum, borders
}

func tableFitsWidth(opts tableOptions, width int) bool {
	if width <= 0 {
		return true
	}
	colSum, borders := tableNaturalWidths(opts.Headers, opts.Rows)
	return 2+colSum+borders <= width
}

func renderTable(t theme, opts tableOptions, interactive bool) string {
	if len(opts.Rows) == 0 {
		return ""
	}

	cleanHeaders := make([]string, len(opts.Headers))
	for i, h := range opts.Headers {
		cleanHeaders[i] = sanitize(h)
	}
	cleanRows := make([][]string, len(opts.Rows))
	for r, row := range opts.Rows {
		cleanRow := make([]string, len(row))
		for c, cell := range row {
			cleanRow[c] = sanitize(cell)
		}
		cleanRows[r] = cleanRow
	}

	if interactive && !opts.Wrap && !tableFitsWidth(opts, opts.Width) {
		var sb strings.Builder
		maxLabel := 0
		for _, h := range cleanHeaders {
			if l := ansi.StringWidth(h); l > maxLabel {
				maxLabel = l
			}
		}
		indent := maxLabel + 2
		headChar := "▸ "
		if !opts.Unicode {
			headChar = "> "
		}
		headRail := "  " + t.Title.Render(headChar)
		bodyRail := "    "
		for rowIndex, row := range cleanRows {
			if rowIndex > 0 {
				sb.WriteString("\n")
			}
			firstField := true
			for colIndex, cleanVal := range row {
				if colIndex < len(cleanHeaders) && opts.Rows[rowIndex][colIndex] != "" {
					h := cleanHeaders[colIndex]
					pad := max(2, indent-ansi.StringWidth(h))
					labelCol := h + strings.Repeat(" ", pad)
					rendered := ""
					if opts.CellFormat != nil {
						if formatted, ok := opts.CellFormat(rowIndex, colIndex, opts.Rows[rowIndex][colIndex]); ok {
							rendered = formatted
						}
					}
					firstRail := bodyRail
					if firstField {
						firstRail = headRail
						firstField = false
					}
					prefix := firstRail + t.Muted.Render(labelCol)
					continuation := bodyRail + strings.Repeat(" ", ansi.StringWidth(labelCol))
					if rendered != "" {
						sb.WriteString(wrappedContinuation(rendered, prefix, continuation, opts.Width))
						continue
					}
					cellStyle := t.Body
					if opts.CellTone != nil {
						if custom, ok := opts.CellTone(rowIndex, colIndex, opts.Rows[rowIndex][colIndex]); ok {
							cellStyle = custom
						}
					}
					prefixWidth := ansi.StringWidth(prefix)
					avail := max(1, opts.Width-prefixWidth)
					lines := []string{cleanVal}
					if opts.Width > 0 {
						lines = wrapFieldLines(cleanVal, avail)
					}
					for i, line := range lines {
						if i == 0 {
							sb.WriteString(prefix)
						} else {
							sb.WriteString(continuation)
						}
						sb.WriteString(cellStyle.Render(line))
						sb.WriteString("\n")
					}
				}
			}
		}
		return sb.String()
	}

	if !interactive {
		colWidths := make([]int, len(cleanHeaders))
		for i, h := range cleanHeaders {
			colWidths[i] = ansi.StringWidth(h)
		}
		for _, row := range cleanRows {
			for i, cell := range row {
				if i < len(colWidths) {
					if cw := ansi.StringWidth(cell); cw > colWidths[i] {
						colWidths[i] = cw
					}
				}
			}
		}

		var sb strings.Builder
		for i, h := range cleanHeaders {
			if i > 0 {
				sb.WriteString("  ")
			}
			pad := colWidths[i] - ansi.StringWidth(h)
			if align, ok := opts.AlignCols[i]; ok && align == lipgloss.Right {
				sb.WriteString(strings.Repeat(" ", pad))
				sb.WriteString(h)
			} else {
				sb.WriteString(h)
				if i < len(cleanHeaders)-1 && pad > 0 {
					sb.WriteString(strings.Repeat(" ", pad))
				}
			}
		}
		sb.WriteString("\n")

		for _, row := range cleanRows {
			for i, cell := range row {
				if i > 0 {
					sb.WriteString("  ")
				}
				pad := 0
				if i < len(colWidths) {
					pad = colWidths[i] - ansi.StringWidth(cell)
				}
				if align, ok := opts.AlignCols[i]; ok && align == lipgloss.Right {
					sb.WriteString(strings.Repeat(" ", pad))
					sb.WriteString(cell)
				} else {
					sb.WriteString(cell)
					if i < len(row)-1 && pad > 0 {
						sb.WriteString(strings.Repeat(" ", pad))
					}
				}
			}
			sb.WriteString("\n")
		}
		return sb.String()
	}

	displayRows := cleanRows
	var formattedCells map[[2]int]bool
	if opts.CellFormat != nil {
		displayRows = make([][]string, len(cleanRows))
		for r, row := range cleanRows {
			displayRow := make([]string, len(row))
			copy(displayRow, row)
			for c := range row {
				if formatted, ok := opts.CellFormat(r, c, opts.Rows[r][c]); ok {
					displayRow[c] = formatted
					if formattedCells == nil {
						formattedCells = make(map[[2]int]bool)
					}
					formattedCells[[2]int{r, c}] = true
				}
			}
			displayRows[r] = displayRow
		}
	}

	tbl := table.New().
		Headers(cleanHeaders...).
		Rows(displayRows...).
		BorderStyle(t.Border).
		Border(lipgloss.NormalBorder()).
		BorderHeader(true).
		BorderTop(false).
		BorderBottom(false).
		BorderLeft(false).
		BorderRight(false).
		BorderColumn(true).
		BorderRow(false)

	if !opts.Unicode {
		tbl.Border(lipgloss.ASCIIBorder())
	}
	if opts.Wrap && opts.Width > 2 && !tableFitsWidth(opts, opts.Width) {
		colSum, _ := tableNaturalWidths(cleanHeaders, displayRows)
		// Lipgloss v2.1.1 compares column widths without borders against Width
		// when choosing shrink vs expand. Stay below colSum so border-sized
		// overflow wraps instead of clipping the rightmost column.
		targetWidth := opts.Width - 2
		if colSum > 1 && targetWidth >= colSum {
			targetWidth = colSum - 1
		}
		tbl.Width(targetWidth)
	}

	lastCol := len(cleanHeaders) - 1
	applyCellPadding := func(style lipgloss.Style, col int) lipgloss.Style {
		isFirst := col == 0
		isLast := col == lastCol
		switch {
		case isFirst && isLast:
			// Single column: no horizontal padding on either edge.
			return style
		case isFirst:
			return style.Padding(0, 1, 0, 0)
		case isLast:
			return style.Padding(0, 0, 0, 1)
		default:
			return style.Padding(0, 1)
		}
	}

	tbl.StyleFunc(func(row, col int) lipgloss.Style {
		if row == table.HeaderRow {
			style := applyCellPadding(t.TableHeader, col)
			if align, ok := opts.AlignCols[col]; ok {
				style = style.Align(align)
			}
			return style
		}

		base := t.TableCell
		if formattedCells[[2]int{row, col}] {
			base = lipgloss.NewStyle()
		}
		style := applyCellPadding(base, col)
		if align, ok := opts.AlignCols[col]; ok {
			style = style.Align(align)
		}

		if !formattedCells[[2]int{row, col}] && opts.CellTone != nil && row >= 0 && row < len(opts.Rows) && col >= 0 && col < len(opts.Rows[row]) {
			if custom, ok := opts.CellTone(row, col, opts.Rows[row][col]); ok {
				style = applyCellPadding(custom, col)
				if align, ok := opts.AlignCols[col]; ok {
					style = style.Align(align)
				}
			}
		}

		return style
	})

	return "  " + strings.ReplaceAll(tbl.Render(), "\n", "\n  ") + "\n"
}

type treeNode struct {
	Label    string
	Children []treeNode
}

func renderTree(t theme, s symbols, root treeNode, unicode bool, width int) string {
	branchWidth := 5
	if !unicode {
		branchWidth = 4
	}
	enum := func(children tree.Children, index int) string {
		if !unicode {
			if children.Length()-1 == index {
				return "  ` "
			}
			return "  | "
		}
		if children.Length()-1 == index {
			return "  " + s.Leaf + " "
		}
		return "  " + s.Branch + " "
	}
	indenter := func(children tree.Children, index int) string {
		if !unicode {
			if children.Length()-1 == index {
				return "    "
			}
			return "  | "
		}
		if children.Length()-1 == index {
			return "     "
		}
		return "  " + s.Rail + "  "
	}

	var buildTree func(node treeNode, depth int) *tree.Tree
	buildTree = func(node treeNode, depth int) *tree.Tree {
		label := node.Label
		if width > 0 {
			label = ansi.Wrap(label, max(1, width-depth*branchWidth), "")
		}
		tr := tree.New().
			Root(label).
			Enumerator(enum).
			Indenter(indenter).
			ItemStyle(t.Body).
			EnumeratorStyle(t.Border).
			IndenterStyle(t.Border)

		for _, child := range node.Children {
			if len(child.Children) > 0 {
				tr.Child(buildTree(child, depth+1))
			} else {
				label := child.Label
				if width > 0 {
					label = ansi.Wrap(label, max(1, width-(depth+1)*branchWidth), "")
				}
				tr.Child(label)
			}
		}
		return tr
	}

	return buildTree(root, 0).String() + "\n"
}

const bannerName = "Corsac"

var bannerArt = []string{
	"█▀▀ █▀█ █▀█ █▀ █▀█ █▀▀",
	"█▄▄ █▄█ █▀▄ ▄█ █▀█ █▄▄",
}

// BannerInfo carries the version and tagline displayed beside the wordmark.
type BannerInfo struct {
	Tagline string
	Version string
}

func renderBanner(t theme, s symbols, info BannerInfo, width int, interactive bool) string {
	version := strings.TrimSpace(info.Version)
	tagline := strings.TrimSpace(info.Tagline)

	if !interactive || width < 60 || s.Rule == "-" {
		var sb strings.Builder
		lead := "  "
		sub := "  "
		if interactive && s.Sparkle != "" {
			lead = "  " + t.Title.Render(s.Sparkle+" ")
			sub = "  " + t.Muted.Render(s.Chevron+" ")
		}
		header := bannerName
		if !interactive {
			header = strings.ToUpper(bannerName)
		}
		if version != "" {
			header += " " + version
		}
		headerWidth := 0
		if interactive {
			headerWidth = width
		}
		sb.WriteString(wrappedLine(t.Title.Render(header), lead, headerWidth))
		if tagline != "" {
			if interactive && width > 0 {
				sb.WriteString(wrappedLine(t.Muted.Render(tagline), sub, width))
			} else {
				sb.WriteString(sub)
				sb.WriteString(t.Muted.Render(tagline))
				sb.WriteString("\n")
			}
		}
		return sb.String()
	}

	artLines := make([]string, len(bannerArt))
	for i, line := range bannerArt {
		artLines[i] = t.Title.Render(line)
	}
	leftBlock := strings.Join(artLines, "\n")

	var rightLines []string
	titlePrefix := ""
	if s.Sparkle != "" {
		titlePrefix = t.Title.Render(s.Sparkle + " ")
	}
	nameStyle := t.Body
	if t.Name != "plain" {
		nameStyle = nameStyle.Bold(true)
	}
	if version != "" {
		rightLines = append(rightLines, titlePrefix+nameStyle.Render(bannerName)+" "+t.Title.Render(version))
	} else {
		rightLines = append(rightLines, titlePrefix+nameStyle.Render(bannerName))
	}
	if tagline != "" {
		tagPrefix := ""
		if s.Chevron != "" {
			tagPrefix = s.Chevron + " "
		}
		maxTaglineWidth := width - 34
		if width > 0 && maxTaglineWidth > 0 && ansi.StringWidth(tagPrefix+tagline) > maxTaglineWidth {
			wrapped := ansi.Wrap(tagline, max(1, maxTaglineWidth-ansi.StringWidth(tagPrefix)), "")
			for i, wl := range strings.Split(wrapped, "\n") {
				if i == 0 {
					rightLines = append(rightLines, t.Muted.Render(tagPrefix+wl))
				} else {
					rightLines = append(rightLines, t.Muted.Render(strings.Repeat(" ", ansi.StringWidth(tagPrefix))+wl))
				}
			}
		} else {
			rightLines = append(rightLines, t.Muted.Render(tagPrefix+tagline))
		}
	}
	rightBlock := strings.Join(rightLines, "\n")

	joined := lipgloss.JoinHorizontal(lipgloss.Top, leftBlock, "    ", rightBlock)
	boxStyle := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(t.BorderColor).
		Padding(0, 2)

	return "  " + strings.ReplaceAll(boxStyle.Render(joined), "\n", "\n  ") + "\n"
}

// wrappedLine bounds visible terminal cells while retaining complete values.
func wrappedLine(text, prefix string, width int) string {
	return wrappedContinuation(text, prefix, strings.Repeat(" ", ansi.StringWidth(prefix)), width)
}

func wrappedContinuation(text, prefix, continuation string, width int) string {
	if width <= 0 {
		return prefix + text + "\n"
	}
	prefixWidth := ansi.StringWidth(prefix)
	if width > 10 && prefixWidth >= width/2 {
		return ansi.Wrap(prefix, width, "") + "\n" + wrappedLine(text, "    ", width)
	}
	prefix = ansi.Truncate(prefix, max(0, width-2), "")
	prefixWidth = ansi.StringWidth(prefix)
	continuation = ansi.Truncate(continuation, prefixWidth, "")
	wrapped := ansi.Wrap(text, max(1, width-prefixWidth), "")
	return prefix + strings.ReplaceAll(wrapped, "\n", "\n"+continuation) + "\n"
}
