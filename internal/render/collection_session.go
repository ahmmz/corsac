package render

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/ahmmz/corsac/internal/collection"
	"github.com/ahmmz/corsac/internal/files"
	"github.com/ahmmz/corsac/internal/store"
	"github.com/ahmmz/corsac/internal/target"
)

func (p *Terminal) Session(session *store.CollectionSession, items []store.CollectionItem) error {
	p.Section(fmt.Sprintf("Collection Session #%d %s %s", session.ID, p.result.symbols.Dot, session.Address))
	p.Blank()
	glyph, tone, state := p.collectionStateAppearance(session.Status)
	headline := "Collection " + state
	metrics := []Metric{{Value: fmt.Sprintf("%d/%d", session.SuccessCount, session.TotalItems), Label: "artifacts collected"}}
	if session.TotalBytes > 0 || p.verbose {
		metrics = append(metrics, Metric{Value: files.HumanizeBytes(session.TotalBytes)})
	}
	itemSummary := collection.SummarizeItems(items)
	failed := itemSummary.Failed - itemSummary.Pending - itemSummary.Running - itemSummary.TimedOut - itemSummary.Cancelled
	for _, item := range []struct {
		count int
		label string
	}{
		{failed, "failed"},
		{itemSummary.TimedOut, "timed out"},
		{itemSummary.Skipped, "skipped"},
		{itemSummary.Pending, "pending"},
		{itemSummary.Running, "running"},
		{itemSummary.Cancelled, "canceled"},
	} {
		if item.count > 0 {
			metrics = append(metrics, countMetric(item.count, item.label, item.label))
		}
	}
	profile := session.Profile
	if profile == "" {
		profile = "default"
	}
	scope := target.NormalizeScopeID(session.ProxyScope)
	fields := []field{
		{Label: "User", Value: session.User, Style: p.userStyle(session.User, p.result.theme.Body)},
		{Label: "Profile", Value: profile, Style: p.result.theme.Info},
		{Label: "Scope", Value: scope, Style: p.scopeStyle(scope)},
	}
	if session.OutputDir != "" {
		fields = append(fields, field{Label: "Output", Value: session.OutputDir, Style: p.result.theme.Path})
	}
	startedText, startedAt, startedOK := formatTimestamp(session.StartedAt)
	if startedText != "" {
		fields = append(fields, field{Label: "Started", Value: startedText, Style: p.result.theme.Muted})
	}
	if session.CompletedAt != "" {
		completedText, completedAt, completedOK := formatTimestamp(session.CompletedAt)
		if completedText != "" {
			fields = append(fields, field{Label: "Completed", Value: completedText, Style: p.result.theme.Muted})
		}
		if startedOK && completedOK {
			headline += formatStateElapsed(state, completedAt.Sub(startedAt))
		}
	}
	var details []string
	if session.Error != "" {
		details = append(details, session.Error)
	}
	p.outcome(outcome{Symbol: glyph, Tone: tone, Message: headline, Metrics: metrics, Details: details})
	p.Blank()
	p.fields(fields...)

	if p.verbose && len(items) > 0 {
		hasError := false
		for _, item := range items {
			if strings.TrimSpace(item.Error) != "" {
				hasError = true
				break
			}
		}
		rows := make([][]string, 0, len(items))
		for _, item := range items {
			size := "-"
			if item.SizeBytes > 0 {
				size = files.HumanizeBytes(item.SizeBytes)
			}
			source := item.Source
			if p.ResultInteractive() && item.Type == "command" {
				source = strings.Join(strings.Fields(source), " ")
			}
			row := []string{displayItemType(item.Type), source, displayStatus(item.Status), size}
			if hasError {
				errText := strings.TrimSpace(item.Error)
				if errText != "" {
					errText = capitalize(errText)
				}
				row = append(row, errText)
			}
			rows = append(rows, row)
		}
		headers := []string{"Type", "Path / Command", "Status", "Size"}
		if hasError {
			headers = append(headers, "Error")
		}
		p.Blank()
		p.section("Session Artifacts", fmt.Sprintf("%d/%d collected", itemSummary.Success, len(items)))
		p.table(tableOptions{
			Headers:   headers,
			Rows:      rows,
			Wrap:      p.width() >= 60,
			AlignCols: map[int]lipgloss.Position{3: lipgloss.Right},
			CellTone: func(row, col int, val string) (lipgloss.Style, bool) {
				switch col {
				case 0:
					return p.result.theme.Muted, true
				case 1:
					return p.result.theme.Path, true
				case 2:
					return p.collectionStatusStyle(val), true
				case 3:
					return p.result.theme.Muted, true
				case 4:
					if val != "" && val != "-" {
						if row >= 0 && row < len(items) && items[row].Status == "skipped" {
							return p.result.theme.Muted, true
						}
						return p.result.theme.Error, true
					}
					return p.result.theme.Muted, true
				}
				return lipgloss.Style{}, false
			},
		})
	} else if len(items) > 0 {
		var affected []store.CollectionItem
		for _, item := range items {
			if item.Status != "success" && item.Status != "skipped" {
				affected = append(affected, item)
			}
		}
		if len(affected) > 0 {
			priority := func(status string) int {
				switch status {
				case "failed", "timeout", "cancelled":
					return 0
				case "skipped":
					return 2
				default:
					return 1
				}
			}
			sort.SliceStable(affected, func(i, j int) bool { return priority(affected[i].Status) < priority(affected[j].Status) })
			shown := affected[:min(len(affected), 3)]
			hasIssue := false
			for _, item := range shown {
				if strings.TrimSpace(item.Error) != "" {
					hasIssue = true
					break
				}
			}
			rows := make([][]string, 0, len(shown))
			for _, item := range shown {
				src := item.Source
				if item.Type == "command" {
					src = strings.Join(strings.Fields(item.Source), " ")
				}
				row := []string{displayItemType(item.Type), src, displayStatus(item.Status)}
				if hasIssue {
					reason := strings.TrimSpace(item.Error)
					if reason != "" {
						reason = capitalize(reason)
					}
					row = append(row, reason)
				}
				rows = append(rows, row)
			}
			headers := []string{"Type", "Path / Command", "Status"}
			if hasIssue {
				headers = append(headers, "Issue")
			}
			p.Blank()
			p.Section("Affected Artifacts")
			p.table(tableOptions{
				Headers: headers,
				Rows:    rows,
				Wrap:    p.width() >= 60,
				CellTone: func(row, col int, val string) (lipgloss.Style, bool) {
					switch col {
					case 0:
						return p.result.theme.Muted, true
					case 1:
						return p.result.theme.Path, true
					case 2:
						return p.collectionStatusStyle(val), true
					case 3:
						return p.result.theme.Muted, true
					}
					return lipgloss.Style{}, false
				},
			})
			if remaining := len(affected) - len(shown); remaining > 0 {
				p.Blank()
				p.outcome(outcome{Details: []string{fmt.Sprintf("%s not shown (pass --verbose to list all)", CountLabel(remaining, "more artifact", "more artifacts"))}})
			}
		}
	}
	inspect := !p.verbose && len(items) > 0
	retry := session.Status != "completed" && (session.FailedCount > 0 || itemSummary.Failed > 0 || session.Status == "failed" || session.Status == "cancelled" || session.Status == "paused")
	if (inspect || retry) && !p.Quiet() {
		switch {
		case inspect && retry:
			p.Tip("Inspect or resume this session:",
				fmt.Sprintf("corsac collect show %d --verbose", session.ID),
				fmt.Sprintf("corsac collect resume %d", session.ID),
			)
		case inspect:
			p.Tip(fmt.Sprintf("Inspect this session with \"corsac collect show %d --verbose\"", session.ID))
		case retry:
			p.Tip(fmt.Sprintf("Resume this session with \"corsac collect resume %d\"", session.ID))
		}
	}
	return p.Err()
}

func (p *Terminal) SessionSummary(sessions []store.CollectionSession, filters ...Filter) {
	summary := collection.SummarizeSessions(sessions)
	totalItems, totalSuccess, totalBytes := summary.Totals.Items, summary.Totals.Succeeded, summary.Totals.Bytes
	statusCount := summary.Statuses

	badgeTone := p.result.theme.Success
	badgeSymbol := p.result.symbols.Success
	badgeText := "Collection completed"
	if statusCount["failed"] > 0 || summary.Totals.Failed > 0 || statusCount["partial"] > 0 {
		badgeTone = p.result.theme.Warning
		badgeSymbol = p.result.symbols.Warning
		badgeText = "Collection incomplete"
	}
	if statusCount["cancelled"] == len(sessions) && len(sessions) > 0 {
		badgeTone, badgeSymbol, badgeText = p.result.theme.Warning, p.result.symbols.Warning, "Collection canceled"
	}
	if statusCount["running"] > 0 {
		badgeTone, badgeSymbol, badgeText = p.result.theme.Info, p.result.symbols.Running, "Collection running"
	} else if statusCount["paused"] > 0 {
		badgeTone, badgeSymbol, badgeText = p.result.theme.Muted, p.result.symbols.Pending, "Collection paused"
	}
	if statusCount["failed"] == len(sessions) && len(sessions) > 0 {
		badgeTone = p.result.theme.Error
		badgeSymbol = p.result.symbols.Error
		badgeText = "Collection failed"
	}

	completedStyle := p.result.theme.Muted
	if statusCount["completed"] > 0 {
		completedStyle = p.result.theme.Success
	}
	partialStyle := p.result.theme.Muted
	if statusCount["partial"] > 0 {
		partialStyle = p.result.theme.Warning
	}
	failedStyle := p.result.theme.Muted
	if statusCount["failed"] > 0 {
		failedStyle = p.result.theme.Error
	}
	overview := []field{
		{Label: "Sessions", Value: strconv.Itoa(len(sessions)), Style: p.result.theme.Highlight},
		{Label: "Completed", Value: strconv.Itoa(statusCount["completed"]), Style: completedStyle},
		{Label: "Incomplete", Value: strconv.Itoa(statusCount["partial"]), Style: partialStyle},
		{Label: "Failed", Value: strconv.Itoa(statusCount["failed"]), Style: failedStyle},
	}
	for _, status := range []struct {
		key, label string
	}{
		{"running", "Running"},
		{"paused", "Paused"},
		{"cancelled", "Canceled"},
	} {
		if count := statusCount[status.key]; count > 0 {
			overview = append(overview, field{Label: status.label, Value: strconv.Itoa(count), Style: p.result.theme.Warning})
		}
	}
	outcomeMetrics := []Metric{
		{Value: fmt.Sprintf("%d/%d", totalSuccess, totalItems), Label: "artifacts collected"},
		{Value: files.HumanizeBytes(totalBytes)},
	}
	if summary.Totals.Failed > 0 || p.verbose {
		label := "incomplete artifacts"
		if summary.Totals.Failed == 1 {
			label = "incomplete artifact"
		}
		outcomeMetrics = append(outcomeMetrics, Metric{Value: strconv.FormatInt(summary.Totals.Failed, 10), Label: label})
	}

	p.Section("Collection Summary")
	p.Filters(filters...)
	p.Blank()
	p.outcome(outcome{Symbol: badgeSymbol, Tone: badgeTone, Message: badgeText, Metrics: outcomeMetrics})
	p.Blank()
	p.fields(overview...)

	p.Blank()
	p.Section("Recent Sessions")
	maxRecent := min(len(sessions), 10)
	p.renderCollectionSessionsTable(sessions[:maxRecent])
	if len(sessions) > maxRecent {
		p.outcome(outcome{Details: []string{fmt.Sprintf("Showing %d of %d sessions (use \"corsac collect list --limit 0\" to list all)", maxRecent, len(sessions))}})
	}
	for _, breakdown := range []struct {
		title     string
		counts    map[string]int
		nameStyle lipgloss.Style
	}{
		{"Sessions By Host", summary.Hosts, p.result.theme.Body.Bold(true)},
		{"Sessions By Profile", summary.Profiles, p.result.theme.Info},
	} {
		names := make([]string, 0, len(breakdown.counts))
		maxName := 0
		for name := range breakdown.counts {
			names = append(names, name)
			if w := ansi.StringWidth(sanitize(name)); w > maxName {
				maxName = w
			}
		}
		sort.Strings(names)
		alignCols := !p.ResultInteractive() || p.width() <= 0 || 7+maxName+2+12 <= p.width()
		p.Blank()
		p.Section(breakdown.title)
		p.Blank()
		for i, name := range names {
			cleanName := sanitize(name)
			styledName := p.renderBreakdownLabel(cleanName, breakdown.nameStyle)
			countText := styleCounts(CountLabel(breakdown.counts[name], "session", "sessions"), p.result.theme.Muted, p.result.theme.Highlight, p.result.color)
			sep := p.dotSep()
			if alignCols {
				sep = strings.Repeat(" ", max(0, maxName-ansi.StringWidth(cleanName))+2)
			}
			p.detailBranch(styledName+sep+countText, i == len(names)-1)
		}
	}
	p.Tip("Inspect a session with \"corsac collect show <id>\"")
}

func (p *Terminal) renderBreakdownLabel(clean string, fallback lipgloss.Style) string {
	if addr, rest, ok := strings.Cut(clean, " (scope: "); ok && strings.HasSuffix(rest, ")") {
		scope := strings.TrimSuffix(rest, ")")
		return p.result.theme.Body.Bold(true).Render(addr) +
			p.result.theme.Muted.Render(" (scope: ") +
			p.scopeStyle(scope).Render(scope) +
			p.result.theme.Muted.Render(")")
	}
	return fallback.Render(clean)
}

func (p *Terminal) SessionsLimit(shown, total int, machine bool) {
	if shown >= total {
		return
	}
	notice := SessionsLimitNotice(shown, total)
	if machine {
		p.writeStatus(p.status.theme.Muted.Render(notice) + "\n")
	} else {
		p.partial(notice)
	}
}

func SessionsLimitNotice(shown, total int) string {
	return fmt.Sprintf("Showing %d of %d matching sessions (use --limit 0 for all)", shown, total)
}

func (p *Terminal) renderCollectionSessionsTable(sessions []store.CollectionSession) {
	rows := make([][]string, 0, len(sessions))
	for _, session := range sessions {
		started, _, _ := formatTimestamp(session.StartedAt)
		if started == "" {
			started = "not set"
		}
		profile := session.Profile
		if profile == "" {
			profile = "default"
		}
		rows = append(rows, []string{
			strconv.FormatInt(session.ID, 10),
			session.Address,
			session.User,
			target.NormalizeScopeID(session.ProxyScope),
			profile,
			displayStatus(session.Status),
			fmt.Sprintf("%d/%d", session.SuccessCount, session.TotalItems),
			files.HumanizeBytes(session.TotalBytes),
			started,
		})
	}
	p.table(tableOptions{
		Headers:   []string{"ID", "Host", "User", "Scope", "Profile", "Status", "Artifacts", "Size", "Started"},
		Rows:      rows,
		AlignCols: map[int]lipgloss.Position{6: lipgloss.Right, 7: lipgloss.Right},
		CellTone: func(row, col int, val string) (lipgloss.Style, bool) {
			switch col {
			case 0:
				return p.result.theme.Muted, true
			case 1:
				return p.result.theme.Body.Bold(true), true
			case 2:
				if strings.EqualFold(val, "root") {
					return p.result.theme.BadgeRoot, true
				}
			case 3:
				return p.scopeStyle(val), true
			case 4:
				return p.result.theme.Info, true
			case 5:
				return p.collectionStatusStyle(val), true
			case 6:
				if row >= 0 && row < len(sessions) {
					return p.collectionRatioStyle(sessions[row].SuccessCount, sessions[row].TotalItems), true
				}
			case 7, 8:
				return p.result.theme.Muted, true
			}
			return lipgloss.Style{}, false
		},
	})
}

func (p *Terminal) Sessions(sessions []store.CollectionSession, total int, stored bool, filters ...Filter) error {
	if len(sessions) == 0 {
		p.Section("Collection Sessions")
		filtered := p.Filters(filters...)
		return p.SessionsEmpty(filtered && stored)
	}
	if len(sessions) < total {
		p.section("Collection Sessions", fmt.Sprintf("%d of %d", len(sessions), total))
	} else {
		p.sectionCount("Collection Sessions", total)
	}
	p.Filters(filters...)
	p.renderCollectionSessionsTable(sessions)
	if len(sessions) < total {
		p.SessionsLimit(len(sessions), total, false)
	}
	p.Tip("Inspect a session with \"corsac collect show <id>\"")
	return p.Err()
}

func (p *Terminal) SessionsEmpty(stored bool) error {
	message := "No collection sessions stored"
	guidance := `Collect from accessible hosts with "corsac collect"`
	if stored {
		message = "No collection sessions match these filters"
		guidance = "Adjust --host or --proxy-scope to find other sessions"
	}
	p.Blank()
	p.notice(p.result.symbols.Pending, message, p.result.theme.Muted)
	p.Tip(guidance)
	return p.Err()
}
