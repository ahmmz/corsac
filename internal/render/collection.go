package render

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"syscall"
	"time"

	"charm.land/lipgloss/v2"

	"github.com/ahmmz/corsac/internal/collection"
	"github.com/ahmmz/corsac/internal/config"
	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/files"
	"github.com/ahmmz/corsac/internal/store"
)

func (p *Terminal) CollectionRun(results []*collection.Result, planned int, duration time.Duration, runErr error) error {
	states := map[string]int{}
	fileCount, commands, skipped, size := 0, 0, 0, int64(0)
	for _, result := range results {
		states[collectionOutcomeStatus(result)]++
		fileCount += result.FilesCollected
		commands += result.CommandsRun
		skipped += result.SkippedCount
		size += result.BytesTransferred
	}
	completed := states["completed"]
	incomplete := len(results) - completed
	notStarted := max(planned-len(results), 0)
	ratio := fmt.Sprintf("%d/%s", completed, CountLabel(planned, "host", "hosts"))
	headline := "Collected from " + ratio
	glyph, tone := p.result.symbols.Success, p.result.theme.Success
	switch {
	case errors.Is(runErr, context.Canceled):
		headline = "Collection canceled"
		glyph, tone = p.result.symbols.Warning, p.result.theme.Warning
	case errors.Is(runErr, context.DeadlineExceeded):
		headline = "Collection timed out"
		glyph, tone = p.result.symbols.Warning, p.result.theme.Warning
	case runErr != nil:
		headline = "Collection failed"
		glyph, tone = p.result.symbols.Error, p.result.theme.Error
	case incomplete > 0:
		glyph, tone = p.result.symbols.Warning, p.result.theme.Warning
		if completed == 0 && states["partial"] == 0 {
			glyph, tone = p.result.symbols.Error, p.result.theme.Error
		}
	case len(results) == 0:
		headline = "No hosts collected"
		glyph, tone = p.result.symbols.Info, p.result.theme.Info
	}
	var metrics []Metric
	if runErr != nil {
		metrics = append(metrics, Metric{Value: ratio, Label: "completed"})
	}
	if fileCount > 0 || p.verbose {
		metrics = append(metrics, countMetric(fileCount, "file", "files"))
	}
	if commands > 0 || p.verbose {
		metrics = append(metrics, countMetric(commands, "command", "commands"))
	}
	if size > 0 || p.verbose {
		metrics = append(metrics, Metric{Value: files.HumanizeBytes(size)})
	}
	if skipped > 0 {
		metrics = append(metrics, countMetric(skipped, "skipped artifact", "skipped artifacts"))
	}
	for _, status := range []string{"partial", "failed", "cancelled", "unknown"} {
		if states[status] > 0 {
			label := strings.ToLower(displayStatus(status))
			metrics = append(metrics, Metric{Value: strconv.Itoa(states[status]), Label: label})
		}
	}
	if notStarted > 0 {
		metrics = append(metrics, Metric{Value: strconv.Itoa(notStarted), Label: "not started"})
	}
	if duration > 0 {
		connector := " in "
		if runErr != nil {
			connector = " after "
		}
		headline += connector + formatDuration(duration)
	}
	p.outcome(outcome{Symbol: glyph, Tone: tone, Message: headline, Metrics: metrics})
	if len(results) > 0 {
		rows := make([][]string, 0, len(results))
		for _, result := range results {
			session := "-"
			if result.SessionID > 0 {
				session = strconv.FormatInt(result.SessionID, 10)
			}
			row := []string{result.Host, session, displayStatus(collectionOutcomeStatus(result))}
			if incomplete > 0 {
				row = append(row, p.collectionOutcomeIssue(result))
			}
			rows = append(rows, row)
		}
		headers := []string{"Host", "Session", "Status"}
		if incomplete > 0 {
			headers = append(headers, "Issue")
		}
		p.Blank()
		p.table(tableOptions{
			Headers:   headers,
			Rows:      rows,
			AlignCols: map[int]lipgloss.Position{1: lipgloss.Right},
			CellTone: func(row, col int, val string) (lipgloss.Style, bool) {
				switch col {
				case 0:
					return p.result.theme.Body.Bold(true), true
				case 1:
					return p.result.theme.Muted, true
				case 2:
					return p.collectionStatusStyle(val), true
				case 3:
					if val != "" && val != "-" {
						return p.result.theme.Warning, true
					}
					return p.result.theme.Muted, true
				}
				return lipgloss.Style{}, false
			},
		})
		if len(results) == 1 && results[0].OutputDir != "" {
			p.Blank()
			p.fields(field{Label: "Output", Value: results[0].OutputDir, Style: p.result.theme.Path})
		}
	}
	if incomplete > 0 && !p.Quiet() {
		var cmds []string
		shown, noSession := 0, 0
		for _, result := range results {
			if collectionOutcomeStatus(result) == "completed" {
				continue
			}
			if result.SessionID <= 0 {
				noSession++
				continue
			}
			if shown < 3 {
				cmds = append(cmds,
					fmt.Sprintf("corsac collect show %d --verbose", result.SessionID),
					fmt.Sprintf("corsac collect resume %d", result.SessionID),
				)
				shown++
			}
		}
		if remaining := incomplete - noSession - shown; remaining > 0 {
			p.detail(fmt.Sprintf("%s listed above", CountLabel(remaining, "more incomplete session", "more incomplete sessions")))
		}
		if noSession > 0 {
			p.detail(fmt.Sprintf("No session saved for %s", CountLabel(noSession, "host", "hosts")))
		}
		if len(cmds) > 0 {
			p.Tip("Inspect or resume incomplete sessions:", cmds...)
		} else {
			p.Tip("Retry failed hosts with \"corsac collect --failed\"")
		}
	} else if completed > 0 {
		p.Tip("Inspect a session with \"corsac collect show <id>\"")
	}
	return p.Err()
}

func (p *Terminal) collectionStateAppearance(status string) (string, lipgloss.Style, string) {
	switch status {
	case "completed":
		return p.result.symbols.Success, p.result.theme.Success, "completed"
	case "partial":
		return p.result.symbols.Warning, p.result.theme.Warning, "incomplete"
	case "failed":
		return p.result.symbols.Error, p.result.theme.Error, "failed"
	case "cancelled":
		return p.result.symbols.Warning, p.result.theme.Warning, "canceled"
	case "running":
		return p.result.symbols.Active, p.result.theme.Info, "running"
	case "paused":
		return p.result.symbols.Pending, p.result.theme.Muted, "paused"
	default:
		return p.result.symbols.Warning, p.result.theme.Warning, "outcome unknown"
	}
}

func (p *Terminal) CollectionResult(result *collection.Result, resumed bool) {
	glyph, symStyle, state := p.collectionStateAppearance(collectionOutcomeStatus(result))
	if result.Status == "cancelled" && errors.Is(result.Error, context.DeadlineExceeded) {
		state = "timed out"
	}
	headline := "Collection " + state
	if result.SessionID > 0 {
		headline = fmt.Sprintf("Session %d %s", result.SessionID, state)
		if resumed {
			headline = fmt.Sprintf("Resume %s for session %d", state, result.SessionID)
		}
	}
	if result.Host != "" {
		headline += " on " + result.Host
	}
	if result.Duration > 0 {
		headline += formatStateElapsed(state, result.Duration)
	}
	var metrics []Metric
	fileSingular, filePlural, commandSingular, commandPlural := "file", "files", "command", "commands"
	if resumed {
		fileSingular, filePlural, commandSingular, commandPlural = "new file", "new files", "new command", "new commands"
	}
	if result.FilesCollected > 0 || p.verbose {
		metrics = append(metrics, countMetric(result.FilesCollected, fileSingular, filePlural))
	}
	if result.CommandsRun > 0 || p.verbose {
		metrics = append(metrics, countMetric(result.CommandsRun, commandSingular, commandPlural))
	}
	if result.BytesTransferred > 0 || p.verbose {
		metric := Metric{Value: files.HumanizeBytes(result.BytesTransferred)}
		if resumed {
			metric.Label = "this run"
		}
		metrics = append(metrics, metric)
	}
	if result.FailedCount > 0 || p.verbose {
		metric := countMetric(result.FailedCount, "incomplete artifact", "incomplete artifacts")
		if resumed {
			metric.Label += " in session"
		}
		metrics = append(metrics, metric)
	}
	if result.SkippedCount > 0 || p.verbose {
		metric := countMetric(result.SkippedCount, "skipped artifact", "skipped artifacts")
		if resumed {
			metric.Label += " in session"
		}
		metrics = append(metrics, metric)
	}
	var details []string
	if result.Error != nil {
		issue := p.collectionOutcomeIssue(result)
		if p.verbose || !((state == "canceled" && issue == "Collection canceled") || (state == "timed out" && issue == "Timed out")) {
			details = append(details, issue)
		}
	}

	p.outcome(outcome{
		Symbol:  glyph,
		Tone:    symStyle,
		Message: headline,
		Metrics: metrics,
		Details: details,
	})
	if result.OutputDir != "" {
		if p.ResultInteractive() {
			p.Blank()
		}
		p.fields(field{Label: "Output", Value: result.OutputDir, Style: p.result.theme.Path})
	}
	if !result.Success && result.SessionID > 0 {
		p.Tip(fmt.Sprintf("Show failed artifacts with \"corsac collect show %d --verbose\"", result.SessionID))
	}
}

func (p *Terminal) CollectSettings(access *credential.Access, profile *config.Profile) {
	if p.verbose {
		p.Section("Collection Settings")
		p.Blank()
		p.fields(
			field{Label: "Host", Value: access.Address, Style: p.result.theme.Path},
			field{Label: "User", Value: access.User, Style: p.userStyle(access.User, p.result.theme.Body)},
			field{Label: "Credential", Value: fmt.Sprintf("%s (%s)", displayCredentialType(access.CredType), access.PrivilegeLabel())},
			field{Label: "Profile", Value: profile.Name, Style: p.result.theme.Info},
			field{Label: "Artifacts", Value: fmt.Sprintf("%d files, %d directories, %d commands", len(profile.Files), len(profile.Directories), len(profile.Commands))},
		)
	}
}

func (p *Terminal) CollectBatchSettings(hosts, workers int, profile string, failed, all bool) {
	if p.verbose {
		p.Section("Collection Settings")
		p.Blank()
		p.fields(
			field{Label: "Hosts", Value: strconv.Itoa(hosts)},
			field{Label: "Profile", Value: profile, Style: p.result.theme.Info},
			field{Label: "Concurrency", Value: strconv.Itoa(workers)},
		)
		p.Blank()
	}
}

func (p *Terminal) CollectResumeSettings(session *store.CollectionSession) {
	if p.verbose {
		prevStatus := displayStatus(session.Status)
		p.Section(fmt.Sprintf("Resume Collection Session %d", session.ID))
		p.Blank()
		p.fields(
			field{Label: "Host", Value: session.Address, Style: p.result.theme.Path},
			field{Label: "User", Value: session.User, Style: p.userStyle(session.User, p.result.theme.Body)},
			field{Label: "Profile", Value: session.Profile, Style: p.result.theme.Info},
			field{Label: "Previous Status", Value: prevStatus, Style: p.collectionStatusStyle(prevStatus)},
			field{Label: "Processed", Value: fmt.Sprintf("%d/%d", session.SuccessCount+session.FailedCount, session.TotalItems)},
		)
	}
}

func (p *Terminal) CompletedCollectionSession(session *store.CollectionSession) error {
	p.outcome(outcome{
		Symbol:  p.result.symbols.Success,
		Tone:    p.result.theme.Success,
		Message: fmt.Sprintf("Session %d on %s is already complete", session.ID, session.Address),
		Metrics: []Metric{{Value: fmt.Sprintf("%d/%d", session.SuccessCount, session.TotalItems), Label: "artifacts collected"}},
	})
	return p.Err()
}

func (p *Terminal) CollectionItemProgress(label, profile string, progress collection.Progress) {
	if label == "" {
		label = "Collecting"
	}
	metrics := []Metric{{Label: "Profile", Value: profile}}
	if progress.Host != "" {
		metrics = append(metrics, Metric{Label: "Host", Value: progress.Host})
	}
	detail := ""
	if progress.Item != "" {
		detail = "Artifact: " + progress.Item
	}
	p.Progress(Progress{
		Label:   label,
		Current: progress.Completed,
		Total:   progress.Total,
		Unit:    "artifacts",
		Metrics: metrics,
		Detail:  detail,
	})
}

func (p *Terminal) CollectionBatchProgress(itemsDone, itemsTotal, hostsDone, hostsTotal, incomplete int, host, profile string) {
	metrics := []Metric{
		{Label: "Hosts", Value: fmt.Sprintf("%d/%d", hostsDone, hostsTotal)},
	}
	if incomplete > 0 {
		metrics = append(metrics, Metric{Label: "Incomplete", Value: strconv.Itoa(incomplete)})
	} else if profile != "" {
		metrics = append(metrics, Metric{Label: "Profile", Value: profile})
	}
	detail := ""
	if host != "" {
		detail = "Host: " + host
	}
	current, total, unit := itemsDone, itemsTotal, "artifacts"
	if itemsTotal <= 0 {
		current, total, unit = hostsDone, hostsTotal, "hosts"
	}
	p.Progress(Progress{
		Label:   "Collecting",
		Current: current,
		Total:   total,
		Unit:    unit,
		Metrics: metrics,
		Detail:  detail,
	})
}

func formatStateElapsed(state string, d time.Duration) string {
	switch state {
	case "completed":
		return " in " + formatDuration(d)
	case "failed", "canceled", "timed out", "paused":
		return " after " + formatDuration(d)
	default:
		return " (" + formatDuration(d) + ")"
	}
}

func displayItemType(itemType string) string {
	switch strings.ToLower(strings.TrimSpace(itemType)) {
	case "file":
		return "File"
	case "directory", "dir":
		return "Directory"
	case "command", "cmd":
		return "Command"
	default:
		return capitalize(itemType)
	}
}

func displayStatus(status string) string {
	switch strings.ToLower(status) {
	case "completed":
		return "Completed"
	case "partial":
		return "Incomplete"
	case "failed":
		return "Failed"
	case "cancelled":
		return "Canceled"
	case "running":
		return "Running"
	case "pending":
		return "Pending"
	case "skipped":
		return "Skipped"
	case "success":
		return "Success"
	case "timeout":
		return "Timeout"
	case "paused":
		return "Paused"
	default:
		return capitalize(status)
	}
}

func (p *Terminal) collectionOutcomeIssue(result *collection.Result) string {
	if result.Error != nil {
		message := sanitize(result.Error.Error())
		if !p.verbose {
			lower := strings.ToLower(message)
			switch {
			case collectionOutcomeStatus(result) == "unknown":
				return "Outcome not saved"
			case errors.Is(result.Error, context.Canceled):
				return "Collection canceled"
			case errors.Is(result.Error, syscall.ECONNREFUSED), strings.Contains(lower, "connection refused"), strings.Contains(lower, "actively refused it"):
				return "Connection refused"
			case strings.Contains(lower, "unable to authenticate"), strings.Contains(lower, "authentication failed"):
				return "Authentication failed"
			case errors.Is(result.Error, context.DeadlineExceeded), strings.Contains(lower, "timed out"), strings.Contains(lower, "i/o timeout"):
				return "Timed out"
			case strings.Contains(lower, "no route to host"), strings.Contains(lower, "network is unreachable"):
				return "Host unreachable"
			}
		}
		return message
	}
	if result.FailedCount > 0 {
		return CountLabel(result.FailedCount, "failed artifact", "failed artifacts")
	}
	if collectionOutcomeStatus(result) == "cancelled" {
		return "Collection canceled"
	}
	return "-"
}

func collectionOutcomeStatus(result *collection.Result) string {
	switch result.Status {
	case "completed", "partial", "failed", "cancelled":
		return result.Status
	default:
		return "unknown"
	}
}

func (p *Terminal) collectionStatusStyle(status string) lipgloss.Style {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "success", "completed":
		return p.result.theme.Success
	case "running":
		return p.result.theme.Info
	case "pending", "skipped", "cancelled", "canceled":
		return p.result.theme.Muted
	case "failed":
		return p.result.theme.Error
	case "partial", "incomplete", "paused", "timeout":
		return p.result.theme.Warning
	default:
		return p.result.theme.Body
	}
}

func (p *Terminal) collectionRatioStyle(succeeded, total int) lipgloss.Style {
	switch {
	case total <= 0:
		return p.result.theme.Muted
	case succeeded >= total:
		return p.result.theme.Success
	case succeeded > 0:
		return p.result.theme.Warning
	default:
		return p.result.theme.Error
	}
}
