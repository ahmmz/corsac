package collection

import (
	"strings"

	"github.com/ahmmz/corsac/internal/store"
)

// ItemSummary contains item counts and the derived session status.
// Failed includes unfinished, timed out, cancelled, and unrecognized statuses.
type ItemSummary struct {
	Status    string
	Total     int
	Success   int
	Failed    int
	Skipped   int
	Pending   int
	Running   int
	TimedOut  int
	Cancelled int
	Bytes     int64
}

// SummarizeItems derives counts and status from collection items.
func SummarizeItems(items []store.CollectionItem) ItemSummary {
	summary := ItemSummary{Status: "completed", Total: len(items)}
	for _, item := range items {
		switch item.Status {
		case "success":
			summary.Success++
			summary.Bytes += item.SizeBytes
		case "failed":
			summary.Failed++
		case "timeout":
			summary.Failed++
			summary.TimedOut++
		case "cancelled":
			summary.Failed++
			summary.Cancelled++
		case "skipped":
			summary.Skipped++
		case "pending":
			summary.Failed++
			summary.Pending++
		case "running":
			summary.Failed++
			summary.Running++
		default:
			summary.Failed++
		}
	}

	if summary.Cancelled > 0 {
		summary.Status = "cancelled"
		return summary
	}
	incomplete := summary.Failed
	completed := summary.Success + summary.Skipped
	if incomplete > 0 && completed > 0 {
		summary.Status = "partial"
	} else if incomplete > 0 {
		summary.Status = "failed"
	}
	return summary
}

// IssueLabel classifies an item status and failure detail for summaries.
func IssueLabel(item store.CollectionItem) string {
	if item.Status != "failed" {
		return item.Status
	}
	errorText := strings.ToLower(item.Error)
	switch {
	case strings.Contains(errorText, "wildcard expansion failed"):
		return "Wildcard Expansion Failed"
	case strings.Contains(errorText, "failed to extract tar archive"):
		return "Archive Extraction Failed"
	case strings.Contains(errorText, "sudo tar command failed"):
		return "Directory Transfer Failed with Sudo"
	case strings.Contains(errorText, "failed to stat file with sudo"):
		return "File Unreadable with Sudo"
	case strings.Contains(errorText, "status 127"):
		return "Command Unavailable (Exit 127)"
	case strings.Contains(errorText, "status 1"):
		return "Command Exited with Status 1"
	case item.Error == "":
		return "No Error Detail Saved"
	default:
		return "Other Failure"
	}
}

// Totals contains aggregate counts for collection sessions.
type Totals struct {
	Sessions  int   `json:"sessions"`
	Items     int64 `json:"items"`
	Succeeded int64 `json:"succeeded"`
	Failed    int64 `json:"failed"`
	Bytes     int64 `json:"bytes"`
}

// Summary contains sessions and their aggregate breakdowns.
type Summary struct {
	Sessions []store.CollectionSession `json:"sessions"`
	Totals   Totals                    `json:"totals"`
	Statuses map[string]int            `json:"statuses"`
	Hosts    map[string]int            `json:"hosts"`
	Profiles map[string]int            `json:"profiles"`
}

// SummarizeSessions aggregates sessions without changing stored statuses.
func SummarizeSessions(sessions []store.CollectionSession) Summary {
	if sessions == nil {
		sessions = []store.CollectionSession{}
	}
	summary := Summary{Sessions: sessions, Statuses: map[string]int{}, Hosts: map[string]int{}, Profiles: map[string]int{}}
	summary.Totals.Sessions = len(sessions)
	for _, session := range sessions {
		summary.Totals.Items += int64(session.TotalItems)
		summary.Totals.Succeeded += int64(session.SuccessCount)
		summary.Totals.Failed += int64(session.FailedCount)
		summary.Totals.Bytes += session.TotalBytes
		summary.Statuses[session.Status]++
		summary.Hosts[session.Address+" (scope: "+session.ProxyScope+")"]++
		summary.Profiles[session.Profile]++
	}
	return summary
}
