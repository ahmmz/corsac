package render

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/files"
	"github.com/ahmmz/corsac/internal/remote"
	"github.com/ahmmz/corsac/internal/transfer"
)

type transferBranch struct {
	label string
	value string
}

func (p *Terminal) renderTransferBranches(branches []transferBranch) {
	maxLabel := 0
	for _, b := range branches {
		if l := len(b.label); l > maxLabel {
			maxLabel = l
		}
	}
	for i, b := range branches {
		pad := strings.Repeat(" ", maxLabel-len(b.label))
		text := p.result.theme.Muted.Render(b.label+": "+pad) + b.value
		p.detailBranch(text, i == len(branches)-1)
	}
}

func (p *Terminal) TransferResult(action string, result *transfer.Result) {
	duration := time.Duration(result.DurationMs) * time.Millisecond
	durationText := formatDuration(duration)
	if result.DurationMs <= 0 {
		durationText = "<1ms"
	}
	headline := action + " 1 file in " + durationText
	p.outcome(outcome{Symbol: p.result.symbols.Success, Tone: p.result.theme.Success, Message: headline})

	dotSep := p.dotSep()
	var branches []transferBranch
	sizeVal := p.result.theme.Body.Render(files.HumanizeBytes(result.SizeBytes))
	var tail []string
	if rate := formatTransferRate(result.SizeBytes, duration); rate != "" {
		tail = append(tail, p.result.theme.Muted.Render("Rate: ")+p.result.theme.Info.Render(rate))
	}
	if result.SourcePath != "" {
		firstVal := p.result.theme.Path.Render(sanitize(result.SourcePath)) +
			dotSep + p.result.theme.Muted.Render("Size: ") + sizeVal
		if len(tail) > 0 {
			firstVal += dotSep + strings.Join(tail, dotSep)
		}
		branches = append(branches, transferBranch{label: "Source", value: firstVal})
	} else {
		firstVal := sizeVal
		if len(tail) > 0 {
			firstVal += dotSep + strings.Join(tail, dotSep)
		}
		branches = append(branches, transferBranch{label: "Size", value: firstVal})
	}

	label := "Destination"
	if action == "Uploaded" {
		label = "Remote"
	}
	branches = append(branches, transferBranch{
		label: label,
		value: p.result.theme.Path.Render(sanitize(result.DestinationPath)),
	})
	if result.HashSHA256 != "" {
		hash := strings.TrimPrefix(sanitize(result.HashSHA256), "SHA256:")
		branches = append(branches, transferBranch{
			label: "SHA256",
			value: p.result.theme.Path.Render(hash),
		})
	}
	p.renderTransferBranches(branches)
	p.transferTip(action)
}

func (p *Terminal) TransferSummary(action string, summary transfer.Summary, duration time.Duration, destination string, incomplete bool) {
	headline := action + " " + CountLabel(summary.Succeeded, "file", "files") + " in " + formatDuration(duration)
	sym := p.result.symbols.Success
	symStyle := p.result.theme.Success

	if summary.Succeeded == 0 {
		headline = "No files " + strings.ToLower(action) + " in " + formatDuration(duration)
		sym = p.result.symbols.Pending
		symStyle = p.result.theme.Muted
	}
	if summary.Unchanged == summary.Skipped && summary.Unchanged > 0 && summary.Succeeded == 0 && summary.Failed == 0 && !incomplete {
		headline = "Files already up to date"
	}
	if summary.Skipped > summary.Unchanged || summary.Failed > 0 || incomplete {
		sym = p.result.symbols.Warning
		symStyle = p.result.theme.Warning
	}

	var lines []string
	if incomplete {
		lines = append(lines, "Transfer incomplete")
	}

	p.outcome(outcome{Symbol: sym, Tone: symStyle, Message: headline, Details: lines, OpenBranch: true})

	dotSep := p.dotSep()
	var firstLabel, firstValue string
	var extraParts []string
	addStat := func(statLabel, styledVal string) {
		if firstLabel == "" {
			firstLabel, firstValue = statLabel, styledVal
			return
		}
		extraParts = append(extraParts, p.result.theme.Muted.Render(statLabel+": ")+styledVal)
	}
	if summary.Succeeded > 0 || summary.TotalSize > 0 || p.verbose {
		addStat("Transferred", p.result.theme.Body.Render(files.HumanizeBytes(summary.TotalSize)))
	}
	if rate := formatTransferRate(summary.TotalSize, duration); rate != "" {
		addStat("Rate", p.result.theme.Info.Render(rate))
	}
	if summary.Unchanged > 0 {
		addStat("Up To Date", p.result.theme.Body.Render(strconv.Itoa(summary.Unchanged)))
	}
	if skipped := summary.Skipped - summary.Unchanged; skipped > 0 || p.verbose {
		addStat("Skipped", p.result.theme.Warning.Render(strconv.Itoa(skipped)))
	}
	if summary.Failed > 0 || p.verbose {
		addStat("Failed", p.result.theme.Error.Render(strconv.Itoa(summary.Failed)))
	}

	label := "Destination"
	if action == "Uploaded" {
		label = "Remote"
	}
	var branches []transferBranch
	if firstLabel != "" {
		if len(extraParts) > 0 {
			firstValue += dotSep + strings.Join(extraParts, dotSep)
		}
		branches = append(branches, transferBranch{label: firstLabel, value: firstValue})
	}
	branches = append(branches, transferBranch{
		label: label,
		value: p.result.theme.Path.Render(sanitize(destination)),
	})
	p.renderTransferBranches(branches)
	if summary.Succeeded > 0 && !incomplete && summary.Failed == 0 {
		p.transferTip(action)
	}
}

func (p *Terminal) transferTip(action string) {
	switch action {
	case "Downloaded":
		p.Tip("Default downloads save under .corsac/collection/ for \"corsac export\"")
	case "Uploaded":
		p.Tip("Stage reusable tools in .corsac/upload/ to upload by filename")
	}
}

// InterruptedDownload counts successful result records. Interrupted archive
// extraction can leave artifacts without returning individual results.
func (p *Terminal) InterruptedDownload(operation transfer.Operation, runErr error) error {
	summary := transfer.Summarize(operation.Results)
	message := "Download incomplete"
	state := "incomplete"
	symbol := p.result.symbols.Warning
	tone := p.result.theme.Warning
	switch {
	case errors.Is(runErr, context.Canceled):
		message, state = "Download canceled", "canceled"
	case errors.Is(runErr, context.DeadlineExceeded):
		message, state = "Download timed out", "timed out"
	default:
		if summary.Succeeded == 0 {
			message, state, symbol, tone = "Download failed", "failed", p.result.symbols.Error, p.result.theme.Error
		}
	}
	if operation.Duration > 0 {
		message += formatStateElapsed(state, operation.Duration)
	}
	metrics := []Metric{
		countMetric(summary.Succeeded, "file saved", "files saved"),
		{Value: files.HumanizeBytes(summary.TotalSize)},
	}
	if summary.Skipped > 0 {
		metrics = append(metrics, Metric{Value: strconv.Itoa(summary.Skipped), Label: "skipped"})
	}
	p.outcome(outcome{Symbol: symbol, Tone: tone, Message: message, Metrics: metrics, OpenBranch: true})
	p.detailBranch(p.result.theme.Muted.Render("Destination: ")+p.result.theme.Path.Render(sanitize(operation.Destination)), true)
	p.DownloadResults(operation.Results)
	return errors.Join(runErr, p.Err())
}

func formatTransferRate(size int64, duration time.Duration) string {
	if size <= 0 || duration <= 0 {
		return ""
	}
	bytesPerSecond := int64(float64(size) / duration.Seconds())
	return files.HumanizeBytes(bytesPerSecond) + "/s"
}

func (p *Terminal) DownloadSettings(target *credential.Access, localPath, remotePath string) {
	p.transferConfiguration(target, remotePath, localPath)
}

func (p *Terminal) UploadSettings(target *credential.Access, localPath, remotePath string) {
	p.transferConfiguration(target, localPath, remotePath)
}

func (p *Terminal) transferConfiguration(target *credential.Access, source, destination string) {
	if p.Quiet() || !p.verbose {
		return
	}
	p.Blank()
	p.Section("Transfer Settings")
	p.Blank()
	fields := []field{
		{Label: "Host", Value: accessAddress(*target), Style: p.result.theme.Path},
		{Label: "User", Value: target.User, Style: p.userStyle(target.User, p.result.theme.Body)},
		{Label: "Source", Value: source, Style: p.result.theme.Path},
		{Label: "Destination", Value: destination, Style: p.result.theme.Path},
	}
	if target.ProxyScope != "" {
		fields = append(fields, field{Label: "Scope", Value: target.ProxyScope, Style: p.scopeStyle(target.ProxyScope)})
	}
	p.fields(fields...)
	p.Blank()
}

func (p *Terminal) TransferProgress(progress transfer.Progress) {
	count := files.HumanizeBytes(progress.CurrentBytes)
	if progress.TotalBytes > 0 {
		count += "/" + files.HumanizeBytes(progress.TotalBytes)
	}
	detail := ""
	if progress.CurrentFile != "" {
		detail = "File: " + progress.CurrentFile
	}
	p.Progress(Progress{
		Label:   "Transferring",
		Current: int(progress.CurrentBytes),
		Total:   int(progress.TotalBytes),
		Count:   count,
		Metrics: []Metric{{Label: "Rate", Value: files.HumanizeBytes(int64(progress.RateMiBps*1024*1024)) + "/s"}},
		Detail:  detail,
	})
}

func (p *Terminal) DownloadResults(results []*transfer.Result) {
	groups := map[string][]string{}
	for _, result := range results {
		if result == nil {
			continue
		}
		if !result.Success && !result.Skipped {
			message := fmt.Sprintf("Could not download %s: %v", result.SourcePath, result.Error)
			if errors.Is(result.Error, context.Canceled) || errors.Is(result.Error, context.DeadlineExceeded) {
				p.Warning(message)
			} else {
				p.Error(message)
			}
		}
		if result.Skipped {
			reason := result.SkipReason
			if reason == "" {
				reason = "unspecified reason"
			}
			groups[reason] = append(groups[reason], result.SourcePath)
		}
	}
	reasons := make([]string, 0, len(groups))
	for reason := range groups {
		reasons = append(reasons, reason)
	}
	sort.Strings(reasons)
	dotSep := p.dotSep()
	for _, reason := range reasons {
		paths := groups[reason]
		reasonStyle := p.result.theme.Warning
		if reason == transfer.SkipUnchanged {
			reasonStyle = p.result.theme.Muted
		}
		header := p.result.theme.Body.Bold(true).Render("Skipped") + dotSep +
			reasonStyle.Render(capitalize(sanitize(reason))) +
			p.result.theme.Muted.Render(fmt.Sprintf(" (%s)", CountLabel(len(paths), "file", "files")))
		if p.ResultInteractive() {
			prefix := "  " + p.result.theme.Muted.Render(p.result.symbols.Skipped+" ")
			p.writeResult(wrappedLine(header, prefix, p.width()))
		} else {
			p.writeResult("  " + header + "\n")
		}
		if p.verbose {
			shown := paths[:min(len(paths), 3)]
			overflow := len(paths) > 3
			for index, path := range shown {
				p.detailBranch(p.result.theme.Path.Render(sanitize(path)), !overflow && index == len(shown)-1)
			}
			if overflow {
				p.detailBranch(p.result.theme.Muted.Render(CountLabel(len(paths)-3, "more file", "more files")), true)
			}
		}
	}
}

func (p *Terminal) DownloadSkipped(result *transfer.Result) {
	o := outcome{Symbol: p.result.symbols.Warning, Tone: p.result.theme.Warning, Message: "Download skipped", Details: []string{result.SkipReason}, OpenBranch: true}
	if result.SkipReason == transfer.SkipUnchanged {
		o.Symbol, o.Tone = p.result.symbols.Skipped, p.result.theme.Muted
		o.Message = "File already up to date"
	}
	p.outcome(o)
	var branches []transferBranch
	if result.SourcePath != "" {
		branches = append(branches, transferBranch{label: "Source", value: p.result.theme.Path.Render(sanitize(result.SourcePath))})
	}
	branches = append(branches, transferBranch{label: "Destination", value: p.result.theme.Path.Render(sanitize(result.DestinationPath))})
	p.renderTransferBranches(branches)
}

func (p *Terminal) DownloadDirectoryDetected() {
	if p.verbose {
		p.neutral("Remote path is a directory, downloading recursively")
	}
}

func (p *Terminal) UploadPrivilegeNotice(access *credential.Access) {
	if !p.Quiet() && remote.ShouldUseSudo(access) {
		p.neutral("SFTP uploads use the connecting user, without sudo")
	}
}
