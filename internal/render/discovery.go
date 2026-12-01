package render

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/ahmmz/corsac/internal/discovery"
	"github.com/ahmmz/corsac/internal/remote"
	"github.com/ahmmz/corsac/internal/target"
)

func discoveryInputs(patterns, saved int) string {
	if patterns == 0 && saved > 0 {
		return CountLabel(saved, "saved target", "saved targets")
	}
	inputs := CountLabel(patterns, "input pattern", "input patterns")
	if saved > 0 {
		inputs += " + " + CountLabel(saved, "saved target", "saved targets")
	}
	return inputs
}

func (p *Terminal) ScanStarting(patterns, saved int) {
	p.Progress(Progress{
		Label:  "Scanning Targets",
		Detail: "Inputs: " + discoveryInputs(patterns, saved),
	})
}

func (p *Terminal) ScanSettings(cfg discovery.Options) {
	if !p.ResultInteractive() {
		return
	}
	portDescription := fmt.Sprint(cfg.Ports)
	if len(cfg.SavedTargets) > 0 {
		if len(cfg.Include) == 0 {
			portDescription = "Saved ports"
		} else {
			portDescription += " for supplied targets (saved ports retained)"
		}
		if cfg.SavedTargetPorts != nil {
			portDescription = fmt.Sprint(cfg.SavedTargetPorts)
		}
	}
	scope := target.NormalizeScopeID(cfg.ProxyScope)
	p.Section("Scan Settings")
	p.Blank()
	p.fields(
		field{Label: "Inputs", Value: discoveryInputs(len(cfg.Include), len(cfg.SavedTargets))},
		field{Label: "Ports", Value: portDescription, Style: p.result.theme.Info},
		field{Label: "Scope", Value: scope, Style: p.scopeStyle(scope)},
		field{Label: "Concurrency", Value: strconv.Itoa(cfg.Concurrency)},
	)
	p.Blank()
}

func (p *Terminal) ScanSummary(summary discovery.Summary, runErr error) {
	if runErr != nil {
		o := outcome{Symbol: p.result.symbols.Error, Tone: p.result.theme.Error, Message: "Discovery failed"}
		switch {
		case errors.Is(runErr, context.Canceled):
			o.Symbol, o.Tone, o.Message = p.result.symbols.Warning, p.result.theme.Warning, "Discovery canceled"
		case errors.Is(runErr, context.DeadlineExceeded):
			o.Symbol, o.Tone, o.Message = p.result.symbols.Warning, p.result.theme.Warning, "Discovery timed out"
		}
		if summary.DurationMs > 0 {
			o.Message += " after " + formatDuration(time.Duration(summary.DurationMs)*time.Millisecond)
		}
		o.Details = []string{runErr.Error()}
		p.outcome(o)
		p.Tip("Review saved hosts with \"corsac discover list\"")
		return
	}
	found := summary.Scans[remote.ScanSSH]
	symbol := p.result.symbols.Success
	symStyle := p.result.theme.Success
	headline := "Found " + CountLabel(found, "SSH service", "SSH services")
	if found == 0 {
		symbol = p.result.symbols.Pending
		symStyle = p.result.theme.Muted
		headline = "No SSH services found"
	}
	if summary.Scans[remote.ScanCancelled] > 0 {
		symbol = p.result.symbols.Warning
		symStyle = p.result.theme.Warning
		headline = "Discovery canceled"
	}
	if summary.DurationMs > 0 {
		connector := " in "
		if summary.Scans[remote.ScanCancelled] > 0 {
			connector = " after "
		}
		headline += connector + formatDuration(time.Duration(summary.DurationMs)*time.Millisecond)
	}

	totalScanned := 0
	for status, count := range summary.Scans {
		if status != remote.ScanCancelled {
			totalScanned += count
		}
	}

	var metrics []Metric
	if summary.Scans[remote.ScanCancelled] > 0 {
		metrics = append(metrics, countMetric(found, "SSH service found", "SSH services found"))
	}
	metrics = append(metrics, countMetric(totalScanned, "scanned", "scanned"))
	for _, item := range []struct {
		count int
		label string
	}{
		{summary.Added, "added"},
		{summary.Updated, "updated"},
		{summary.Unchanged, "already known"},
	} {
		if item.count > 0 || p.verbose {
			metrics = append(metrics, countMetric(item.count, item.label, item.label))
		}
	}
	for _, item := range []struct {
		singular, plural string
		status           remote.ScanStatus
	}{
		{"refused", "refused", remote.ScanRefused},
		{"unreachable", "unreachable", remote.ScanUnreachable},
		{"timed out", "timed out", remote.ScanTimeout},
		{"host-key failure", "host-key failures", remote.ScanHostKeyFailure},
		{"source penalty", "source penalties", remote.ScanSourcePenalty},
		{"network failure", "network failures", remote.ScanNetworkFailure},
		{"other TCP", "other TCP", remote.ScanTCP},
		{"canceled", "canceled", remote.ScanCancelled},
	} {
		if count := summary.Scans[item.status]; count > 0 {
			metrics = append(metrics, countMetric(count, item.singular, item.plural))
		}
	}
	if inScope := summary.KnownBefore + summary.Added; inScope > 0 {
		metrics = append(metrics, countMetric(inScope, "in scope", "in scope"))
	}

	var details []string
	if summary.Honeypots > 0 {
		details = append(details, CountLabel(summary.Honeypots, "possible honeypot", "possible honeypots"))
	}
	if p.verbose {
		technical := CountLabel(summary.KnownBefore, "known host in scope", "known hosts in scope") + " " + p.result.symbols.Dot + " " + CountLabel(summary.Skipped, "non-SSH result skipped", "non-SSH results skipped")
		if summary.DurationMs > 0 && totalScanned > 0 {
			rate := float64(totalScanned) / (float64(summary.DurationMs) / 1000)
			technical += fmt.Sprintf(" %s %.1f targets/s", p.result.symbols.Dot, rate)
		}
		details = append(details, technical)
	}

	p.Blank()
	p.outcome(outcome{
		Symbol:  symbol,
		Tone:    symStyle,
		Message: headline,
		Metrics: metrics,
		Details: details,
	})

	if summary.Scans[remote.ScanCancelled] == 0 {
		if found > 0 {
			p.Tip("Test stored credentials with \"corsac spray\"")
		} else {
			p.Tip("Check the target range, ports (-p), or --proxy settings")
		}
	}
}

func (p *Terminal) ScanProgress(done, found int) {
	p.Progress(Progress{
		Label:   "Scanning Targets",
		Current: done,
		Unit:    "targets",
		Metrics: []Metric{{Label: "SSH Services", Value: strconv.Itoa(found)}},
	})
}

func (p *Terminal) ScanEvent(event discovery.Event) {
	if event.IsHoneypot {
		p.Warning(fmt.Sprintf("Possible honeypot: %s (%s)", event.Address, event.Banner))
		return
	}
	if p.verbose {
		// Status is "added" or "updated", and both mean an SSH service was found.
		statusLabel := fmt.Sprintf("%-7s", displayStatus(event.Status))
		if p.ResultInteractive() && p.result.color {
			statusStyle := p.result.theme.Success
			if strings.EqualFold(event.Status, "updated") {
				statusStyle = p.result.theme.Info
			}
			body := statusStyle.Render(sanitize(statusLabel)) + " " +
				p.result.theme.Path.Render(sanitize(event.Address)) + "  " +
				p.result.theme.Muted.Render(sanitize(event.Banner))
			p.writeResult(wrappedLine(body, "  "+p.result.theme.Muted.Render(p.result.symbols.Bullet+" "), p.width()))
			return
		}
		p.detail(fmt.Sprintf("%s %s  %s", statusLabel, event.Address, event.Banner))
	}
}
