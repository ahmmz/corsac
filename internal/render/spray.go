package render

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/spray"
	"github.com/ahmmz/corsac/internal/target"
)

func (p *Terminal) SpraySettings(cfg spray.Options, credentialCount int) {
	if !p.ResultInteractive() {
		return
	}
	p.Section("Spray Settings")
	p.Blank()
	scope := target.NormalizeScopeID(cfg.ProxyScope)
	if len(cfg.CredFilters) > 0 {
		credentialCount = len(cfg.CredFilters)
	}
	delay := cfg.Delay
	if delay <= 0 {
		delay = 100 * time.Millisecond
	}
	authTimeout := cfg.AuthTimeout
	if authTimeout <= 0 {
		authTimeout = 5 * time.Second
	}
	order := "Sequential"
	if cfg.Randomize {
		order = "Random"
	}
	stopPolicy := "Root or sudo"
	switch {
	case cfg.SprayAll:
		stopPolicy = "All credentials"
	case cfg.StopOnFirstSuccess:
		stopPolicy = "First login"
	}
	fields := []field{
		{Label: "Scope", Value: scope, Style: p.scopeStyle(scope)},
		{Label: "Credentials", Value: strconv.Itoa(credentialCount)},
		{Label: "Concurrency", Value: strconv.Itoa(cfg.Concurrency)},
		{Label: "Delay", Value: formatDuration(delay), Style: p.result.theme.Info},
		{Label: "Auth Timeout", Value: formatDuration(authTimeout), Style: p.result.theme.Info},
		{Label: "Host Order", Value: order},
		{Label: "Stop Policy", Value: stopPolicy},
	}
	if cfg.MaxRate > 0 {
		fields = append(fields, field{Label: "Rate Limit", Value: fmt.Sprintf("%d/s", cfg.MaxRate), Style: p.result.theme.Warning})
	}
	if cfg.SprayHoneypots {
		fields = append(fields, field{Label: "Honeypots", Value: "Included", Style: p.result.theme.Warning})
	}
	if len(cfg.Include) > 0 {
		fields = append(fields, field{Label: "Targets", Value: strings.Join(cfg.Include, ", "), Style: p.result.theme.Path})
	}
	if len(cfg.Exclude) > 0 {
		fields = append(fields, field{Label: "Exclude", Value: strings.Join(cfg.Exclude, ", "), Style: p.result.theme.Muted})
	}
	if cfg.UserFilter != "" {
		userStyle := p.result.theme.Info
		if strings.EqualFold(cfg.UserFilter, "root") {
			userStyle = p.result.theme.Warning
		}
		fields = append(fields, field{Label: "User", Value: cfg.UserFilter, Style: userStyle})
	}
	if cfg.KeyFilter != "" {
		fields = append(fields, field{Label: "Key", Value: cfg.KeyFilter, Style: p.result.theme.Path})
	}
	if cfg.SourceFilter != "" {
		fields = append(fields, field{Label: "Source", Value: cfg.SourceFilter, Style: p.result.theme.Muted})
	}
	p.fields(fields...)
	p.Blank()
}

func (p *Terminal) SpraySummary(summary spray.Summary, runErr error) {
	if runErr != nil {
		o := outcome{Symbol: p.result.symbols.Error, Tone: p.result.theme.Error, Message: "Credential test failed"}
		switch {
		case errors.Is(runErr, context.Canceled):
			o.Symbol, o.Tone, o.Message = p.result.symbols.Warning, p.result.theme.Warning, "Credential test canceled"
		case errors.Is(runErr, context.DeadlineExceeded):
			o.Symbol, o.Tone, o.Message = p.result.symbols.Warning, p.result.theme.Warning, "Credential test timed out"
		}
		if summary.DurationMs > 0 {
			o.Message += " after " + formatDuration(time.Duration(summary.DurationMs)*time.Millisecond)
		}
		o.Details = []string{runErr.Error()}
		p.outcome(o)
		p.Tip("Review saved access with \"corsac report\"")
		return
	}
	headline := CountLabel(summary.Accepted, "successful login", "successful logins") +
		" across " + CountLabel(summary.AcceptedHosts, "host", "hosts")
	symbol := p.result.symbols.Success
	symStyle := p.result.theme.Success
	if summary.Accepted == 0 {
		symbol = p.result.symbols.Pending
		symStyle = p.result.theme.Muted
		headline = "No successful logins"
	}
	if summary.Errors > 0 || summary.Pending > 0 {
		symbol = p.result.symbols.Warning
		symStyle = p.result.theme.Warning
		headline += " (incomplete)"
	}

	if summary.DurationMs > 0 {
		headline += " in " + formatDuration(time.Duration(summary.DurationMs)*time.Millisecond)
	}

	var metrics []Metric
	if summary.Hosts > 0 {
		metrics = append(metrics, countMetric(summary.Hosts, "host", "hosts"))
	}
	metrics = append(metrics, countMetric(summary.Total, "attempt", "attempts"))
	if summary.Accepted > 0 || p.verbose {
		metrics = append(metrics, countMetric(summary.Accepted, "accepted", "accepted"))
	}
	if summary.Rejected > 0 || p.verbose {
		metrics = append(metrics, countMetric(summary.Rejected, "rejected", "rejected"))
	}

	var details []string
	if summary.Pending > 0 || p.verbose {
		details = append(details, fmt.Sprintf("%s waiting for retry on %s",
			CountLabel(summary.Pending, "attempt", "attempts"), CountLabel(summary.PendingHosts, "host", "hosts")))
	}
	if summary.UnreachableAttempts > 0 || p.verbose {
		details = append(details, fmt.Sprintf("%s unreachable across %s",
			CountLabel(summary.UnreachableHosts, "host", "hosts"), CountLabel(summary.UnreachableAttempts, "attempt", "attempts")))
	}
	if otherErrors := max(summary.Errors-summary.UnreachableAttempts, 0); otherErrors > 0 || p.verbose {
		details = append(details, CountLabel(otherErrors, "other attempt error", "other attempt errors"))
	}

	p.Blank()
	p.outcome(outcome{
		Symbol:  symbol,
		Tone:    symStyle,
		Message: headline,
		Metrics: metrics,
		Details: details,
	})

	if summary.Accepted > 0 {
		p.Tip("Collect from accessible hosts with \"corsac collect\"")
	} else {
		p.Tip("Add more credentials with \"corsac credential import <path>\"")
	}
}

func (p *Terminal) AuthSuccess(access credential.Access) {
	if p.ResultInteractive() && !p.sprayResultsShown {
		p.sprayResultsShown = true
		p.Section("Valid Access")
	}
	p.Blank()
	symbol := p.result.symbols.Target
	symStyle := p.result.theme.Success
	if access.IsRoot || strings.EqualFold(access.User, "root") {
		symStyle = p.result.theme.BadgeRoot
	}

	target := p.result.theme.Body.Bold(true).Render(sanitize(accessAddress(access)))
	if p.ResultInteractive() {
		p.writeResult(wrappedLine(target, "  "+symStyle.Render(symbol+" "), p.width()))
	} else {
		p.writeResult(symStyle.Render(symbol+" ") + target + "\n")
	}

	var meta []string
	if scope := accessScope(access); scope != "" && scope != "local" {
		meta = append(meta, p.result.theme.Muted.Render("Scope: ")+p.result.theme.Info.Render(sanitize(scope)))
	}
	if access.Hostname != "" {
		meta = append(meta, p.result.theme.Muted.Render("Hostname: ")+p.result.theme.Info.Render(sanitize(access.Hostname)))
	}
	if access.OSRelease != "" {
		meta = append(meta, p.result.theme.Muted.Render("OS: ")+p.result.theme.Body.Render(sanitize(access.OSRelease)))
	}
	p.detailBranch(p.formatAccessIdentityLine(access), len(meta) == 0)
	if len(meta) > 0 {
		p.detailBranch(strings.Join(meta, p.dotSep()), true)
	}
}

func (p *Terminal) AttemptError(ae spray.AttemptError) {
	if !p.verbose {
		return
	}
	p.Warning(fmt.Sprintf("%s@%s (%s): %v", ae.User, ae.Address, ae.CredentialType, ae.Error))
}

func (p *Terminal) SprayProgress(progress spray.Progress) {
	if progress.Done {
		p.FinishProgress()
		return
	}
	detail := ""
	if progress.Address != "" {
		detail = "Host: " + progress.Address
	}
	if progress.CooldownRemaining > 0 {
		remainingSec := max(1, int((progress.CooldownRemaining+time.Second-1)/time.Second))
		totalSec := max(remainingSec, int((progress.CooldownTotal+time.Second-1)/time.Second))
		p.Progress(Progress{
			Label:   "SSH Penalty Cooldown",
			Current: max(0, totalSec-remainingSec),
			Total:   totalSec,
			Count:   fmt.Sprintf("%ds remaining", remainingSec),
			Metrics: []Metric{{Label: "Queued", Value: CountLabel(progress.Total, "attempt", "attempts")}},
			Detail:  detail,
		})
		return
	}
	p.Progress(Progress{
		Label:   "Testing Credentials",
		Current: progress.Completed,
		Total:   progress.Total,
		Unit:    "attempts",
		Metrics: []Metric{
			{Label: "Logins", Value: strconv.Itoa(progress.Succeeded)},
			{Label: "Rejected", Value: strconv.Itoa(progress.Failed)},
		},
		Detail: detail,
	})
}
