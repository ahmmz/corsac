package render

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/x/ansi"
)

// Progress holds the data for an in-flight status progress line.
type Progress struct {
	Label   string
	Current int
	Total   int
	Count   string
	Unit    string
	Metrics []Metric
	Detail  string
}

// Progress renders an in-flight status progress bar or spinner line on stderr.
func (p *Terminal) Progress(prog Progress) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.status.interactive || p.quiet || p.status.err != nil {
		return
	}
	p.latestProgress = prog
	p.drawProgressLocked()
	if p.progressStop == nil {
		p.progressStop = make(chan struct{})
		p.progressDone = make(chan struct{})
		go p.animateProgress(p.progressStop, p.progressDone)
	}
}

func (p *Terminal) animateProgress(stop, done chan struct{}) {
	defer close(done)
	ticker := time.NewTicker(80 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			p.mu.Lock()
			if p.progressStop != stop {
				p.mu.Unlock()
				return
			}
			p.spinnerIdx++
			if !p.quiet && p.status.err == nil {
				p.drawProgressLocked()
			}
			p.mu.Unlock()
		}
	}
}

func (p *Terminal) clearProgressLocked() {
	if !p.progressActive || !p.status.interactive {
		return
	}
	clear := "\r\033[2K"
	if p.progressLines > 0 {
		clear += strings.Repeat("\033[A\r\033[2K", p.progressLines)
	}
	_, _ = fmt.Fprint(p.StatusWriter(), clear)
	p.progressActive = false
	p.progressLines = 0
}

func (p *Terminal) drawProgressLocked() {
	prog := p.latestProgress
	width := max(1, p.statusWidth()-1)
	dotSep := p.status.theme.Muted.Render(" " + p.status.symbols.Dot + " ")
	dotW := ansi.StringWidth(dotSep)

	prefix := "  "
	if p.status.interactive && width >= 20 && len(p.status.symbols.SpinnerFrames) > 0 {
		frames := p.status.symbols.SpinnerFrames
		prefix += p.status.theme.Title.Render(frames[p.spinnerIdx%len(frames)]) + " "
	}

	count := prog.Count
	if prog.Unit != "" && prog.Total > 0 {
		count = fmt.Sprintf("%d/%d %s", prog.Current, prog.Total, sanitize(prog.Unit))
	} else if prog.Unit != "" && prog.Current > 0 {
		count = fmt.Sprintf("%d %s", prog.Current, sanitize(prog.Unit))
	} else if prog.Total > 0 && count == "" {
		count = fmt.Sprintf("[%d/%d]", prog.Current, prog.Total)
	}

	labelClean := sanitize(prog.Label)
	prefixW := ansi.StringWidth(prefix)

	var tailParts []string
	if count != "" {
		tailParts = append(tailParts, p.status.theme.Highlight.Render(sanitize(count)))
	}
	if prog.Total > 0 && width >= 39 {
		meter := renderMeter(p.status.theme, prog.Current, prog.Total, 10, p.status.theme.Title, p.status.unicode)
		needed := prefixW + ansi.StringWidth(meter)
		if len(tailParts) > 0 {
			needed += ansi.StringWidth(tailParts[0]) + dotW
		}
		if labelClean != "" {
			needed += min(ansi.StringWidth(labelClean), 10) + dotW
		}
		if needed <= width {
			tailParts = append(tailParts, meter)
		}
	}
	tail := strings.Join(tailParts, dotSep)

	var line1Parts []string
	if labelClean != "" {
		availLabel := width - prefixW
		if tail != "" {
			availLabel -= ansi.StringWidth(tail) + dotW
		}
		if availLabel > 0 {
			line1Parts = append(line1Parts, p.status.theme.Body.Bold(true).Render(
				ansi.Truncate(labelClean, availLabel, p.status.symbols.Truncated),
			))
		}
	}
	if tail != "" {
		line1Parts = append(line1Parts, tail)
	}
	line1 := ansi.Truncate(prefix+strings.Join(line1Parts, dotSep), width, p.status.symbols.Truncated)
	line2 := p.formatProgressSubRail(prog, width, dotSep, dotW)

	body := line1
	if line2 != "" {
		body += "\n" + line2
	}
	// Separate live progress from findings above without leaving a blank line once cleared.
	if p.result.interactive && p.hasResult && !p.lastResultBlank {
		body = "\n" + body
	}
	if !p.status.color {
		body = ansi.Strip(body)
	}

	control := "\r\033[K"
	if p.progressActive && p.progressLines > 0 {
		control += strings.Repeat("\033[A\r\033[K", p.progressLines)
	}
	_, p.status.err = fmt.Fprintf(p.StatusWriter(), "%s%s", control, body)
	if p.status.err == nil {
		p.progressActive = true
		p.progressLines = strings.Count(body, "\n")
	}
}

func (p *Terminal) formatProgressSubRail(prog Progress, width int, dotSep string, dotW int) string {
	railPrefix := "    " + p.status.theme.Border.Render(p.status.symbols.Leaf+" ")
	railW := ansi.StringWidth(railPrefix)
	if width <= railW+1 {
		return ""
	}
	line := railPrefix
	hasSegments := false
	appendSegment := func(seg string) bool {
		sep, sepW := "", 0
		if hasSegments {
			sep, sepW = dotSep, dotW
		}
		if ansi.StringWidth(line)+sepW+ansi.StringWidth(seg) > width {
			return false
		}
		line += sep + seg
		hasSegments = true
		return true
	}

	// Stable counters precede changing host/file details so columns do not jitter horizontally.
	for _, metric := range prog.Metrics {
		if metric.Value == "" {
			continue
		}
		val := p.status.theme.Body.Render(sanitize(metric.Value))
		if metric.Label != "" {
			val = p.status.theme.Muted.Render(sanitize(metric.Label)+": ") + val
		}
		appendSegment(val)
	}
	if detail := sanitize(prog.Detail); detail != "" {
		sepW := 0
		if hasSegments {
			sepW = dotW
		}
		if remaining := width - ansi.StringWidth(line) - sepW; remaining > 1 {
			appendSegment(p.renderProgressDetail(detail, remaining))
		}
	}
	if !hasSegments {
		return ""
	}
	return ansi.Truncate(line, width, p.status.symbols.Truncated)
}

func (p *Terminal) renderProgressDetail(detail string, maxWidth int) string {
	if label, value, ok := strings.Cut(detail, ": "); ok && label != "" && !strings.ContainsAny(label, " \t") {
		labelPart := label + ": "
		labelW := ansi.StringWidth(labelPart)
		if maxWidth > labelW+1 {
			return p.status.theme.Muted.Render(labelPart) +
				p.status.theme.Info.Render(ansi.Truncate(value, maxWidth-labelW, p.status.symbols.Truncated))
		}
	}
	return p.status.theme.Info.Render(ansi.Truncate(detail, maxWidth, p.status.symbols.Truncated))
}

// FinishProgress stops any in-flight progress ticker and clears the progress block.
func (p *Terminal) FinishProgress() {
	p.mu.Lock()
	stop, done := p.progressStop, p.progressDone
	p.progressStop, p.progressDone = nil, nil
	if stop != nil {
		close(stop)
	}
	p.mu.Unlock()
	if done != nil {
		<-done
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.quiet {
		p.clearProgressLocked()
	}
}
