package render

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ahmmz/corsac/internal/discovery"
)

func (p *Terminal) ReconResults(results []discovery.NetworkTarget) {
	type targetInfo struct {
		Target string
		CIDR   string
	}
	sourceMap := make(map[string][]targetInfo)
	for _, result := range results {
		sourceMap[result.Source] = append(sourceMap[result.Source], targetInfo{
			Target: result.Target,
			CIDR:   result.CIDR,
		})
	}

	sources := make([]string, 0, len(sourceMap))
	for source := range sourceMap {
		sources = append(sources, source)
	}
	sort.Strings(sources)

	for _, source := range sources {
		targets := sourceMap[source]

		headerText := p.result.theme.Body.Bold(true).Render(sanitize(formatSourceHeader(source)))
		countText := p.result.theme.Muted.Render(fmt.Sprintf(" (%s)", CountLabel(len(targets), "target", "targets")))
		prefix := "  "
		if p.ResultInteractive() {
			prefix = "  " + p.result.theme.Title.Render(p.result.symbols.Sparkle2+" ")
		}
		p.Blank()
		if p.ResultInteractive() {
			p.writeResult(wrappedLine(headerText+countText, prefix, p.width()))
		} else {
			p.writeResult(prefix + headerText + countText + "\n")
		}

		for index, info := range targets {
			detail := p.result.theme.Path.Render(sanitize(info.Target))
			if info.CIDR != "" && info.CIDR != info.Target {
				detail += p.result.theme.Muted.Render(fmt.Sprintf(" (CIDR: %s)", sanitize(info.CIDR)))
			}
			p.detailBranch(detail, index == len(targets)-1)
		}
	}
	p.Blank()
}

func formatSourceHeader(source string) string {
	switch {
	case strings.HasPrefix(source, "interface:"):
		iface := strings.TrimPrefix(source, "interface:")
		return fmt.Sprintf("Network Interface: %s", iface)
	case source == "arp-cache":
		return "ARP Cache"
	case source == "default-gateway":
		return "Default Gateway"
	case source == "/etc/hosts":
		return "System Hosts File (/etc/hosts)"
	case source == "/etc/hosts.allow":
		return "TCP Wrappers (/etc/hosts.allow)"
	case source == "iptables-save" || source == "ip6tables-save":
		return fmt.Sprintf("Runtime Firewall Rules (%s)", source)
	case strings.Contains(source, "iptables"):
		return fmt.Sprintf("Firewall Rules (%s)", source)
	case strings.HasSuffix(source, "_history"):
		return fmt.Sprintf("Shell History (%s)", filepath.Base(source))
	case strings.Contains(source, "known_hosts"):
		clean := strings.TrimRight(source, ")")
		return fmt.Sprintf("SSH Known Hosts (%s)", filepath.Base(clean))
	case strings.Contains(source, "authorized_keys"):
		clean := strings.TrimRight(source, ")")
		return fmt.Sprintf("SSH Authorized Keys (%s)", filepath.Base(clean))
	case strings.Contains(source, ".ssh/config"):
		return "SSH Config File"
	case strings.HasPrefix(source, "active-connection:"):
		return "Active Network Connection"
	case strings.HasPrefix(source, "system-log:"):
		return fmt.Sprintf("System Logs (%s)", strings.TrimPrefix(source, "system-log:"))
	default:
		return source
	}
}

func (p *Terminal) ReconSummary(targets, sources int) {
	if p.Quiet() {
		return
	}
	msg := fmt.Sprintf("Found %s across %s",
		CountLabel(targets, "unique target", "unique targets"),
		CountLabel(sources, "source", "sources"))
	prefix := p.result.theme.Success.Render(p.result.symbols.Success + " ")
	body := styleCounts(msg, p.result.theme.Body, p.result.theme.Body.Bold(true), p.result.color)
	if p.ResultInteractive() {
		p.writeResult(wrappedLine(body, "  "+prefix, p.width()))
		return
	}
	p.writeResult(prefix + body + "\n")
}

func (p *Terminal) ReconSaved(path string) {
	if p.ResultInteractive() {
		p.Blank()
	}
	p.fields(field{Label: "Output", Value: path, Style: p.result.theme.Path})
	p.Tip("Probe these targets for SSH:",
		fmt.Sprintf("corsac discover scan --from-file %s", path),
	)
}

func (p *Terminal) TargetExtraction(paths []string) {
	if p.ResultInteractive() && p.verbose {
		p.Section("Target Extraction")
		p.Blank()
		p.fields(field{Label: "Paths", Value: strings.Join(paths, ", "), Style: p.result.theme.Path})
		p.Blank()
	}
}
