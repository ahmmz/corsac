package render

import (
	"strconv"
	"strings"

	"charm.land/lipgloss/v2"

	"github.com/ahmmz/corsac/internal/discovery"
	"github.com/ahmmz/corsac/internal/host"
)

func (p *Terminal) HostDeletion(hosts []host.Record) {
	p.sectionCount("Hosts To Delete", len(hosts))
	dotSep := p.dotSep()
	for _, h := range hosts {
		p.Blank()
		scope := h.ProxyScope
		if scope == "" {
			scope = "local"
		}
		header := p.result.theme.Body.Bold(true).Render(sanitize(h.Address)) +
			dotSep + p.result.theme.Muted.Render("Scope: ") + p.scopeStyle(scope).Render(sanitize(scope))
		if p.ResultInteractive() {
			prefix := "  " + p.result.theme.Title.Render(p.result.symbols.Target+" ")
			p.writeResult(wrappedLine(header, prefix, p.width()))
		} else {
			p.writeResult("  " + header + "\n")
		}

		var hostParts []string
		if h.Hostname != "" {
			hostParts = append(hostParts, p.result.theme.Muted.Render("Hostname: ")+p.result.theme.Info.Render(sanitize(h.Hostname)))
		}
		if h.OSRelease != "" {
			hostParts = append(hostParts, p.result.theme.Muted.Render("OS: ")+p.result.theme.Body.Render(sanitize(h.OSRelease)))
		}
		var scanParts []string
		if h.Version != "" {
			scanParts = append(scanParts, p.result.theme.Muted.Render("Banner: ")+p.result.theme.Path.Render(sanitize(h.Version)))
		}
		if h.SeenLast != "" {
			scanParts = append(scanParts, p.result.theme.Muted.Render("Seen: ")+p.result.theme.Body.Render(sanitize(h.SeenLast)))
		}
		var branches []string
		if len(hostParts) > 0 {
			branches = append(branches, strings.Join(hostParts, dotSep))
		}
		if len(scanParts) > 0 {
			branches = append(branches, strings.Join(scanParts, dotSep))
		}
		if h.Fingerprint != "" {
			branches = append(branches, renderStyledFingerprint(p.result.theme, h.Fingerprint))
		}
		for i, branch := range branches {
			p.detailBranch(branch, i == len(branches)-1)
		}
	}
}

func (p *Terminal) HostsByKey(groups []discovery.HostGroup, filters ...Filter) error {
	if len(groups) == 0 {
		p.Empty("No hosts found")
		return p.Err()
	}

	totalHosts := 0
	for _, group := range groups {
		totalHosts += len(group.Hosts)
	}
	dotSep := p.dotSep()
	p.section("Hosts By SSH Key", CountLabel(totalHosts, "host", "hosts"), CountLabel(len(groups), "SSH key", "SSH keys"))
	p.Filters(filters...)
	metadata := func(value string) string {
		if strings.TrimSpace(value) == "" {
			return ""
		}
		return value
	}

	for _, hostGroup := range groups {
		group := hostGroup.Hosts
		p.Blank()

		var keyHeader string
		if hostGroup.Fingerprint == "" {
			keyHeader = p.result.theme.Muted.Render(p.result.symbols.Key + " Fingerprint: Unknown (Not Scanned)")
		} else {
			keyHeader = p.result.theme.Title.Render(p.result.symbols.Key) + " " + renderStyledFingerprint(p.result.theme, hostGroup.Fingerprint)
		}
		if p.ResultInteractive() {
			p.writeResult(wrappedLine(keyHeader, "  ", p.width()))
		} else {
			p.writeResult(keyHeader + "\n")
		}

		hostWord := "hosts"
		if len(group) == 1 {
			hostWord = "host"
		}
		metaLine := p.result.theme.Muted.Render("Scope: ") + p.scopeStyle(hostGroup.Scope).Render(sanitize(hostGroup.Scope)) +
			dotSep + p.result.theme.Highlight.Render(strconv.Itoa(len(group))) + p.result.theme.Muted.Render(" "+hostWord)
		if p.ResultInteractive() {
			p.writeResult(wrappedLine(metaLine, "    ", p.width()))
		} else {
			p.writeResult("  " + metaLine + "\n")
		}

		for i, h := range group {
			version := h.Version
			if version == "" {
				version = "Unknown Version"
			}
			hostname, release := metadata(h.Hostname), metadata(h.OSRelease)
			addrText := p.result.theme.Body.Bold(true).Render(sanitize(h.Address))
			if hostname != "" {
				addrText += " " + p.result.theme.Muted.Render("(") + p.result.theme.Info.Render(sanitize(hostname)) + p.result.theme.Muted.Render(")")
			} else if p.verbose {
				addrText += dotSep + p.result.theme.Muted.Render("Hostname: ") + p.result.theme.Info.Render("unknown")
			}
			parts := []string{addrText}
			if release != "" {
				parts = append(parts, p.result.theme.Body.Render(sanitize(release)))
			} else if p.verbose {
				parts = append(parts, p.result.theme.Muted.Render("OS: ")+p.result.theme.Body.Render("unknown"))
			}
			parts = append(parts, p.result.theme.Path.Render(sanitize(version)))
			if strings.TrimSpace(h.SeenLast) != "" && (p.verbose || (hostname == "" && release == "")) {
				parts = append(parts, p.result.theme.Muted.Render("Seen: ")+p.result.theme.Body.Render(sanitize(h.SeenLast)))
			}
			p.detailBranch(strings.Join(parts, dotSep), i == len(group)-1)
		}
	}
	p.Tip("Review valid logins across hosts with \"corsac report\"")
	return p.Err()
}

func (p *Terminal) HostsEmpty(stored bool) error {
	message := "No discovered hosts stored"
	if stored {
		message = "No hosts match these filters"
	}
	p.Blank()
	p.notice(p.result.symbols.Pending, message, p.result.theme.Muted)
	if stored {
		p.Tip("Adjust the filters or include older hosts with \"corsac discover list --max-age-days 0\"")
	} else {
		p.Tip("Discover hosts with \"corsac discover\" or \"corsac discover scan <targets>\"")
	}
	return p.Err()
}

func (p *Terminal) Hosts(hosts []host.Record, honeypots bool, filters ...Filter) error {
	honeypotCount := 0
	for _, h := range hosts {
		if h.IsHoneypot {
			honeypotCount++
		}
	}

	headers := []string{"Address", "Banner", "Scope"}
	if p.verbose {
		headers = append(headers, "Fingerprint")
	}
	headers = append(headers, "Seen Last")

	rows := make([][]string, 0, len(hosts))
	for _, h := range hosts {
		row := []string{h.Address, h.Version, h.ProxyScope}
		if p.verbose {
			row = append(row, h.Fingerprint)
		}
		row = append(row, h.SeenLast)
		rows = append(rows, row)
	}

	var sectionMeta []string
	if honeypotCount > 0 && !honeypots {
		sectionMeta = append(sectionMeta, CountLabel(honeypotCount, "honeypot", "honeypots"))
	}
	p.sectionCount("Discovered Hosts", len(hosts), sectionMeta...)
	p.Filters(filters...)

	p.table(tableOptions{
		Headers: headers,
		Rows:    rows,
		CellTone: func(row, col int, val string) (lipgloss.Style, bool) {
			switch col {
			case 0:
				if row >= 0 && row < len(hosts) && hosts[row].IsHoneypot {
					return p.result.theme.Warning.Bold(true), true
				}
				return p.result.theme.Body.Bold(true), true
			case 1:
				return p.result.theme.Muted, true
			case 2:
				return p.scopeStyle(val), true
			case 3:
				if p.verbose {
					return p.result.theme.Path, true
				}
				return p.result.theme.Muted, true
			case 4:
				return p.result.theme.Muted, true
			}
			return lipgloss.Style{}, false
		},
	})
	if honeypots {
		p.Tip("Review all discovered hosts with \"corsac discover list\"")
	} else {
		p.Tip("Test stored credentials against discovered hosts with \"corsac spray\"")
	}
	return p.Err()
}

// GroupedHosts is the JSON shape for grouped discovery output.
type GroupedHosts struct {
	Scope       string        `json:"scope"`
	Fingerprint string        `json:"fingerprint"`
	Hosts       []host.Record `json:"hosts"`
}

func (p *Terminal) GroupedHostsJSON(grouped []discovery.HostGroup) error {
	groups := make([]GroupedHosts, 0, len(grouped))
	for _, group := range grouped {
		groups = append(groups, GroupedHosts{Scope: group.Scope, Fingerprint: group.Fingerprint, Hosts: group.Hosts})
	}
	return p.JSON(groups)
}
