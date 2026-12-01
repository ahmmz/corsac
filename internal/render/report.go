package render

import (
	"fmt"
	"strconv"
	"strings"

	"charm.land/lipgloss/v2"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/report"
)

func (p *Terminal) Access(access []credential.Access, scope string, includeSecrets, stored bool, rpt *report.Report) error {
	if len(access) == 0 {
		p.Section("Valid Access")
		filtered := p.Filters(Filter{Label: "proxy-scope", Value: scope})
		message := "No saved logins found"
		if filtered && stored {
			message = "No successful logins match these filters"
		}
		p.Blank()
		p.notice(p.result.symbols.Pending, message, p.result.theme.Muted)
		if message == "No saved logins found" {
			p.Tip("Test credentials against discovered hosts with \"corsac spray\"")
		} else {
			p.Tip("Adjust --proxy-scope or run \"corsac report\" to review all saved access")
		}
		return p.Err()
	}

	rows := make([][]string, 0, len(access))
	compactRows := make([][]string, 0, len(access))
	type hostIdentity struct{ scope, address string }
	hosts := make(map[hostIdentity]struct{}, len(access))
	scopes := make(map[string]struct{}, len(access))
	for _, b := range access {
		hosts[hostIdentity{accessScope(b), accessAddress(b)}] = struct{}{}
		scopes[accessScope(b)] = struct{}{}
		addr := accessAddress(b)
		hostStr := addr
		if b.Record.Hostname != "" {
			hostStr = fmt.Sprintf("%s (%s)", addr, b.Record.Hostname)
		}
		row := []string{hostStr, b.User, accessCapabilityLabel(b.Result), accessPrivilegeLabel(b), displayCredentialType(b.CredType), accessScope(b)}
		compactRow := []string{addr, b.User, accessCapabilityLabel(b.Result), accessPrivilegeLabel(b), displayCredentialType(b.CredType), accessScope(b)}
		if p.verbose || includeSecrets {
			secret := displayAccessSecret(b, includeSecrets)
			row = append(row, secret)
			compactRow = append(compactRow, secret)
		}
		if p.verbose {
			row = append(row, b.LastTested, b.Record.Version)
			compactRow = append(compactRow, b.LastTested, b.Record.Version)
		}
		rows = append(rows, row)
		compactRows = append(compactRows, compactRow)
	}
	hostMeta := CountLabel(len(hosts), "host", "hosts")
	if rpt != nil && rpt.DiscoveredHostCount > 0 {
		hostMeta = fmt.Sprintf("%d/%s",
			rpt.DiscoveredHostsWithValidCredentialsCount(),
			CountLabel(rpt.DiscoveredHostCount, "host", "hosts"))
	}
	sectionMeta := []string{
		CountLabel(len(access), "login", "logins"),
		hostMeta,
	}
	if len(scopes) > 1 {
		sectionMeta = append(sectionMeta, CountLabel(len(scopes), "scope", "scopes"))
	}
	p.section("Valid Access", sectionMeta...)
	p.Filters(Filter{Label: "proxy-scope", Value: scope})

	headers := []string{"Host", "User", "Access", "Privilege", "Type", "Scope"}
	if p.verbose || includeSecrets {
		headers = append(headers, "Credential")
	}
	if p.verbose {
		headers = append(headers, "Last Tested", "Banner")
	}
	if p.ResultInteractive() && !p.verbose && !includeSecrets && !tableFitsWidth(tableOptions{Headers: headers, Rows: rows}, p.width()) && tableFitsWidth(tableOptions{Headers: headers, Rows: compactRows}, p.width()) {
		rows = compactRows
	}
	if p.ResultInteractive() && (p.verbose || includeSecrets || !tableFitsWidth(tableOptions{Headers: headers, Rows: rows}, p.width())) {
		var groups [][]credential.Access
		groupIdx := make(map[hostIdentity]int, len(hosts))
		for _, b := range access {
			key := hostIdentity{accessScope(b), accessAddress(b)}
			if idx, ok := groupIdx[key]; ok {
				groups[idx] = append(groups[idx], b)
			} else {
				groupIdx[key] = len(groups)
				groups = append(groups, []credential.Access{b})
			}
		}
		for index, group := range groups {
			p.Blank()
			p.accessHostRecord(index+1, group, p.verbose || includeSecrets, includeSecrets)
		}
		p.Tip("Open a shell with \"corsac shell\" or collect with \"corsac collect\"")
		return p.Err()
	}
	p.table(tableOptions{
		Headers: headers,
		Rows:    rows,
		CellFormat: func(row, col int, val string) (string, bool) {
			if col == 3 {
				if badge := privilegeBadge(p.result.theme, val); badge != "" {
					return badge, true
				}
			}
			return "", false
		},
		CellTone: func(row, col int, val string) (lipgloss.Style, bool) {
			switch col {
			case 0:
				return p.result.theme.Body.Bold(true), true
			case 1:
				if strings.EqualFold(val, "root") {
					return p.result.theme.BadgeRoot, true
				}
			case 2:
				return p.accessCapabilityStyle(val)
			case 3:
				return p.accessPrivilegeStyle(val)
			case 4:
				if val == "SSH Key" {
					return p.result.theme.Info, true
				}
				return p.result.theme.Muted, true
			case 5:
				return p.scopeStyle(val), true
			case 6:
				if row >= 0 && row < len(access) && access[row].CredType == "key" && val != "[REDACTED]" {
					return p.result.theme.Path, true
				}
				if !includeSecrets || val == "[REDACTED]" {
					return p.result.theme.Muted, true
				}
			case 7, 8:
				return p.result.theme.Muted, true
			}
			return lipgloss.Style{}, false
		},
	})
	p.Tip("Open a shell with \"corsac shell\" or collect with \"corsac collect\"")

	return p.Err()
}

func accessAddress(access credential.Access) string {
	if access.Address != "" {
		return access.Address
	}
	return access.Record.Address
}

func accessScope(access credential.Access) string {
	if access.ProxyScope != "" {
		return access.ProxyScope
	}
	return access.Record.ProxyScope
}

func (p *Terminal) formatAccessIdentityLine(access credential.Access) string {
	dotSep := p.dotSep()
	userStyle := p.userStyle(access.User, p.result.theme.Body.Bold(true))
	if access.IsRoot {
		userStyle = p.result.theme.BadgeRoot
	}
	res := access.Result
	if res == "" && (access.IsRoot || access.HasSudo || access.SudoNoPass) {
		res = "exec"
	}
	capability := accessCapabilityLabel(res)
	if style, ok := p.accessCapabilityStyle(capability); ok {
		capability = style.Render(capability)
	}

	privilege := accessPrivilegeLabel(access)
	if badge := privilegeBadge(p.result.theme, privilege); badge != "" {
		privilege = badge
	} else if style, ok := p.accessPrivilegeStyle(privilege); ok {
		privilege = style.Render(privilege)
	}

	var parts []string
	narrow := p.ResultInteractive() && p.width() > 0 && p.width() < 60
	if access.User != "" {
		parts = append(parts, p.result.theme.Muted.Render("User: ")+userStyle.Render(sanitize(access.User)))
	}
	if narrow {
		parts = append(parts, p.result.theme.Muted.Render("Access: ")+capability)
	} else {
		parts = append(parts, capability)
	}
	if kind := displayCredentialType(access.CredType); kind != "" {
		kindStyle := p.result.theme.Muted
		if kind == "SSH Key" {
			kindStyle = p.result.theme.Info
		}
		renderedKind := kindStyle.Render(sanitize(kind))
		if narrow {
			renderedKind = p.result.theme.Muted.Render("Type: ") + renderedKind
		}
		parts = append(parts, renderedKind)
	}
	if narrow {
		parts = append(parts, p.result.theme.Muted.Render("Privilege: ")+privilege)
	} else {
		parts = append(parts, privilege)
	}
	return strings.Join(parts, dotSep)
}

func (p *Terminal) accessRecord(number int, access credential.Access, showSecret, includeSecrets bool) {
	p.accessHostRecord(number, []credential.Access{access}, showSecret, includeSecrets)
}

func (p *Terminal) accessHostRecord(number int, group []credential.Access, showSecret, includeSecrets bool) {
	if len(group) == 0 {
		return
	}
	first := group[0]
	targetStyle := p.result.theme.Title
	for _, access := range group {
		if access.IsRoot {
			targetStyle = p.result.theme.BadgeRoot
			break
		}
	}
	dotSep := p.dotSep()
	scope := accessScope(first)
	if scope == "" {
		scope = "local"
	}
	hasHostContext := first.Hostname != "" || first.OSRelease != ""
	prefix := "  " + targetStyle.Render(p.result.symbols.Target+" ")
	header := p.result.theme.Title.Render("Target ") + p.result.theme.Highlight.Render("#"+strconv.Itoa(number)) +
		dotSep + p.result.theme.Body.Bold(true).Render(sanitize(accessAddress(first)))
	if hasHostContext {
		header += dotSep + p.result.theme.Muted.Render("Scope: ") + p.scopeStyle(scope).Render(sanitize(scope))
	}
	p.writeResult(wrappedLine(header, prefix, p.width()))

	var branches []string
	for _, access := range group {
		identity := p.formatAccessIdentityLine(access)
		if showSecret {
			val := displayAccessSecret(access, includeSecrets)
			label := "Secret: "
			secretStyle := p.result.theme.Muted
			if includeSecrets && val != "[REDACTED]" {
				secretStyle = p.result.theme.Body
			}
			if access.CredType == "key" {
				label = "Key: "
				if val != "[REDACTED]" {
					secretStyle = p.result.theme.Path
				}
			}
			identity += dotSep + p.result.theme.Muted.Render(label) + secretStyle.Render(sanitize(val))
		}
		branches = append(branches, identity)
	}

	var contextParts []string
	if !hasHostContext {
		contextParts = append(contextParts, p.result.theme.Muted.Render("Scope: ")+p.scopeStyle(scope).Render(sanitize(scope)))
	}
	if first.Hostname != "" {
		contextParts = append(contextParts, p.result.theme.Muted.Render("Hostname: ")+p.result.theme.Info.Render(sanitize(first.Hostname)))
	}
	if first.OSRelease != "" {
		contextParts = append(contextParts, p.result.theme.Muted.Render("OS: ")+p.result.theme.Body.Render(sanitize(first.OSRelease)))
	}
	branches = append(branches, strings.Join(contextParts, dotSep))

	if p.verbose {
		var metaParts []string
		if first.Version != "" {
			metaParts = append(metaParts, p.result.theme.Muted.Render("Banner: ")+p.result.theme.Path.Render(sanitize(first.Version)))
		}
		if first.LastTested != "" {
			metaParts = append(metaParts, p.result.theme.Muted.Render("Last Tested: ")+p.result.theme.Body.Render(sanitize(first.LastTested)))
		}
		if len(metaParts) > 0 {
			branches = append(branches, strings.Join(metaParts, dotSep))
		}
		if first.Fingerprint != "" {
			branches = append(branches, renderStyledFingerprint(p.result.theme, first.Fingerprint))
		}
	}

	for i, branch := range branches {
		p.detailBranch(branch, i == len(branches)-1)
	}
}

func (p *Terminal) SharedHostKeysEmpty(scope string, evidence report.HostKeyEvidence) error {
	p.Section("Shared Host Keys")
	p.Filters(Filter{Label: "proxy-scope", Value: scope})
	message := "No shared SSH host keys found"
	switch {
	case evidence.StoredHosts == 0:
		message = "No hosts stored yet"
	case evidence.Hosts == 0:
		message = "No hosts match these filters"
	case evidence.HostsWithKeys == 0:
		message = "No SSH host keys saved"
	}
	var details []string
	if evidence.HostsWithKeys == 1 {
		details = append(details, "Only 1 host has a saved SSH host key")
	} else if evidence.HostsWithKeys > 1 {
		details = append(details, fmt.Sprintf("%d hosts have saved keys with no duplicates in any proxy scope", evidence.HostsWithKeys))
	}
	missing := evidence.Hosts - evidence.HostsWithKeys
	if missing > 0 {
		verb := "have"
		if missing == 1 {
			verb = "has"
		}
		details = append(details, fmt.Sprintf("%s %s no saved SSH host key", CountLabel(missing, "host", "hosts"), verb))
	}
	p.Blank()
	p.notice(p.result.symbols.Key, message, p.result.theme.Muted, details...)
	switch {
	case evidence.StoredHosts == 0:
		p.Tip("Discover SSH hosts with \"corsac discover scan <targets>\"")
	case evidence.Hosts == 0:
		p.Tip("Adjust --proxy-scope or review all scopes with \"corsac report --view host-keys\"")
	case missing > 0:
		p.Tip("Rescan saved hosts with \"corsac discover scan\" (add --proxy for proxied hosts)")
	default:
		p.Tip("Inspect all host keys with \"corsac discover list --by-server\"")
	}
	return p.Err()
}

type ReportJSON struct {
	report.Report
	ValidCredentials []reportCredentialJSON `json:"valid_credentials"`
}

type reportCredentialJSON struct {
	credential.Access
	DisplaySecret string `json:"Secret"`
}

func RedactedReport(rpt report.Report, includeSecrets bool) ReportJSON {
	access := make([]reportCredentialJSON, 0, len(rpt.ValidCredentials))
	for _, cred := range rpt.ValidCredentials {
		access = append(access, reportCredentialJSON{Access: cred, DisplaySecret: reportCredentialSecret(cred, includeSecrets)})
	}
	return ReportJSON{Report: rpt, ValidCredentials: access}
}

func reportCredentialSecret(cred credential.Access, includeSecrets bool) string {
	if includeSecrets {
		return cred.Secret.Reveal()
	}
	if cred.CredType == "key" {
		return "[SSH_KEY]"
	}
	return "[REDACTED]"
}

func displayAccessSecret(cred credential.Access, includeSecrets bool) string {
	raw := cred.Secret.Reveal()
	if cred.CredType == "key" {
		if _, fp := credential.DetectType(raw); fp != "" {
			return fp
		}
	}
	if includeSecrets {
		return raw
	}
	return "[REDACTED]"
}

func accessCapabilityLabel(result string) string {
	switch result {
	case "exec":
		return "Command Execution"
	case "tunnel":
		return "Port Forwarding"
	case "auth":
		return "Login Only"
	default:
		return "Unknown"
	}
}

func accessPrivilegeLabel(access credential.Access) string {
	if !access.IsRoot && !access.HasSudo && !access.SudoNoPass {
		if access.Result != "exec" {
			return "Not Checked"
		}
	}
	return access.PrivilegeLabel()
}

func (p *Terminal) accessCapabilityStyle(label string) (lipgloss.Style, bool) {
	switch label {
	case "Command Execution":
		return p.result.theme.Info, true
	case "Port Forwarding":
		return p.result.theme.Path, true
	case "Login Only", "Unknown":
		return p.result.theme.Muted, true
	default:
		return lipgloss.Style{}, false
	}
}

func (p *Terminal) accessPrivilegeStyle(label string) (lipgloss.Style, bool) {
	style, _, ok := privilegeStyle(p.result.theme, label)
	return style, ok
}
