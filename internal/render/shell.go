package render

import (
	"fmt"
	"strconv"
	"strings"

	"charm.land/lipgloss/v2"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/shell"
)

func (p *Terminal) ShellTargets(targets []credential.Access, scope string) {
	rows := make([][]string, 0, len(targets))
	for index, host := range targets {
		credType := host.CredType
		if p.ResultInteractive() {
			credType = displayCredentialType(host.CredType)
		}
		row := []string{
			strconv.Itoa(index + 1),
			accessAddress(host),
			host.User,
			accessCapabilityLabel(host.Result),
			accessPrivilegeLabel(host),
			credType,
			accessScope(host),
		}
		if p.verbose {
			row = append(row, host.LastTested)
		}
		rows = append(rows, row)
	}
	p.sectionCount("Available Shell Targets", len(targets))
	p.Filters(Filter{Label: "proxy", Value: scope})
	headers := []string{"#", "Address", "User", "Access", "Privilege", "Type", "Scope"}
	if p.verbose {
		headers = append(headers, "Last Tested")
	}
	if p.ResultInteractive() && (p.verbose || !tableFitsWidth(tableOptions{Headers: headers, Rows: rows}, p.width())) {
		for index, target := range targets {
			p.Blank()
			p.accessRecord(index+1, target, false, false)
		}
		return
	}
	p.table(tableOptions{
		Headers: headers,
		Rows:    rows,
		CellFormat: func(row, col int, val string) (string, bool) {
			if col == 4 {
				if badge := privilegeBadge(p.result.theme, val); badge != "" {
					return badge, true
				}
			}
			return "", false
		},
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
				return p.accessCapabilityStyle(val)
			case 4:
				return p.accessPrivilegeStyle(val)
			case 5:
				if val == "SSH Key" || val == "key" {
					return p.result.theme.Info, true
				}
				return p.result.theme.Muted, true
			case 6:
				return p.scopeStyle(val), true
			case 7:
				return p.result.theme.Muted, true
			}
			return lipgloss.Style{}, false
		},
	})
}

func (p *Terminal) ShellTargetsEmpty(scope string, stored bool) {
	p.Section("Available Shell Targets")
	filtered := p.Filters(Filter{Label: "proxy", Value: scope})
	message := "No saved logins found"
	if filtered && stored {
		message = "No shell targets match these filters"
	}
	p.Blank()
	p.notice(p.result.symbols.Pending, message, p.result.theme.Muted)
	if filtered && stored {
		p.Tip("Adjust --proxy or run \"corsac shell --list\" to review all saved access")
	} else {
		p.Tip("Test credentials against discovered hosts with \"corsac spray\"")
	}
}

func (p *Terminal) ShellSettings(target *credential.Access) {
	if p.ResultInteractive() {
		p.Section("Interactive Shell")
		p.Blank()
		scope := accessScope(*target)
		p.fields(
			field{Label: "Host", Value: accessAddress(*target), Style: p.result.theme.Path},
			field{Label: "User", Value: target.User, Style: p.userStyle(target.User, p.result.theme.Body)},
			field{Label: "Scope", Value: scope, Style: p.scopeStyle(scope)},
		)
		p.Blank()
	}
}

func (p *Terminal) ShellConnected(target *credential.Access) {
	connection := fmt.Sprintf("Connected to %s@%s", target.User, accessAddress(*target))
	if scope := accessScope(*target); scope != "local" {
		connection += " via " + scope
	}
	p.Success(connection)
	p.Blank()
}

func (p *Terminal) ShellIssue(issue shell.Issue) {
	switch issue.Kind {
	case shell.IssueTransferUnavailable:
		p.Warning(fmt.Sprintf("File transfer is unavailable: %v", issue.Err))
	case shell.IssueInitFallback:
		if p.verbose {
			p.Warning(fmt.Sprintf("Custom shell initialization failed, using default shell setup: %v", issue.Err))
		}
	}
}

func (p *Terminal) ShellSetup(setup *shell.Setup) {
	if setup.SudoUnavailable {
		p.Warning("Opening a regular shell because sudo requires a password and this login uses an SSH key")
	} else if setup.Config.UseSudo && p.verbose {
		p.Step("Sudo access available, requesting a root shell")
	}
}
