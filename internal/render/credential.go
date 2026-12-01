package render

import (
	"fmt"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"charm.land/lipgloss/v2"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/importer"
)

func (p *Terminal) credentialImportOutcome(result importer.Result, problemCount int) {
	o := outcome{Symbol: p.result.symbols.Success, Tone: p.result.theme.Success}
	added, updated := result.Added.Total(), result.Updated.Total()
	switch {
	case problemCount > 0:
		o.Symbol, o.Tone = p.result.symbols.Warning, p.result.theme.Warning
		o.Message = "Credential import incomplete"
	case added > 0 && updated == 0:
		o.Message = "Added " + describeCredentialTypeCounts(result.Added)
	case updated > 0 && added == 0:
		o.Message = "Updated " + describeCredentialTypeCounts(result.Updated)
	case added+updated > 0:
		o.Message = "Imported " + CountLabel(added+updated, "credential", "credentials")
	default:
		o.Symbol, o.Tone = p.result.symbols.Pending, p.result.theme.Muted
		o.Message = "No credentials changed"
	}
	if result.User != "" {
		o.Message += " for " + result.User
	}
	for _, item := range []struct {
		counts importer.TypeCounts
		label  string
	}{
		{result.Added, "added"},
		{result.Updated, "updated"},
		{result.Unchanged, "unchanged"},
	} {
		inHeadline := problemCount == 0 && ((item.label == "added" && added > 0 && updated == 0) ||
			(item.label == "updated" && updated > 0 && added == 0))
		if p.verbose || (item.counts.Total() > 0 && !inHeadline) {
			o.Metrics = append(o.Metrics, Metric{Value: describeCredentialTypeCounts(item.counts), Label: item.label})
		}
	}
	for _, item := range []struct {
		count int
		label string
	}{
		{len(result.Rejected), "rejected"},
		{len(result.Failed), "failed"},
	} {
		if item.count > 0 || p.verbose {
			o.Metrics = append(o.Metrics, Metric{Value: strconv.Itoa(item.count), Label: item.label})
		}
	}
	if p.verbose {
		o.Details = append(o.Details, "Source: "+describeSources(result.Sources))
	}
	p.outcome(o)
}

func describeCredentialTypeCounts(c importer.TypeCounts) string {
	parts := make([]string, 0, 2)
	if c.SSHKeys > 0 {
		parts = append(parts, CountLabel(c.SSHKeys, "SSH key", "SSH keys"))
	}
	if c.Passwords > 0 {
		parts = append(parts, CountLabel(c.Passwords, "password", "passwords"))
	}
	if len(parts) == 0 {
		return "0"
	}
	return strings.Join(parts, ", ")
}

func (p *Terminal) describeCredentialImportItem(item importer.Item) string {
	kind := "Credential"
	switch item.Kind {
	case importer.KindSSHKey:
		kind = "SSH Key"
	case importer.KindPassword:
		kind = "Password"
	}
	status := capitalize(sanitize(item.Status))
	statusStyle := p.result.theme.Success
	switch strings.ToLower(item.Status) {
	case "unchanged":
		statusStyle = p.result.theme.Muted
	case "updated":
		statusStyle = p.result.theme.Info
	}
	kindStyle := p.result.theme.Muted
	if item.Kind == importer.KindSSHKey {
		kindStyle = p.result.theme.Info
	}
	parts := []string{
		statusStyle.Render(status),
		p.result.theme.Muted.Render("Type: ") + kindStyle.Render(kind),
		p.result.theme.Muted.Render("File: ") + p.result.theme.Path.Render(sanitize(item.Path)),
	}
	if item.User != "" {
		parts = append(parts, p.result.theme.Muted.Render("User: ")+p.userStyle(item.User, p.result.theme.Body.Bold(true)).Render(sanitize(item.User)))
	}
	if item.Fingerprint != "" {
		parts = append(parts, renderStyledFingerprint(p.result.theme, item.Fingerprint))
	}
	return strings.Join(parts, p.dotSep())
}

func describeSources(sources []string) string {
	if len(sources) == 1 {
		return sources[0]
	}
	return CountLabel(len(sources), "source", "sources")
}

func displayCredentialType(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "key", "ssh_key", "ssh key":
		return "SSH Key"
	case "password":
		return "Password"
	default:
		return capitalize(kind)
	}
}

func (p *Terminal) CredentialInspection(inspected []importer.Match, issues []importer.Issue, includeSecrets bool) error {
	if len(inspected) == 0 && len(issues) == 0 {
		p.Section("Credential Inspection")
	} else {
		meta := []string{CountLabel(len(inspected), "found", "found")}
		if len(issues) > 0 {
			meta = append(meta, CountLabel(len(issues), "issue", "issues"))
		}
		p.section("Credential Inspection", meta...)
	}
	p.Blank()
	var shownSourceDir string
	if len(inspected) > 1 && !p.verbose {
		commonDir := filepath.Dir(inspected[0].Path)
		for _, match := range inspected[1:] {
			if filepath.Dir(match.Path) != commonDir {
				commonDir = ""
				break
			}
		}
		if commonDir != "" {
			shownSourceDir = commonDir
			p.fields(field{Label: "Source", Value: commonDir, Style: p.result.theme.Path})
		}
		indent := ""
		if p.ResultInteractive() {
			indent = "  "
		}
		dotSep := p.dotSep()
		for index, match := range inspected {
			if index > 0 || commonDir != "" {
				p.Blank()
			}
			name := match.Path
			if commonDir != "" {
				name = filepath.Base(match.Path)
			}
			if match.KeyDetails != nil {
				keyPrefix := indent
				if p.ResultInteractive() {
					keyPrefix += p.result.theme.Title.Render(p.result.symbols.Key + " ")
				}
				parts := []string{
					p.result.theme.Body.Bold(true).Render(sanitize(name)),
					p.result.theme.Info.Render(sanitize(match.KeyDetails.Type)),
				}
				if match.KeyDetails.SizeBits > 0 {
					parts = append(parts, p.result.theme.Body.Render(fmt.Sprintf("%d bits", match.KeyDetails.SizeBits)))
				}
				if match.KeyDetails.Encrypted {
					parts = append(parts, p.result.theme.Warning.Render("Encrypted"))
				}
				header := strings.Join(parts, dotSep)
				if p.ResultInteractive() {
					p.writeResult(wrappedLine(header, keyPrefix, p.width()))
				} else {
					p.writeResult(keyPrefix + header + "\n")
				}
				p.detailBranch(renderStyledFingerprint(p.result.theme, match.KeyDetails.Fingerprint), true)
			} else {
				pwPrefix := indent
				if p.ResultInteractive() {
					pwPrefix += p.result.theme.Warning.Render(p.result.symbols.Lock + " ")
				}
				header := p.result.theme.Body.Bold(true).Render(sanitize(name))
				if p.ResultInteractive() {
					p.writeResult(wrappedLine(header, pwPrefix, p.width()))
				} else {
					p.writeResult(pwPrefix + header + "\n")
				}
				meta := p.result.theme.Muted.Render("User: ") + p.userStyle(match.Credential.User, p.result.theme.Body.Bold(true)).Render(sanitize(match.Credential.User)) +
					dotSep + p.result.theme.Muted.Render("Type: Password")
				p.detailBranch(meta, !includeSecrets)
				if includeSecrets {
					p.detailBranch(p.result.theme.Muted.Render("Secret: ")+p.result.theme.Body.Render(sanitize(match.Credential.Secret.Reveal())), true)
				}
			}
		}
	} else {
		for index, match := range inspected {
			if index > 0 {
				p.Blank()
			}
			if match.KeyDetails != nil {
				if len(inspected) > 1 {
					p.outcome(outcome{Symbol: p.result.symbols.Key, Tone: p.result.theme.Title, Message: filepath.Base(match.Path)})
				}
				encrypted := "No"
				encryptedStyle := p.result.theme.Muted
				if match.KeyDetails.Encrypted {
					encrypted = "Yes"
					encryptedStyle = p.result.theme.Warning
				}
				fields := []field{
					{Label: "Source", Value: match.Path, Style: p.result.theme.Path},
					{Label: "Credential", Value: "SSH Key"},
					{Label: "Encrypted", Value: encrypted, Style: encryptedStyle},
					{Label: "Key Type", Value: match.KeyDetails.Type, Style: p.result.theme.Info},
				}
				if match.KeyDetails.SizeBits > 0 {
					fields = append(fields, field{Label: "Size", Value: fmt.Sprintf("%d bits", match.KeyDetails.SizeBits)})
				}
				fields = append(fields, field{Label: "Fingerprint", Value: match.KeyDetails.Fingerprint, Style: p.result.theme.Path})
				if p.verbose {
					fields = append(fields, field{Label: "Public Key", Value: match.KeyDetails.PublicKey, Style: p.result.theme.Muted})
				}
				p.fields(fields...)
			} else {
				if len(inspected) > 1 {
					p.outcome(outcome{Symbol: p.result.symbols.Lock, Tone: p.result.theme.Warning, Message: filepath.Base(match.Path)})
				}
				password := "[REDACTED]"
				passwordStyle := p.result.theme.Muted
				if includeSecrets {
					password = match.Credential.Secret.Reveal()
					passwordStyle = p.result.theme.Body
				}
				p.fields(
					field{Label: "Source", Value: match.Path, Style: p.result.theme.Path},
					field{Label: "Credential", Value: "Password"},
					field{Label: "User", Value: match.Credential.User},
					field{Label: "Password", Value: password, Style: passwordStyle},
				)
			}
		}
	}
	if len(inspected) == 0 && len(issues) == 0 {
		p.Empty("No credentials found")
	}
	visibleIssues := len(issues)
	if visibleIssues != 0 {
		p.Blank()
	}
	if !p.verbose && visibleIssues > 5 {
		visibleIssues = 5
	}
	issues = p.credentialIssuePaths(issues, shownSourceDir)
	for _, issue := range issues[:visibleIssues] {
		p.Warning(fmt.Sprintf("Skipped %s: %s", issue.Path, issue.Reason))
	}
	if hidden := len(issues) - visibleIssues; hidden > 0 {
		p.Warning(fmt.Sprintf("%s omitted (use --verbose to show all)", CountLabel(hidden, "issue", "issues")))
	}
	if !p.verbose {
		for _, match := range inspected {
			if match.KeyDetails != nil {
				p.Tip("Show full public keys with --verbose or --json")
				break
			}
		}
	}
	if err := p.Err(); err != nil {
		return fmt.Errorf("write credential inspection: %w", err)
	}
	return nil
}

func (p *Terminal) CredentialImport(result importer.Result) error {
	problemCount := len(result.Rejected) + len(result.Failed)
	p.credentialImportOutcome(result, problemCount)

	if p.verbose {
		for index, item := range result.Items {
			p.detailBranch(p.describeCredentialImportItem(item), index == len(result.Items)-1)
		}
	}
	issues := append(append([]importer.Issue(nil), result.Rejected...), result.Failed...)
	visibleIssues := len(issues)
	if !p.verbose && visibleIssues > 3 {
		visibleIssues = 3
	}
	issues = p.credentialIssuePaths(issues, "")
	for _, issue := range issues[:visibleIssues] {
		p.Warning(fmt.Sprintf("%s: %s", issue.Path, issue.Reason))
	}
	if hidden := len(issues) - visibleIssues; hidden > 0 {
		p.Warning(fmt.Sprintf("%s omitted (use --verbose to show all)", CountLabel(hidden, "issue", "issues")))
	}
	if result.Added.Total()+result.Updated.Total() > 0 {
		p.Tip("Test stored credentials against discovered hosts with \"corsac spray\"")
	}
	if err := p.Err(); err != nil {
		return fmt.Errorf("write credential import result: %w", err)
	}
	return nil
}

func (p *Terminal) CredentialDeletion(selected []credential.Entry) {
	p.sectionCount("Credentials To Delete", len(selected))
	dotSep := p.dotSep()
	for _, entry := range selected {
		p.Blank()
		idStr := p.result.theme.Title.Render("Credential ") + p.result.theme.Highlight.Render("#"+strconv.FormatInt(entry.ID, 10))
		header := idStr
		if entry.User != "" {
			header += dotSep + p.result.theme.Muted.Render("User: ") + p.userStyle(entry.User, p.result.theme.Body.Bold(true)).Render(sanitize(entry.User))
		}

		glyph := p.result.theme.Warning.Render(p.result.symbols.Lock + " ")
		if entry.CredType == "key" {
			glyph = p.result.theme.Title.Render(p.result.symbols.Key + " ")
		}
		if p.ResultInteractive() {
			p.writeResult(wrappedLine(header, "  "+glyph, p.width()))
		} else {
			p.writeResult("  " + header + "\n")
		}

		kind := sanitize(displayCredentialType(entry.CredType))
		kindStyle := p.result.theme.Muted
		if entry.CredType == "key" {
			kindStyle = p.result.theme.Info
		}
		metaParts := []string{p.result.theme.Muted.Render("Type: ") + kindStyle.Render(kind)}
		if entry.SourceHost != "" {
			sourceStyle := p.result.theme.Muted
			if entry.SourceHost != "local" && entry.SourceHost != "manual" {
				sourceStyle = p.result.theme.Path
			}
			metaParts = append(metaParts, p.result.theme.Muted.Render("Source: ")+sourceStyle.Render(sanitize(entry.SourceHost)))
		}
		if entry.Notes != "" {
			metaParts = append(metaParts, p.result.theme.Muted.Render("Notes: ")+p.result.theme.Body.Render(sanitize(entry.Notes)))
		}
		hasFP := entry.CredType == "key" && entry.KeyFingerprint != ""
		p.detailBranch(strings.Join(metaParts, dotSep), !hasFP)
		if hasFP {
			p.detailBranch(renderStyledFingerprint(p.result.theme, entry.KeyFingerprint), true)
		}
	}
}

func (p *Terminal) Credentials(creds []credential.Entry, includeSecrets, stored bool, filters ...Filter) error {
	showNotes := p.verbose
	rows := make([][]string, 0, len(creds))
	for _, c := range creds {
		kind := displayCredentialType(c.CredType)
		secret := "[REDACTED]"
		if c.CredType == "key" {
			secret = c.KeyFingerprint
		} else if includeSecrets {
			secret = c.Secret.Reveal()
		}
		row := []string{
			strconv.FormatInt(c.ID, 10),
			c.User,
			kind,
			c.SourceHost,
			secret,
		}
		if showNotes {
			notes := c.Notes
			if notes == "" {
				notes = "-"
			}
			row = append(row, notes)
		}
		rows = append(rows, row)
	}

	if len(rows) > 0 {
		p.sectionCount("Stored Credentials", len(rows))
	} else {
		p.Section("Stored Credentials")
	}
	filtered := p.Filters(filters...)
	if len(rows) == 0 {
		p.Blank()
		message := "No credentials stored"
		if filtered && stored {
			message = "No credentials match these filters"
		}
		p.notice(p.result.symbols.Pending, message, p.result.theme.Muted)
		if message == "No credentials stored" {
			p.Tip("Add or import credentials:",
				"corsac credential add <user> <secret-or-key>",
				"corsac credential import <path>",
			)
		} else {
			p.Tip("Adjust the filters or run \"corsac credential\" to list all credentials")
		}
	} else {
		headers := []string{"ID", "User", "Type", "Source", "Credential"}
		if showNotes {
			headers = append(headers, "Notes")
		}
		p.table(tableOptions{
			Headers: headers,
			Rows:    rows,
			Wrap:    p.width() >= 60,
			CellTone: func(row, col int, val string) (lipgloss.Style, bool) {
				switch col {
				case 0:
					return p.result.theme.Highlight, true
				case 1:
					if strings.EqualFold(val, "root") {
						return p.result.theme.BadgeRoot, true
					}
				case 2:
					if val == "SSH Key" {
						return p.result.theme.Info, true
					}
					return p.result.theme.Muted, true
				case 3:
					if val != "" && val != "local" && val != "manual" {
						return p.result.theme.Path, true
					}
					return p.result.theme.Muted, true
				case 4:
					if row >= 0 && row < len(creds) && creds[row].CredType == "key" {
						return p.result.theme.Path, true
					}
					if !includeSecrets {
						return p.result.theme.Muted, true
					}
				case 5:
					return p.result.theme.Muted, true
				}
				return lipgloss.Style{}, false
			},
		})
		if !includeSecrets {
			p.Tip("Test these credentials with \"corsac spray\" or reveal passwords with --include-secrets")
		} else {
			p.Tip("Test these credentials against discovered hosts with \"corsac spray\"")
		}
	}
	return p.Err()
}

func (p *Terminal) credentialIssuePaths(issues []importer.Issue, shownSourceDir string) []importer.Issue {
	if p.verbose || len(issues) < 2 {
		return issues
	}
	base, _ := issueDirAndBase(issues[0].Path)
	if base == "." {
		return issues
	}
	for _, issue := range issues[1:] {
		dir, _ := issueDirAndBase(issue.Path)
		if dir != base {
			return issues
		}
	}
	if base != shownSourceDir {
		p.Warning("Source Directory: " + base)
	}
	shortened := append([]importer.Issue(nil), issues...)
	for i := range shortened {
		_, shortened[i].Path = issueDirAndBase(shortened[i].Path)
	}
	return shortened
}

func issueDirAndBase(p string) (string, string) {
	if strings.Contains(p, `\`) {
		return filepath.Dir(p), filepath.Base(p)
	}
	return path.Dir(p), path.Base(p)
}

type inspectedCredential struct {
	Path          string                 `json:"path"`
	Kind          importer.Kind          `json:"kind"`
	User          string                 `json:"user"`
	DisplaySecret string                 `json:"secret"`
	Key           *credential.KeyDetails `json:"key,omitempty"`
}

func (p *Terminal) CredentialInspectionJSON(inspected []importer.Match, issues []importer.Issue, includeSecrets bool) error {
	views := make([]inspectedCredential, 0, len(inspected))
	for _, match := range inspected {
		secret := "[REDACTED]"
		if includeSecrets && match.KeyDetails == nil {
			secret = match.Credential.Secret.Reveal()
		}
		views = append(views, inspectedCredential{Path: match.Path, Kind: match.Kind, User: match.Credential.User, DisplaySecret: secret, Key: match.KeyDetails})
	}
	if issues == nil {
		issues = []importer.Issue{}
	}
	return p.JSON(struct {
		Credentials []inspectedCredential `json:"credentials"`
		Issues      []importer.Issue      `json:"issues"`
	}{views, issues})
}

func (p *Terminal) CredentialAdded(entry credential.Entry, status, fingerprint string) error {
	kind := "password"
	if entry.CredType == "key" {
		kind = "SSH key"
	}
	switch status {
	case "added":
		p.Success(fmt.Sprintf("Added %s for %s", kind, entry.User))
	case "updated":
		p.Success(fmt.Sprintf("Updated %s for %s", kind, entry.User))
	case "unchanged":
		p.neutral(fmt.Sprintf("%s for %s is unchanged", capitalize(kind), entry.User))
	}
	if p.verbose && fingerprint != "" {
		p.fields(field{Label: "Fingerprint", Value: fingerprint, Style: p.result.theme.Path})
	}
	return p.Err()
}
