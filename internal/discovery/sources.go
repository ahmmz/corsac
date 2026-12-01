package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ahmmz/corsac/internal/remote"
	"github.com/ahmmz/corsac/internal/target"
)

var (
	logIPv4Pattern              = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	authorizedKeyCommentPattern = regexp.MustCompile(`\s+([a-zA-Z0-9._-]+@)?([a-zA-Z0-9.-]+\.[a-z]{2,}|[a-zA-Z0-9.-]+)$`)
)

func parseHostsFile(ctx context.Context, dialer remote.Dialer, filePath string) ([]NetworkTarget, error) {
	var results []NetworkTarget

	data, err := readFile(ctx, dialer, filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return results, nil
		}
		return results, fmt.Errorf("read hosts file %s: %w", filePath, err)
	}

	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		if idx := strings.Index(line, "#"); idx != -1 {
			line = line[:idx]
		}

		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}

		ip := fields[0]
		hostnames := fields[1:]

		if net.ParseIP(ip) == nil {
			continue
		}
		if target.IsLocalIP(ip) {
			continue
		}

		results = append(results, NetworkTarget{
			Target: ip,
			Source: filePath,
		})

		for _, hostname := range hostnames {
			if !target.IsLocalHostname(hostname) && hostname != "" {
				results = append(results, NetworkTarget{
					Target: hostname,
					Source: filePath,
				})
			}
		}
	}

	return results, nil
}

func parseSSHKnownHosts(ctx context.Context, dialer remote.Dialer, filePath string) ([]NetworkTarget, error) {
	var results []NetworkTarget

	data, err := readFile(ctx, dialer, filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return results, nil
		}
		return results, fmt.Errorf("read SSH known-hosts file %s: %w", filePath, err)
	}

	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}

		// First field holds hostnames or IPs, comma-separated or hashed.
		hostsField := fields[0]

		if strings.HasPrefix(hostsField, "|1|") { // hashed entry
			continue
		}

		hosts := strings.Split(hostsField, ",")
		for _, host := range hosts {
			host = strings.TrimSpace(host)
			if strings.HasPrefix(host, "[") { // strip [hostname]:port
				endBracket := strings.Index(host, "]")
				if endBracket > 0 {
					host = host[1:endBracket]
				}
			}

			if host == "localhost" || host == "127.0.0.1" || host == "::1" {
				continue
			}

			if host != "" {
				results = append(results, NetworkTarget{
					Target: host,
					Source: filePath,
				})
			}
		}
	}

	return results, nil
}

// parseSSHConfig extracts literal Host and HostName entries from an SSH client configuration.
func parseSSHConfig(ctx context.Context, dialer remote.Dialer, filePath string) ([]NetworkTarget, error) {
	var results []NetworkTarget
	data, err := readFile(ctx, dialer, filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return results, nil
		}
		return results, fmt.Errorf("read SSH configuration %s: %w", filePath, err)
	}

	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		keyword := strings.ToLower(fields[0])
		value := fields[1]
		switch keyword {
		case "host":
			if strings.ContainsAny(value, "*?!") {
				continue
			}
			results = append(results, NetworkTarget{Target: value, Source: filePath})
		case "hostname":
			results = append(results, NetworkTarget{Target: value, Source: filePath})
		}
	}
	return results, nil
}

// sshValueFlags are ssh/sftp flags that consume the following argument, so the
// host is never mistaken for a flag value.
var sshValueFlags = map[string]bool{
	"-p": true, "-i": true, "-l": true, "-o": true, "-F": true,
	"-J": true, "-L": true, "-R": true, "-D": true, "-W": true,
}

// netToolValueFlags are value-taking flags common to the bare-host network
// tools (ping, traceroute, nmap, nc, dig, ...). The union is safe: an unused
// flag for one tool never appears in that tool's lines.
var netToolValueFlags = map[string]bool{
	"-c": true, "-i": true, "-s": true, "-W": true, "-t": true, "-I": true,
	"-w": true, "-M": true, "-Q": true, "-S": true, "-p": true, "-P": true,
	"-m": true, "-g": true, "-b": true, "-l": true, "-e": true,
}

// bareHostTools take their host as the first non-flag argument.
var bareHostTools = map[string]bool{
	"ping": true, "ping6": true, "telnet": true, "nc": true, "ncat": true,
	"netcat": true, "nping": true, "traceroute": true, "traceroute6": true,
	"tracepath": true, "mtr": true, "nmap": true, "arping": true, "fping": true,
	"host": true, "nslookup": true, "dig": true, "ftp": true,
}

// hostColonTools embed the host as host:path (scp, rsync).
var hostColonTools = map[string]bool{"scp": true, "rsync": true}

// extractHistoryTarget returns the network target referenced by a shell-history
// line, or "" when the command is not a recognized network tool. The ssh/sftp
// form keeps any user@ prefix. For scp/rsync, the host comes from host:path.
func extractHistoryTarget(line string) string {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return ""
	}
	command, args := fields[0], fields[1:]

	switch {
	case command == "ssh" || command == "sftp":
		return firstBareHost(args, sshValueFlags)
	case bareHostTools[command]:
		return firstBareHost(args, netToolValueFlags)
	case hostColonTools[command]:
		return firstHostColonPath(args)
	}
	return ""
}

// firstBareHost returns the first argument that is not a flag or the value of a
// value-taking flag, preserving any user@ prefix.
func firstBareHost(args []string, valueFlags map[string]bool) string {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "-") {
			if valueFlags[arg] {
				i++
			}
			continue
		}
		return arg
	}
	return ""
}

// firstHostColonPath returns the host portion of the first host:path argument.
func firstHostColonPath(args []string) string {
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if idx := strings.Index(arg, ":"); idx > 0 {
			return arg[:idx]
		}
	}
	return ""
}

// parseShellHistory extracts network targets from shell history files, covering
// ssh, sftp, scp, rsync, and the common bare-host network tools (ping,
// traceroute, nmap, nc, telnet, dig, ...).
func parseShellHistory(ctx context.Context, dialer remote.Dialer, filePath string) ([]NetworkTarget, error) {
	var results []NetworkTarget

	data, err := readFile(ctx, dialer, filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return results, nil
		}
		return results, fmt.Errorf("read shell history %s: %w", filePath, err)
	}

	lines := strings.SplitSeq(string(data), "\n")
	for line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		addr := extractHistoryTarget(line)

		if addr == "" {
			continue
		}

		hostname := addr
		if idx := strings.Index(addr, "@"); idx > 0 {
			hostname = addr[idx+1:]
		}

		if strings.HasPrefix(hostname, "[") {
			if endBracket := strings.Index(hostname, "]"); endBracket > 0 {
				hostname = hostname[1:endBracket]
			}
		} else if idx := strings.Index(hostname, ":"); idx > 0 {
			// Strip :port only when the suffix is numeric, not an IPv6 address.
			portPart := hostname[idx+1:]
			if len(portPart) > 0 && portPart[0] >= '0' && portPart[0] <= '9' {
				hostname = hostname[:idx]
			}
		}

		if hostname == "localhost" || hostname == "127.0.0.1" || hostname == "::1" || hostname == "" {
			continue
		}

		if net.ParseIP(hostname) != nil {
			if target.IsLocalIP(hostname) {
				continue
			}
		}

		if target.IsLocalHostname(hostname) {
			continue
		}

		// Only add valid targets (IPs and FQDNs, not usernames).
		if !target.IsValid(hostname) {
			continue
		}
		results = append(results, NetworkTarget{
			Target: addr,
			Source: filePath,
		})
	}

	return results, nil
}

// parseHostsAllow extracts whitelisted SSH hosts from an /etc/hosts.allow file.
func parseHostsAllow(ctx context.Context, dialer remote.Dialer, filePath string) ([]NetworkTarget, error) {
	var results []NetworkTarget

	data, err := readFile(ctx, dialer, filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return results, nil
		}
		return results, fmt.Errorf("read hosts.allow file %s: %w", filePath, err)
	}

	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		if idx := strings.Index(line, "#"); idx != -1 {
			line = line[:idx]
		}

		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		if !strings.HasPrefix(line, "sshd:") && !strings.HasPrefix(line, "sshd :") {
			continue
		}

		// Skip honeypot/faker entries (twist, spawn commands).
		if strings.Contains(line, "twist") || strings.Contains(line, "spawn") {
			continue
		}

		line = strings.TrimPrefix(line, "sshd:")
		line = strings.TrimSpace(line)

		parts := strings.Split(line, ":")
		if len(parts) < 2 {
			continue
		}

		hostsField := strings.TrimSpace(parts[0])

		if hostsField == "ALL" { // too broad
			continue
		}

		hosts := strings.Fields(hostsField)
		for _, host := range hosts {
			host = strings.TrimSpace(host)
			if host == "" || host == "ALL" {
				continue
			}

			// CIDR notation, for example 95.142.100.0/24.
			if strings.Contains(host, "/") {
				cidrParts := strings.Split(host, "/")
				if len(cidrParts) == 2 {
					baseIP := cidrParts[0]
					if net.ParseIP(baseIP) != nil {
						if !target.IsLocalIP(baseIP) {
							results = append(results, NetworkTarget{
								Target: host, // keep CIDR for user awareness
								Source: filePath,
							})
						}
					}
				}
				continue
			}

			if net.ParseIP(host) != nil {
				if !target.IsLocalIP(host) {
					results = append(results, NetworkTarget{
						Target: host,
						Source: filePath,
					})
				}
			} else if target.IsValid(host) && !target.IsLocalHostname(host) {
				results = append(results, NetworkTarget{
					Target: host,
					Source: filePath,
				})
			}
		}
	}

	return results, nil
}

// parseIptablesRules parses iptables save files, for example /etc/iptables/rules.v4, and extracts IPs and CIDRs.
func parseIptablesRules(ctx context.Context, dialer remote.Dialer, filePath string) ([]NetworkTarget, error) {
	var results []NetworkTarget

	data, err := readFile(ctx, dialer, filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return results, nil
		}
		return results, fmt.Errorf("read firewall rules %s: %w", filePath, err)
	}

	results = parseIptablesOutput(string(data), filePath)
	return results, nil
}

// parseIptablesOutput extracts IPs and CIDRs from iptables/ip6tables config text.
func parseIptablesOutput(content string, source string) []NetworkTarget {
	var results []NetworkTarget
	seen := make(map[string]bool)

	lines := strings.Split(content, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "*") || strings.HasPrefix(line, ":") || line == "COMMIT" {
			continue
		}

		fields := strings.Fields(line)
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "-s" || fields[i] == "--source" || fields[i] == "-d" || fields[i] == "--destination" {
				addr := fields[i+1]

				// Negation, for example ! -s 192.168.1.1.
				if addr == "!" && i+2 < len(fields) {
					addr = fields[i+2]
					i++
				}

				isValid := false
				baseIP := addr

				if strings.Contains(addr, "/") {
					ip, _, err := net.ParseCIDR(addr)
					if err == nil {
						isValid = true
						baseIP = ip.String()
					}
				} else {
					ip := net.ParseIP(addr)
					if ip != nil {
						isValid = true
					}
				}

				if isValid {
					if target.IsLocalIP(baseIP) || addr == "0.0.0.0/0" || addr == "::/0" {
						continue
					}

					if !seen[addr] {
						seen[addr] = true
						results = append(results, NetworkTarget{
							Target: addr,
							Source: source,
						})
					}
				}
			}
		}
	}

	return results
}

// parseSystemLogs scans system logs for connection-related IPs.
func parseSystemLogs(ctx context.Context, dialer remote.Dialer) ([]NetworkTarget, error) {
	var results []NetworkTarget
	seen := make(map[string]bool)

	logFiles := []string{
		"/var/log/auth.log",
		"/var/log/secure",
		"/var/log/audit/audit.log",
	}

	for _, logFile := range logFiles {
		data, err := readFile(ctx, dialer, logFile)
		if err != nil {
			continue
		}
		processLogContent(string(data), fmt.Sprintf("system-log:%s", filepath.Base(logFile)), logIPv4Pattern, seen, &results)
	}

	if dialer != nil {
		if output, err := dialer.Exec(ctx, "journalctl _COMM=sshd -n 1000 --no-pager 2>/dev/null"); err == nil {
			processLogContent(string(output), "system-log:journalctl", logIPv4Pattern, seen, &results)
		}
	} else if _, err := exec.LookPath("journalctl"); err == nil {
		cmd := exec.Command("journalctl", "_COMM=sshd", "-n", "1000", "--no-pager")
		if output, err := cmd.Output(); err == nil {
			processLogContent(string(output), "system-log:journalctl", logIPv4Pattern, seen, &results)
		}
	}

	return results, nil
}

// processLogContent extracts and deduplicates IPs from log data.
func processLogContent(content, source string, ipPattern *regexp.Regexp, seen map[string]bool, results *[]NetworkTarget) {
	lines := strings.Split(content, "\n")
	for _, line := range lines {
		if !strings.Contains(line, "Accepted") && !strings.Contains(line, "Connection from") && !strings.Contains(line, "session opened") {
			continue
		}

		foundIPs := ipPattern.FindAllString(line, -1)
		for _, ip := range foundIPs {
			if ip == "127.0.0.1" || seen[ip] {
				continue
			}

			if net.ParseIP(ip) != nil {
				seen[ip] = true
				*results = append(*results, NetworkTarget{
					Target: ip,
					Source: source,
				})
			}
		}
	}
}

// parseSSHAuthorizedKeys scans authorized_keys for potential targets in comments.
func parseSSHAuthorizedKeys(ctx context.Context, dialer remote.Dialer, filePath string) ([]NetworkTarget, error) {
	var results []NetworkTarget

	data, err := readFile(ctx, dialer, filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return results, nil
		}
		return results, fmt.Errorf("read authorized-keys file %s: %w", filePath, err)
	}

	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Entries typically have 3+ fields: options, keytype, key, comment.
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}

		comment := fields[len(fields)-1]
		if match := authorizedKeyCommentPattern.FindStringSubmatch(" " + comment); match != nil {
			addr := match[2]

			// Reject false positives such as key types or truncated keys.
			if len(addr) < 3 || strings.Contains(addr, "/") || strings.Contains(addr, "+") {
				continue
			}

			if addr == "localhost" || addr == "127.0.0.1" || target.IsLocalIP(addr) || target.IsLocalHostname(addr) {
				continue
			}

			if target.IsValid(addr) {
				results = append(results, NetworkTarget{
					Target: addr,
					Source: filePath,
				})
			}
		}
	}

	return results, nil
}

func CountSources(results []NetworkTarget) int {
	sources := make(map[string]struct{}, len(results))
	for _, r := range results {
		sources[r.Source] = struct{}{}
	}
	return len(sources)
}
