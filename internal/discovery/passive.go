package discovery

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/rs/zerolog/log"

	"github.com/ahmmz/corsac/internal/remote"
)

// Passive runs all passive discovery methods and aggregates results.
func Passive(ctx context.Context, dialer remote.Dialer) []NetworkTarget {
	log.Debug().Msg("passive discovery started")

	results := collectBasePassiveResults(ctx, dialer)
	if passiveDiscoveryHasRootAccess(ctx, dialer) {
		log.Debug().Msg("privileged passive discovery enabled")
		results = append(results, collectRuntimeFirewallResults(ctx, dialer)...)
		results = append(results, collectUserSSHResults(ctx, dialer, passiveUserHomeDirs(ctx, dialer))...)
	} else if homeDir := passiveCurrentHomeDir(ctx, dialer); homeDir != "" {
		results = append(results, collectUserSSHResults(ctx, dialer, []string{homeDir})...)
	}

	results = append(results, collectPassiveSource("/etc/ssh/ssh_known_hosts", func() ([]NetworkTarget, error) {
		return parseSSHKnownHosts(ctx, dialer, "/etc/ssh/ssh_known_hosts")
	})...)

	log.Debug().Int("results", len(results)).Msg("passive discovery deduplication started")
	results = deduplicateResults(results)
	log.Debug().Int("results", len(results)).Msg("passive discovery completed")
	return results
}

func collectBasePassiveResults(ctx context.Context, dialer remote.Dialer) []NetworkTarget {
	var results []NetworkTarget
	sources := []struct {
		name string
		load func() ([]NetworkTarget, error)
	}{
		{name: "network interfaces", load: localNetworkInterfaces},
		{name: "ARP neighbors", load: func() ([]NetworkTarget, error) {
			return arpNeighbors(ctx, dialer)
		}},
		{name: "default gateway", load: func() ([]NetworkTarget, error) {
			return defaultGateway(ctx, dialer)
		}},
		{name: "/etc/hosts", load: func() ([]NetworkTarget, error) {
			return parseHostsFile(ctx, dialer, "/etc/hosts")
		}},
		{name: "/etc/hosts.allow", load: func() ([]NetworkTarget, error) {
			return parseHostsAllow(ctx, dialer, "/etc/hosts.allow")
		}},
		{name: "active connections", load: func() ([]NetworkTarget, error) {
			return activeConnections(ctx, dialer)
		}},
		{name: "system logs", load: func() ([]NetworkTarget, error) {
			return parseSystemLogs(ctx, dialer)
		}},
	}
	for _, source := range sources {
		results = append(results, collectPassiveSource(source.name, source.load)...)
	}

	firewallFiles := []string{
		"/etc/iptables/rules.v4",
		"/etc/iptables/rules.v6",
		"/etc/sysconfig/iptables",
		"/etc/sysconfig/ip6tables",
	}
	for _, path := range firewallFiles {
		path := path
		results = append(results, collectPassiveSource(path, func() ([]NetworkTarget, error) {
			return parseIptablesRules(ctx, dialer, path)
		})...)
	}
	return results
}

func collectPassiveSource(name string, load func() ([]NetworkTarget, error)) []NetworkTarget {
	log.Debug().Str("source", name).Msg("passive discovery source started")
	results, err := load()
	if err != nil {
		log.Debug().Err(err).Str("source", name).Msg("passive discovery source failed")
		return nil
	}
	log.Debug().Str("source", name).Int("results", len(results)).Msg("passive discovery source completed")
	return results
}

func passiveDiscoveryHasRootAccess(ctx context.Context, dialer remote.Dialer) bool {
	if dialer == nil {
		return os.Geteuid() == 0
	}
	output, err := dialer.Exec(ctx, "id -u")
	return err == nil && strings.TrimSpace(string(output)) == "0"
}

func collectRuntimeFirewallResults(ctx context.Context, dialer remote.Dialer) []NetworkTarget {
	var results []NetworkTarget
	commands := []string{"iptables-save", "ip6tables-save"}
	for _, command := range commands {
		command := command
		results = append(results, collectPassiveSource(command, func() ([]NetworkTarget, error) {
			var (
				output []byte
				err    error
			)
			if dialer != nil {
				output, err = dialer.Exec(ctx, command+" 2>/dev/null")
			} else {
				output, err = exec.CommandContext(ctx, command).Output()
			}
			if err != nil {
				return nil, err
			}
			return parseIptablesOutput(string(output), command), nil
		})...)
	}
	return results
}

func passiveUserHomeDirs(ctx context.Context, dialer remote.Dialer) []string {
	if dialer == nil {
		return userHomeDirs()
	}
	output, err := dialer.Exec(ctx, "cat /etc/passwd | awk -F: '$6 != \"\" && $6 != \"/dev/null\" && $6 ~ /^\\// {print $6}' | sort -u")
	if err != nil {
		log.Debug().Err(err).Str("source", "/etc/passwd").Msg("passive discovery source failed")
		return nil
	}
	return nonEmptyLines(string(output))
}

func passiveCurrentHomeDir(ctx context.Context, dialer remote.Dialer) string {
	if dialer == nil {
		homeDir, _ := os.UserHomeDir()
		return homeDir
	}
	output, err := dialer.Exec(ctx, "printf '%s' \"$HOME\"")
	if err != nil {
		log.Debug().Err(err).Str("source", "$HOME").Msg("passive discovery source failed")
		return ""
	}
	return strings.TrimSpace(string(output))
}

func nonEmptyLines(value string) []string {
	var lines []string
	for _, line := range strings.Split(value, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func collectUserSSHResults(ctx context.Context, dialer remote.Dialer, homeDirs []string) []NetworkTarget {
	var results []NetworkTarget
	for _, homeDir := range homeDirs {
		homeDir = strings.TrimSpace(homeDir)
		if homeDir == "" {
			continue
		}
		results = append(results, collectSSHFilesFromHome(ctx, dialer, homeDir)...)
	}
	return results
}

func collectSSHFilesFromHome(ctx context.Context, dialer remote.Dialer, homeDir string) []NetworkTarget {
	knownHosts := filepath.Join(homeDir, ".ssh", "known_hosts")
	sshConfig := filepath.Join(homeDir, ".ssh", "config")
	authorizedKeys := filepath.Join(homeDir, ".ssh", "authorized_keys")
	sources := []struct {
		path string
		load func() ([]NetworkTarget, error)
	}{
		{path: knownHosts, load: func() ([]NetworkTarget, error) {
			return parseSSHKnownHosts(ctx, dialer, knownHosts)
		}},
		{path: sshConfig, load: func() ([]NetworkTarget, error) {
			return parseSSHConfig(ctx, dialer, sshConfig)
		}},
		{path: authorizedKeys, load: func() ([]NetworkTarget, error) {
			return parseSSHAuthorizedKeys(ctx, dialer, authorizedKeys)
		}},
	}
	for _, historyName := range []string{".bash_history", ".zsh_history"} {
		path := filepath.Join(homeDir, historyName)
		sources = append(sources, struct {
			path string
			load func() ([]NetworkTarget, error)
		}{
			path: path,
			load: func() ([]NetworkTarget, error) {
				return parseShellHistory(ctx, dialer, path)
			},
		})
	}

	var results []NetworkTarget
	for _, source := range sources {
		results = append(results, collectPassiveSource(source.path, source.load)...)
	}
	return results
}

func deduplicateResults(results []NetworkTarget) []NetworkTarget {
	seen := make(map[string]bool)
	unique := make([]NetworkTarget, 0, len(results))

	for _, result := range results {
		if !seen[result.Target] {
			seen[result.Target] = true
			unique = append(unique, result)
		}
	}

	return unique
}
