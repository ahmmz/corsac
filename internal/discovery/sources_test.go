package discovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ahmmz/corsac/internal/remote"
	"github.com/ahmmz/corsac/internal/target"
)

func TestPassiveFileParsersReturnReadErrors(t *testing.T) {
	directory := t.TempDir()
	parsers := map[string]func(context.Context, remote.Dialer, string) ([]NetworkTarget, error){
		"hosts":           parseHostsFile,
		"known hosts":     parseSSHKnownHosts,
		"SSH config":      parseSSHConfig,
		"shell history":   parseShellHistory,
		"hosts allow":     parseHostsAllow,
		"firewall rules":  parseIptablesRules,
		"authorized keys": parseSSHAuthorizedKeys,
	}
	for name, parser := range parsers {
		t.Run(name, func(t *testing.T) {
			if _, err := parser(context.Background(), nil, directory); err == nil {
				t.Fatal("directory read error was suppressed")
			}
		})
	}
}

func TestParseHostsFileFiltering(t *testing.T) {
	tmpDir := t.TempDir()
	hostsFile := filepath.Join(tmpDir, "hosts")

	content := `# Test hosts file
127.0.0.1	localhost
127.0.1.1	test-machine
::1		ip6-localhost ip6-loopback
fe00::0		ip6-localnet
ff00::0		ip6-mcastprefix
ff02::1		ip6-allnodes
ff02::2		ip6-allrouters

# Valid targets
192.168.1.10	web-server web01
10.20.30.40	db-primary db1
172.16.50.10	app-server app01
2001:db8::1	ipv6-server
`

	err := os.WriteFile(hostsFile, []byte(content), 0600)
	if err != nil {
		t.Fatalf("Failed to create test hosts file: %v", err)
	}

	results, err := parseHostsFile(context.Background(), nil, hostsFile)
	if err != nil {
		t.Fatalf("ParseHostsFile failed: %v", err)
	}

	// Count results - should only have the valid targets
	expectedCount := 11 // 4 IPs + 7 hostnames (web-server, web01, db-primary, db1, app-server, app01, ipv6-server)
	if len(results) != expectedCount {
		t.Errorf("Expected %d results, got %d", expectedCount, len(results))
		for i, r := range results {
			t.Logf("Result %d: %s (from %s)", i+1, r.Target, r.Source)
		}
	}

	// Verify no local IPs/hostnames in results
	localNames := map[string]bool{
		"127.0.0.1": true, "127.0.1.1": true, "::1": true,
		"fe00::0": true, "ff00::0": true, "ff02::1": true, "ff02::2": true,
		"localhost": true, "test-machine": true,
		"ip6-localhost": true, "ip6-loopback": true, "ip6-localnet": true,
		"ip6-mcastprefix": true, "ip6-allnodes": true, "ip6-allrouters": true,
	}

	for _, result := range results {
		if localNames[result.Target] {
			t.Errorf("Local address found in results: %s", result.Target)
		}
	}

	// Verify valid targets are present
	validTargets := map[string]bool{
		"192.168.1.10": false, "web-server": false, "web01": false,
		"10.20.30.40": false, "db-primary": false, "db1": false,
		"172.16.50.10": false, "app-server": false, "app01": false,
		"2001:db8::1": false, "ipv6-server": false,
	}

	for _, result := range results {
		if _, exists := validTargets[result.Target]; exists {
			validTargets[result.Target] = true
		}
	}

	for target, found := range validTargets {
		if !found {
			t.Errorf("Expected target not found: %s", target)
		}
	}
}

func TestParseShellHistory(t *testing.T) {
	tmpDir := t.TempDir()
	historyFile := filepath.Join(tmpDir, "bash_history")

	content := `# Test shell history
ssh web-server.example.com
ssh root@192.168.1.10
ssh -p 2222 admin@web-prod-01
ssh -i ~/.ssh/id_rsa deploy@app-server.example.com
scp file.txt admin@db-primary.internal:/tmp/
scp -P 2222 root@172.16.50.10:/remote/file.txt .
rsync -avz /data/ admin@backup-server.local:/backups/
rsync -avz deploy@10.20.30.40:/app/logs/ /local/

# Should be filtered - localhost
ssh localhost
ssh 127.0.0.1
ssh user@localhost
scp file.txt localhost:/tmp/

# Should be filtered - local hostnames
ssh ip6-localhost
ssh broadcasthost

# Non-SSH commands (should be ignored)
ls -la
cd /tmp
docker ps
`

	err := os.WriteFile(historyFile, []byte(content), 0600)
	if err != nil {
		t.Fatalf("Failed to create test history file: %v", err)
	}

	results, err := parseShellHistory(context.Background(), nil, historyFile)
	if err != nil {
		t.Fatalf("ParseShellHistory failed: %v", err)
	}

	// Expected targets (only IPs, FQDNs, and user@host combinations)
	// Single-label hostnames like "web-prod-01" are filtered out unless they have user@
	expectedTargets := map[string]bool{
		// FQDNs from ssh commands (no user)
		"web-server.example.com": false,
		// IPs from ssh commands (with user)
		"root@192.168.1.10": false,
		// FQDNs with user
		"admin@web-prod-01":             false,
		"deploy@app-server.example.com": false,
		// user@host from scp commands
		"admin@db-primary.internal": false,
		"root@172.16.50.10":         false,
		// user@host from rsync commands
		"admin@backup-server.local": false,
		"deploy@10.20.30.40":        false,
	}

	for _, result := range results {
		if _, exists := expectedTargets[result.Target]; exists {
			expectedTargets[result.Target] = true
		}
	}

	// Verify no local addresses in results
	localTargets := []string{"localhost", "127.0.0.1", "ip6-localhost", "broadcasthost"}
	for _, result := range results {
		for _, local := range localTargets {
			if result.Target == local {
				t.Errorf("Local address found in results: %s", result.Target)
			}
		}
	}

	// Verify all expected targets were found
	for target, found := range expectedTargets {
		if !found {
			t.Errorf("Expected target not found in history: %s", target)
		}
	}

	// Check that the result count is not too high. Non-SSH commands are filtered
	if len(results) > len(expectedTargets)+5 {
		t.Errorf("Too many results, possible non-SSH commands parsed: got %d results", len(results))
		for i, r := range results {
			t.Logf("Result %d: %s (from %s)", i+1, r.Target, r.Source)
		}
	}
}

func TestParseShellHistoryEdgeCases(t *testing.T) {
	tests := []struct {
		name     string
		command  string
		expected []string // expected targets (only user@host or FQDNs/IPs)
	}{
		{
			name:     "ssh with ProxyJump",
			command:  "ssh -J bastion.example.com admin@internal-server.local",
			expected: []string{"admin@internal-server.local"},
		},
		{
			name:     "ssh with port in bracket notation",
			command:  "ssh admin@[web-server.example.com]:2222",
			expected: []string{"admin@[web-server.example.com]:2222"}, // Preserves brackets and port
		},
		{
			name:     "scp with complex path",
			command:  "scp -r /local/dir/ admin@app-server.example.com:/remote/path/to/dir/",
			expected: []string{"admin@app-server.example.com"},
		},
		{
			name:     "rsync with ssh options",
			command:  `rsync -avz -e "ssh -p 2222" /data/ root@backup-server.example.com:/mnt/`,
			expected: []string{"root@backup-server.example.com"},
		},
		{
			name:     "ssh with IPv6 address",
			command:  "ssh admin@2001:db8::1",
			expected: []string{"admin@2001:db8::1"},
		},
		{
			name:     "ssh with multiple options",
			command:  "ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@192.168.1.50",
			expected: []string{"root@192.168.1.50"},
		},
		{
			name:     "ping bare host",
			command:  "ping 172.16.16.200",
			expected: []string{"172.16.16.200"},
		},
		{
			name:     "ping with count flag value",
			command:  "ping -c 4 10.0.0.5",
			expected: []string{"10.0.0.5"},
		},
		{
			name:     "traceroute",
			command:  "traceroute 192.168.1.1",
			expected: []string{"192.168.1.1"},
		},
		{
			name:     "nmap with port flag value",
			command:  "nmap -p 22 203.0.113.10",
			expected: []string{"203.0.113.10"},
		},
		{
			name:     "nc with combined flags",
			command:  "nc -zv 10.1.2.3 22",
			expected: []string{"10.1.2.3"},
		},
		{
			name:     "telnet host and port",
			command:  "telnet host.example.com 23",
			expected: []string{"host.example.com"},
		},
		{
			name:     "dig name",
			command:  "dig internal.example.com",
			expected: []string{"internal.example.com"},
		},
		{
			name:     "sftp user@host",
			command:  "sftp deploy@192.168.9.9",
			expected: []string{"deploy@192.168.9.9"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tmpDir := t.TempDir()
			historyFile := filepath.Join(tmpDir, "bash_history")

			err := os.WriteFile(historyFile, []byte(tt.command), 0600)
			if err != nil {
				t.Fatalf("Failed to create test history file: %v", err)
			}

			results, err := parseShellHistory(context.Background(), nil, historyFile)
			if err != nil {
				t.Fatalf("ParseShellHistory failed: %v", err)
			}

			found := make(map[string]bool)
			for _, result := range results {
				found[result.Target] = true
			}

			// Verify expected targets are present
			for _, expected := range tt.expected {
				if !found[expected] {
					t.Errorf("Expected target %q not found in results", expected)
				}
			}
		})
	}
}

func TestGrepFilesForTargets(t *testing.T) {
	tmpDir := t.TempDir()

	// Create a regular text file with targets
	textFile := filepath.Join(tmpDir, "targets.txt")
	textContent := `Some random text with targets:
192.168.1.55 is a web server.
Here is an FQDN: production-db.example.com
And a link-local/localhost to be ignored: 127.0.0.1 and localhost
IPv6 target: 2001:db8::abcd
`
	if err := os.WriteFile(textFile, []byte(textContent), 0600); err != nil {
		t.Fatalf("Failed to write text file: %v", err)
	}

	// Create a binary file (contains null byte)
	binaryFile := filepath.Join(tmpDir, "binary.bin")
	binaryContent := []byte("Some target 10.99.88.77 in binary \x00 but should be skipped.")
	if err := os.WriteFile(binaryFile, binaryContent, 0600); err != nil {
		t.Fatalf("Failed to write binary file: %v", err)
	}

	// Create a text file larger than 5 MiB.
	largeFile := filepath.Join(tmpDir, "huge.log")
	largeFileHandle, err := os.Create(largeFile) //nolint:gosec // The test created this temporary path.
	if err != nil {
		t.Fatalf("Failed to create large file: %v", err)
	}
	// Write more than 5 MiB of data
	chunk := []byte("Some target 192.168.5.5 that should be skipped since file is huge.\n")
	for i := 0; i < 80000; i++ { // 80000 * 67 bytes ~= 5.36 MiB
		_, _ = largeFileHandle.Write(chunk)
	}
	_ = largeFileHandle.Close()

	// Create a VCS directory to be skipped
	hiddenDir := filepath.Join(tmpDir, ".git")
	if err := os.Mkdir(hiddenDir, 0700); err != nil {
		t.Fatalf("Failed to create hidden dir: %v", err)
	}
	hiddenFile := filepath.Join(hiddenDir, "config")
	hiddenContent := "192.168.9.9 hidden-target.example.com"
	if err := os.WriteFile(hiddenFile, []byte(hiddenContent), 0600); err != nil {
		t.Fatalf("Failed to write hidden file: %v", err)
	}

	// Create an allowed dot directory, for example .config, that should be scanned
	configDir := filepath.Join(tmpDir, ".config")
	if err := os.Mkdir(configDir, 0700); err != nil {
		t.Fatalf("Failed to create config dir: %v", err)
	}
	configFile := filepath.Join(configDir, "settings.conf")
	configContent := "192.168.10.10 config-target.example.com"
	if err := os.WriteFile(configFile, []byte(configContent), 0600); err != nil {
		t.Fatalf("Failed to write config file: %v", err)
	}

	ctx := context.Background()
	results, err := GrepFiles(ctx, []string{tmpDir}, target.DefaultMaxEnumeratedHosts)
	if err != nil {
		t.Fatalf("GrepFilesForTargets failed: %v", err)
	}

	found := make(map[string]bool)
	for _, r := range results {
		found[r.Target] = true
	}

	// Verify targets.txt matches
	if !found["192.168.1.55"] {
		t.Error("Expected IPv4 target 192.168.1.55 to be found in text file, but it was not")
	}
	if !found["production-db.example.com"] {
		t.Error("Expected FQDN target production-db.example.com to be found, but it was not")
	}
	if !found["2001:db8::abcd"] {
		t.Error("Expected IPv6 target 2001:db8::abcd to be found, but it was not")
	}

	// Verify allowed dot directory .config targets were found
	if !found["192.168.10.10"] {
		t.Error("Expected IPv4 target 192.168.10.10 to be found in .config, but it was not")
	}
	if !found["config-target.example.com"] {
		t.Error("Expected FQDN target config-target.example.com to be found, but it was not")
	}

	// Verify local IPs/hostnames are filtered
	ignoredTargets := []string{"127.0.0.1", "localhost"}
	for _, ignored := range ignoredTargets {
		if found[ignored] {
			t.Errorf("Target %q should have been ignored/filtered, but was found", ignored)
		}
	}

	// Verify binary file target was skipped
	if found["10.99.88.77"] {
		t.Error("Target in binary file should have been skipped, but was found")
	}

	// Verify large file target was skipped
	if found["192.168.5.5"] {
		t.Error("target in a file larger than 5 MiB was not skipped")
	}

	// Verify VCS directory target (.git) was skipped
	if found["192.168.9.9"] || found["hidden-target.example.com"] {
		t.Error("Target in VCS directory (.git) should have been skipped, but was found")
	}
}

func TestGrepFilesForTargetsScansTextRegardlessOfExtensionAndPreservesSources(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"one.json", "two.go"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("api.example.com 2001:db8::5\napi.example.com\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	results, err := GrepFiles(context.Background(), []string{root}, target.DefaultMaxEnumeratedHosts)
	if err != nil {
		t.Fatal(err)
	}
	sourcesByTarget := make(map[string]map[string]bool)
	for _, result := range results {
		if sourcesByTarget[result.Target] == nil {
			sourcesByTarget[result.Target] = make(map[string]bool)
		}
		sourcesByTarget[result.Target][result.Source] = true
	}
	for _, target := range []string{"api.example.com", "2001:db8::5"} {
		if got := len(sourcesByTarget[target]); got != 2 {
			t.Fatalf("%s appeared in %d sources, want 2: %v", target, got, results)
		}
	}
}

func TestGrepFilesForTargetsReturnsPathAndContextErrors(t *testing.T) {
	if _, err := GrepFiles(context.Background(), []string{filepath.Join(t.TempDir(), "missing")}, target.DefaultMaxEnumeratedHosts); err == nil {
		t.Fatal("missing grep path did not return an error")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := GrepFiles(ctx, []string{t.TempDir()}, target.DefaultMaxEnumeratedHosts); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled grep returned %v, want context.Canceled", err)
	}
}

func TestGrepFilesForTargetsEnforcesResultLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "targets.txt")
	if err := os.WriteFile(path, []byte("one.example.com two.example.com\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := GrepFiles(context.Background(), []string{path}, 1); !errors.Is(err, target.ErrLimitExceeded) {
		t.Fatalf("limited grep returned %v, want ErrTargetLimitExceeded", err)
	}
}

func TestGrepFilesForTargetsSkipsSymlinks(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("outside.example.com\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "linked.txt")); err != nil {
		t.Fatal(err)
	}
	results, err := GrepFiles(context.Background(), []string{root}, target.DefaultMaxEnumeratedHosts)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 0 {
		t.Fatalf("grep followed a symlink: %v", results)
	}
}
