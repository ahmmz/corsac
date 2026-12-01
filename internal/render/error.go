package render

import "strings"

func (p *Terminal) RuntimeErrorHelp(message string) {
	if help := runtimeErrorHelp(message); help != "" {
		p.Help(help)
	} else if !p.verbose {
		p.Help("Run again with --debug for diagnostic detail")
	}
}

// runtimeErrorHelp maps a runtime error to a one-line fix via its lowercased
// message. Order matters: SSH auth phrasing is matched before a bare
// "permission denied", which on a local file is a filesystem error instead.
func runtimeErrorHelp(message string) string {
	lower := strings.ToLower(message)
	for _, rule := range []struct {
		markers []string
		help    string
	}{
		{[]string{"connection refused"}, "Make sure the SSH service is running and the port is open"},
		{[]string{"i/o timeout", "deadline exceeded", "timed out"}, "Check host reachability or raise the timeout"},
		{[]string{"no route to host", "network is unreachable"}, "Check your network route or --proxy settings"},
		{[]string{"unable to authenticate", "authentication failed", "permission denied (publickey", "no supported methods remain"}, "Verify the username and secret before retrying"},
		{[]string{"database is locked"}, "Wait for the other corsac process to finish"},
		{[]string{"without a saved evidence directory"}, "Start a new collection with \"corsac collect\""},
		{[]string{"no such file", "does not exist", "no such host"}, "Check the path or address and try again"},
		{[]string{"permission denied"}, "Check the file ownership and permissions"},
	} {
		for _, marker := range rule.markers {
			if strings.Contains(lower, marker) {
				return rule.help
			}
		}
	}
	return ""
}
