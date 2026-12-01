package render

import "testing"

func TestRuntimeErrorHelp(t *testing.T) {
	tests := []struct {
		message string
		want    string
	}{
		{"dial tcp 192.0.2.10:22: connection refused", "Make sure the SSH service is running and the port is open"},
		{"read: i/o timeout", "Check host reachability or raise the timeout"},
		{"dial tcp: no route to host", "Check your network route or --proxy settings"},
		{"ssh: unable to authenticate, attempted methods [none publickey]", "Verify the username and secret before retrying"},
		{"database is locked", "Wait for the other corsac process to finish"},
		{"open /tmp/keys: no such file or directory", "Check the path or address and try again"},
		{"open /etc/shadow: permission denied", "Check the file ownership and permissions"},
		{"profile password does not exist", "Check the path or address and try again"},
		{"profile publickey does not exist", "Check the path or address and try again"},
		{"profile handshake does not exist", "Check the path or address and try again"},
		{"some unrecognized failure", ""},
	}
	for _, tt := range tests {
		if got := runtimeErrorHelp(tt.message); got != tt.want {
			t.Errorf("runtimeErrorHelp(%q) = %q, want %q", tt.message, got, tt.want)
		}
	}
}
