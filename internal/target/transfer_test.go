package target

import (
	"testing"
)

func TestParseTransferEndpoint(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		wantUser string
		wantHost string
		wantPath string
	}{
		{name: "default port", input: "server:/tmp/file", wantHost: "server:22", wantPath: "/tmp/file"},
		{name: "user", input: "root@server:relative/file", wantUser: "root", wantHost: "server:22", wantPath: "relative/file"},
		{name: "explicit port", input: "server:2222:/tmp/file", wantHost: "server:2222", wantPath: "/tmp/file"},
		{name: "IPv6", input: "root@[2001:db8::1]:/tmp/file", wantUser: "root", wantHost: "[2001:db8::1]:22", wantPath: "/tmp/file"},
		{name: "IPv6 explicit port", input: "[2001:db8::1]:2222:/tmp/file", wantHost: "[2001:db8::1]:2222", wantPath: "/tmp/file"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			user, host, path, err := ParseTransferEndpoint(test.input)
			if err != nil {
				t.Fatal(err)
			}
			if user != test.wantUser || host != test.wantHost || path != test.wantPath {
				t.Fatalf("ParseTransferEndpoint(%q) = (%q, %q, %q), want (%q, %q, %q)", test.input, user, host, path, test.wantUser, test.wantHost, test.wantPath)
			}
		})
	}
}

func TestParseTransferEndpointRejectsInvalidInput(t *testing.T) {
	inputs := []string{
		"server",
		":/tmp/file",
		"@server:/tmp/file",
		"server:",
		"[2001:db8::1:/tmp/file",
		"server:70000:/tmp/file",
	}
	for _, input := range inputs {
		t.Run(input, func(t *testing.T) {
			if _, _, _, err := ParseTransferEndpoint(input); err == nil {
				t.Fatalf("ParseTransferEndpoint(%q) succeeded", input)
			}
		})
	}
}
