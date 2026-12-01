package shell

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/ahmmz/corsac/internal/credential"
)

func TestParseShellTarget(t *testing.T) {
	tests := []struct {
		input       string
		wantUser    string
		wantAddress string
	}{
		{input: "server", wantAddress: "server"},
		{input: "server:2222", wantAddress: "server:2222"},
		{input: "root@server:2222", wantUser: "root", wantAddress: "server:2222"},
	}
	for _, test := range tests {
		t.Run(test.input, func(t *testing.T) {
			user, address, err := ParseTarget(test.input)
			if err != nil {
				t.Fatal(err)
			}
			if user != test.wantUser || address != test.wantAddress {
				t.Fatalf("ParseTarget(%q) = (%q, %q), want (%q, %q)", test.input, user, address, test.wantUser, test.wantAddress)
			}
		})
	}
}

func TestParseShellTargetRejectsEmptyComponents(t *testing.T) {
	for _, input := range []string{"", "@server", "root@"} {
		t.Run(input, func(t *testing.T) {
			if _, _, err := ParseTarget(input); err == nil {
				t.Fatalf("ParseTarget(%q) succeeded", input)
			}
		})
	}
}

func TestPreparePreservesCredentialPrivilegeBoundaries(t *testing.T) {
	for _, test := range []struct {
		name              string
		access            credential.Access
		sudo, unavailable bool
		password          string
	}{
		{name: "root", access: credential.Access{IsRoot: true, HasSudo: true, CredType: "password", Secret: "root-secret"}},
		{name: "ordinary", access: credential.Access{CredType: "password", Secret: "ordinary-secret"}},
		{name: "password sudo", access: credential.Access{HasSudo: true, CredType: "password", Secret: "sudo-secret"}, sudo: true, password: "sudo-secret"},
		{name: "key without passwordless sudo", access: credential.Access{HasSudo: true, CredType: "key", Secret: "key-material"}, unavailable: true},
		{name: "passwordless key", access: credential.Access{HasSudo: true, SudoNoPass: true, CredType: "key", Secret: "key-material"}, sudo: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			upload, download := filepath.Join(root, "upload"), filepath.Join(root, "download")
			setup, err := Prepare(&test.access, upload, download)
			if err != nil {
				t.Fatal(err)
			}
			if setup.Config.UseSudo != test.sudo || setup.SudoUnavailable != test.unavailable || setup.Config.SudoPassword != test.password || setup.Config.SudoNoPasswd != (test.sudo && test.access.SudoNoPass) {
				t.Fatal("shell preparation crossed the credential privilege boundary")
			}
			for _, path := range []string{upload, download} {
				info, err := os.Stat(path)
				if err != nil || !info.IsDir() || (runtime.GOOS != "windows" && info.Mode().Perm() != 0700) {
					t.Fatalf("private transfer directory %s: %v", path, err)
				}
			}
		})
	}
}
