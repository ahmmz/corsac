package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ahmmz/corsac/internal/credential"
)

func TestParseCollectionProfileStrict(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name: "valid profile",
			yaml: "name: test\nfiles:\n  - path: /etc/hosts\n    required_privilege: sudo\n",
		},
		{
			name:    "unknown field",
			yaml:    "name: test\nunknown_option: true\nfiles:\n  - path: /etc/hosts\n",
			wantErr: "field unknown_option not found",
		},
		{
			name:    "multiple documents",
			yaml:    "name: test\nfiles:\n  - path: /etc/hosts\n---\nname: second\nfiles:\n  - path: /etc/passwd\n",
			wantErr: "multiple YAML documents",
		},
		{
			name:    "unknown privilege",
			yaml:    "name: test\nfiles:\n  - path: /etc/hosts\n    required_privilege: administrator\n",
			wantErr: "unknown required_privilege",
		},
		{
			name:    "negative file limit",
			yaml:    "name: test\nfiles:\n  - path: /etc/hosts\n    max_files: -1\n",
			wantErr: "limits cannot be negative",
		},
		{
			name:    "empty command name",
			yaml:    "name: test\ncommands:\n  - command: whoami\n",
			wantErr: "name is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			profile, err := ParseProfile([]byte(tt.yaml))
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("ParseCollectionProfile() error = %v", err)
				}
				if profile.Name != "test" {
					t.Fatalf("ParseCollectionProfile() name = %q, want test", profile.Name)
				}
				return
			}

			if err == nil {
				t.Fatalf("ParseCollectionProfile() error = nil, want substring %q", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("ParseCollectionProfile() error = %q, want substring %q", err, tt.wantErr)
			}
		})
	}
}

func TestHasRequiredPrivilegeFailsClosed(t *testing.T) {
	access := &credential.Access{IsRoot: true, HasSudo: true}
	if HasRequiredPrivilege(access, PrivilegeLevel("administrator")) {
		t.Fatal("unknown privilege level must not be allowed")
	}
	if HasRequiredPrivilege(nil, PrivilegeRoot) {
		t.Fatal("nil credential must not satisfy root privilege")
	}
	if !HasRequiredPrivilege(nil, PrivilegeNone) {
		t.Fatal("no required privilege should not require credential metadata")
	}
}

func TestExampleCollectionProfilesPassStrictValidation(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", "..", "profiles", "examples", "*.yaml"))
	if err != nil {
		t.Fatalf("Glob() error = %v", err)
	}
	if len(paths) == 0 {
		t.Fatal("no example collection profiles found")
	}

	for _, path := range paths {
		t.Run(filepath.Base(path), func(t *testing.T) {
			data, err := os.ReadFile(path) //nolint:gosec // The test created this temporary path.
			if err != nil {
				t.Fatalf("ReadFile() error = %v", err)
			}
			if _, err := ParseProfile(data); err != nil {
				t.Fatalf("ParseCollectionProfile() error = %v", err)
			}
		})
	}
}

func TestProfileValidation(t *testing.T) {
	tests := []struct {
		name      string
		profile   *Profile
		shouldErr bool
	}{
		{
			name: "valid with files",
			profile: &Profile{
				Name: "test",
				Files: []FileTarget{
					{Path: "/etc/passwd"},
				},
			},
			shouldErr: false,
		},
		{
			name: "valid with commands",
			profile: &Profile{
				Name: "test",
				Commands: []CommandTarget{
					{Name: "whoami", Command: "whoami"},
				},
			},
			shouldErr: false,
		},
		{
			name: "valid with directories",
			profile: &Profile{
				Name: "test",
				Directories: []DirectoryTarget{
					{Path: "/var/log"},
				},
			},
			shouldErr: false,
		},
		{
			name: "invalid - no name",
			profile: &Profile{
				Files: []FileTarget{
					{Path: "/etc/passwd"},
				},
			},
			shouldErr: true,
		},
		{
			name: "invalid - no targets",
			profile: &Profile{
				Name: "test",
			},
			shouldErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateProfile(tt.profile)
			if tt.shouldErr && err == nil {
				t.Error("Expected validation error but got none")
			}
			if !tt.shouldErr && err != nil {
				t.Errorf("Expected no error but got: %v", err)
			}
		})
	}
}

func TestDefaultProfile(t *testing.T) {
	profile := DefaultProfile()

	if profile.Name != "default" {
		t.Errorf("Expected name 'default', got '%s'", profile.Name)
	}
	if len(profile.Files) == 0 {
		t.Error("Default profile should have file targets")
	}
	if len(profile.Directories) == 0 {
		t.Error("Default profile should have directory targets")
	}
	if len(profile.Commands) == 0 {
		t.Error("Default profile should have command targets")
	}
	if err := ValidateProfile(profile); err != nil {
		t.Errorf("Default profile should be valid: %v", err)
	}
}
