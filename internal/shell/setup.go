package shell

import (
	"fmt"
	"os"
	"strings"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/remote"
)

// Setup holds the credential-derived shell configuration.
type Setup struct {
	Config          *Config
	SudoUnavailable bool
}

// Prepare creates transfer directories and derives shell privileges from access.
func Prepare(access *credential.Access, uploadDir, downloadDir string) (*Setup, error) {
	setup := &Setup{Config: DefaultConfig()}
	if err := os.MkdirAll(uploadDir, 0700); err != nil {
		return nil, fmt.Errorf("could not create upload directory %q: %w", uploadDir, err)
	}
	if err := os.MkdirAll(downloadDir, 0700); err != nil {
		return nil, fmt.Errorf("could not create download directory %q: %w", downloadDir, err)
	}
	if remote.ShouldUseSudo(access) {
		if access.CredType == "key" && !access.SudoNoPass {
			setup.SudoUnavailable = true
		} else {
			setup.Config.UseSudo = true
			setup.Config.SudoNoPasswd = access.SudoNoPass
			if access.CredType == "password" {
				setup.Config.SudoPassword = access.Secret.Reveal()
			}
		}
	}
	return setup, nil
}

// ParseTarget separates the optional account from a shell target.
func ParseTarget(value string) (user, address string, err error) {
	user, address, hasUser := strings.Cut(value, "@")
	if !hasUser {
		address = user
		user = ""
	}
	if hasUser && user == "" {
		return "", "", fmt.Errorf("shell target user must not be empty")
	}
	if address == "" {
		return "", "", fmt.Errorf("shell target address must not be empty")
	}
	return user, address, nil
}
