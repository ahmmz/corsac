package importer

import (
	"context"
	"fmt"
	"os"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/files"
)

type PreparedCredential struct {
	Entry       credential.Entry
	Fingerprint string
	Encrypted   bool
}

// PrepareCredential treats a readable key file as its first key, and other input
// as a literal secret. Source read failures retain the literal-secret behavior.
func PrepareCredential(user, secretOrFile, sourceHost, notes string) PreparedCredential {
	secret := secretOrFile
	fromFile := false
	if expanded, err := files.ExpandTildePath(secretOrFile); err == nil {
		if info, err := os.Stat(expanded); err == nil && !info.IsDir() {
			if data, err := os.ReadFile(expanded); err == nil { //nolint:gosec // The caller explicitly supplies a credential source path.
				if keys := splitMultipleKeys(string(data)); len(keys) > 0 {
					secret, fromFile = keys[0], true
				}
			}
		}
	}
	if sourceHost == "" {
		sourceHost = LocalSourceHost()
	}
	kind, fingerprint := credential.DetectType(secret)
	prepared := PreparedCredential{Entry: credential.Entry{User: user, Secret: credential.Secret(secret), CredType: kind, KeyFingerprint: fingerprint, SourceHost: sourceHost, Notes: notes}}
	if fromFile {
		prepared.Encrypted = kind == "encrypted_key"
		prepared.Fingerprint = fingerprint
	}
	return prepared
}

func (prepared *PreparedCredential) Decrypt(passphrase []byte) error {
	if len(passphrase) == 0 {
		return fmt.Errorf("passphrase is required for encrypted private key")
	}
	secret, err := credential.DecryptPrivateKey(prepared.Entry.Secret.Reveal(), string(passphrase))
	if err != nil {
		return fmt.Errorf("could not decrypt private key: %w", err)
	}
	kind, fingerprint := credential.DetectType(secret)
	if kind != "key" {
		return fmt.Errorf("decrypted private key is invalid")
	}
	prepared.Entry.Secret = credential.Secret(secret)
	prepared.Entry.CredType = kind
	prepared.Entry.KeyFingerprint = fingerprint
	prepared.Fingerprint = fingerprint
	prepared.Encrypted = false
	return nil
}

func LocalSourceHost() string {
	name, err := os.Hostname()
	if err != nil {
		return "localhost"
	}
	return name
}

type Inspection struct {
	Matches []Match
	Issues  []Issue
}

func Inspect(ctx context.Context, paths []string, opts Options) Inspection {
	var inspection Inspection
	processPaths(ctx, paths, opts, func(match Match) {
		if match.Error != nil {
			inspection.Issues = append(inspection.Issues, newCredentialImportIssue(match, match.Error))
			return
		}
		inspection.Matches = append(inspection.Matches, match)
	})
	return inspection
}
