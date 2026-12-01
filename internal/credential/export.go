package credential

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// Encode encodes the credential inventory with explicit secret disclosure.
func Encode(credentials []Entry, format string, includeSecrets bool) ([]byte, error) {
	records := make([]Record, 0, len(credentials))
	for _, credential := range credentials {
		secret := "[REDACTED]"
		if credential.CredType == "key" {
			secret = "[SSH_KEY]" //nolint:gosec // Display placeholder, never a credential.
		}
		if includeSecrets {
			secret = credential.Secret.Reveal()
		}
		records = append(records, Record{
			ID: credential.ID, User: credential.User, Type: credential.CredType,
			Secret: secret, KeyFingerprint: credential.KeyFingerprint,
			SourceHost: credential.SourceHost, Notes: credential.Notes,
		})
	}
	var buffer bytes.Buffer
	switch format {
	case "json":
		encoder := json.NewEncoder(&buffer)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(records); err != nil { //nolint:gosec // Secrets remain redacted unless --include-secrets explicitly selects them.
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unsupported export format %q", format)
	}
	return buffer.Bytes(), nil
}
