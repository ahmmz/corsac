package credential

import (
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"io"
)

const redactedSecret = "[REDACTED]"

// Secret stores reusable authentication material. Its default formatting and
// serialization are always redacted. Authentication and explicitly authorized
// disclosure paths must call Reveal.
type Secret string

func (secret Secret) Reveal() string {
	return string(secret)
}

func (secret Secret) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, redactedSecret)
}

func (secret Secret) String() string {
	return redactedSecret
}

func (secret Secret) GoString() string {
	return "credential.Secret([REDACTED])"
}

func (secret Secret) MarshalJSON() ([]byte, error) {
	return json.Marshal(redactedSecret)
}

func (secret Secret) MarshalText() ([]byte, error) {
	return []byte(redactedSecret), nil
}

func (secret Secret) Value() (driver.Value, error) {
	return secret.Reveal(), nil
}

func (secret *Secret) Scan(value any) error {
	switch typed := value.(type) {
	case nil:
		*secret = ""
	case string:
		*secret = Secret(typed)
	case []byte:
		*secret = Secret(string(typed))
	default:
		return fmt.Errorf("scan secret from %T", value)
	}
	return nil
}
