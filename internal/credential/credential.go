// Package credential defines secrets, credential records and key parsing.
package credential

import (
	"fmt"

	"github.com/ahmmz/corsac/internal/host"
)

type Entry struct {
	ID             int64  `db:"id"`
	User           string `db:"user"`
	Secret         Secret `db:"secret"`
	CredType       string `db:"cred_type"`
	KeyFingerprint string `db:"key_fingerprint"`
	SourceHost     string `db:"source_host"`
	Notes          string `db:"notes"`
}

// Record is the CSV/JSON export schema. Secret holds the caller-selected
// redacted placeholder or explicitly included secret.
type Record struct {
	ID             int64  `json:"id"`
	User           string `json:"user"`
	Type           string `json:"type"`
	Secret         string `json:"secret"`
	KeyFingerprint string `json:"key_fingerprint,omitempty"`
	SourceHost     string `json:"source_host"`
	Notes          string `json:"notes"`
}

type Queued struct {
	Address         string `json:"-" db:"address"`
	ProxyScope      string `json:"-" db:"proxy_scope"`
	User            string
	Secret          Secret
	CredType        string `db:"cred_type"`
	LastTested      string `db:"last_tested"`
	Result          string
	IsRoot          bool   `db:"is_root"`       // uid=0
	HasSudo         bool   `db:"has_sudo"`      // can run sudo, with or without password
	SudoNoPass      bool   `db:"sudo_nopasswd"` // can run sudo without password
	NextRetryAt     int64  `db:"next_retry_at"`
	AttemptCount    int    `db:"attempt_count"`
	HostFingerprint string `json:"-" db:"host_fingerprint"`
}

// Access contains credentials validated by successful authentication to
// a specific host, together with the detected capabilities and privileges.
// Validity reflects the last test. It does not guarantee current access.
// Queued holds the separate spray-queue and retry state.
type Access struct {
	Address     string `json:"-" db:"address"`
	ProxyScope  string `json:"-" db:"proxy_scope"`
	User        string
	Secret      Secret
	CredType    string `db:"cred_type"`
	Result      string
	LastTested  string `db:"last_tested"`
	IsRoot      bool   `db:"is_root"`
	HasSudo     bool   `db:"has_sudo"`
	SudoNoPass  bool   `db:"sudo_nopasswd"`
	host.Record `db:"host"`
}

// PrivilegeLabel describes the highest detected privilege for this credential.
func (a Access) PrivilegeLabel() string {
	if a.IsRoot {
		return "Root"
	} else if a.SudoNoPass {
		return "Sudo NOPASSWD"
	} else if a.HasSudo {
		return "Sudo"
	}
	return "No Sudo"
}

func (e Entry) String() string {
	if e.CredType == "key" {
		return fmt.Sprintf("%s:[SSH_KEY:%s]", e.User, e.KeyFingerprint)
	}
	return fmt.Sprintf("%s:[PASSWORD]", e.User)
}

// Privilege holds privilege information detected during authentication.
type Privilege struct {
	IsRoot     bool
	HasSudo    bool
	SudoNoPass bool
	Hostname   string
	OSRelease  string
}
