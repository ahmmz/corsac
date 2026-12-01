package credential

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestValidCredentialPrivilegeLabelPrecedence(t *testing.T) {
	for _, test := range []struct {
		credential Access
		want       string
	}{
		{Access{}, "No Sudo"},
		{Access{HasSudo: true}, "Sudo"},
		{Access{SudoNoPass: true}, "Sudo NOPASSWD"},
		{Access{HasSudo: true, SudoNoPass: true}, "Sudo NOPASSWD"},
		{Access{IsRoot: true, HasSudo: true, SudoNoPass: true}, "Root"},
	} {
		if got := test.credential.PrivilegeLabel(); got != test.want {
			t.Fatalf("privilege label=%q, want %q", got, test.want)
		}
	}
}

func TestSecretFormattingAndJSONAreAlwaysRedacted(t *testing.T) {
	const raw = "should-never-be-formatted"
	secret := Secret(raw)
	for _, formatted := range []string{
		fmt.Sprintf("%s", secret),
		fmt.Sprintf("%q", secret),
		fmt.Sprintf("%v", secret),
		fmt.Sprintf("%#v", secret),
	} {
		if strings.Contains(formatted, raw) || !strings.Contains(formatted, "[REDACTED]") {
			t.Fatalf("unsafe secret formatting: %q", formatted)
		}
	}
	encoded, err := json.Marshal(struct { //nolint:gosec // This test proves that Secret JSON output is redacted.
		Secret Secret `json:"secret"`
	}{Secret: secret})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), raw) || !strings.Contains(string(encoded), "[REDACTED]") {
		t.Fatalf("unsafe secret JSON: %s", encoded)
	}
	if secret.Reveal() != raw {
		t.Fatal("explicit reveal did not return authentication material")
	}
}

func TestSecretDatabaseConversionRoundTrip(t *testing.T) {
	secret := Secret("database-secret")
	value, err := secret.Value()
	if err != nil {
		t.Fatal(err)
	}
	var scanned Secret
	if err := scanned.Scan(value); err != nil {
		t.Fatal(err)
	}
	if scanned.Reveal() != secret.Reveal() {
		t.Fatalf("secret round trip changed value")
	}
}
