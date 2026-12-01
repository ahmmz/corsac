package cmd

import (
	"bytes"
	"testing"
)

func TestRunSprayWithoutCredentials(t *testing.T) {
	discoverDeleteTestStore(t)
	var out, status bytes.Buffer
	command := deletionTestCommand(&out)
	command.SetErr(&status)

	err := runSpray(command, nil)
	if want := "no credentials available"; err == nil || err.Error() != want {
		t.Fatalf("error = %v, want %q", err, want)
	}
	if !isReported(err) {
		t.Errorf("isReported(%v) = false, want true: the command prints its own message", err)
	}
	const wantStatus = "x No credentials stored\n" +
		`> Add one with "corsac credential add <user> <secret-or-key>" or import with "corsac credential import <path>"` + "\n"
	if got := status.String(); got != wantStatus {
		t.Errorf("status output = %q, want %q", got, wantStatus)
	}
}
