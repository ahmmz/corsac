package remote

import (
	"strings"
	"testing"
)

func TestShellQuote(t *testing.T) {
	value := "a b'; $(touch /tmp/bad)"
	quoted := ShellQuote(value)
	if quoted != `'a b'"'"'; $(touch /tmp/bad)'` {
		t.Fatalf("unexpected quoted value: %s", quoted)
	}
}

func TestShellQuoteGlobKeepsOperatorsAndQuotesShellSyntax(t *testing.T) {
	quoted := ShellQuoteGlob("/tmp/a b*;$(bad)?.[ch]")
	const expected = `'/tmp/a b'*';$(bad)'?'.'['ch']`
	if quoted != expected {
		t.Fatalf("unexpected quoted glob:\nwant: %s\n got: %s", expected, quoted)
	}
}

func TestBuildSudoCommandKeepsPasswordOutOfText(t *testing.T) {
	inputMarker := "p'ass;word\nnext"
	command, ok := BuildSudoCommand("printf '%s' hello | wc -c", "password", inputMarker, false)
	if !ok {
		t.Fatal("password sudo command was rejected")
	}
	if strings.Contains(command.Text, inputMarker) || strings.Contains(command.Text, "p'ass") {
		t.Fatalf("secret leaked into command text: %s", command.Text)
	}
	if command.Stdin != inputMarker+"\n" {
		t.Fatalf("password was not prepared as stdin")
	}
	if strings.Contains(command.Text, "bash") || !strings.Contains(command.Text, "/bin/sh -c") {
		t.Fatalf("command is not POSIX-shell based: %s", command.Text)
	}
}

func TestBuildSudoCommandRequiresPasswordCredential(t *testing.T) {
	command, ok := BuildSudoCommand("id", "key", "private key", false)
	if ok || command.Text != "id" || command.Stdin != "" {
		t.Fatalf("key credential unexpectedly prepared for password sudo: %#v, %v", command, ok)
	}
}
