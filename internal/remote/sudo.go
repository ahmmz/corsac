package remote

import (
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/ahmmz/corsac/internal/credential"
)

// Command contains the command text sent to the remote shell and
// optional data supplied through the SSH session's standard input.
type Command struct {
	Text  string
	Stdin string
}

func ApplyCommand(session *ssh.Session, command Command) string {
	if command.Stdin != "" {
		session.Stdin = strings.NewReader(command.Stdin)
	}
	return command.Text
}

// ShellQuote returns one POSIX-shell argument. It must be used for data values,
// such as paths, that are inserted into a remote command.
func ShellQuote(value string) string {
	if value == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

// ShellQuoteGlob quotes the literal portions of a shell glob while retaining
// only the glob operators supported by collection profiles.
func ShellQuoteGlob(pattern string) string {
	var command, literal strings.Builder
	flushLiteral := func() {
		if literal.Len() == 0 {
			return
		}
		command.WriteString(ShellQuote(literal.String()))
		literal.Reset()
	}
	for _, char := range pattern {
		switch char {
		case '*', '?', '[', ']':
			flushLiteral()
			command.WriteRune(char)
		default:
			literal.WriteRune(char)
		}
	}
	flushLiteral()
	if command.Len() == 0 {
		return "''"
	}
	return command.String()
}

// ShouldUseSudo returns true when sudo is available and the user is not already
// root, so operations run with maximum privilege. The RequiredPrivilege field is
// only for skipping operations when privileges are insufficient.
func ShouldUseSudo(access *credential.Access) bool {
	return !access.IsRoot && access.HasSudo
}

// BuildSudoCommand runs the complete operation in a POSIX shell under sudo.
// Password input is kept separate from the command text.
func BuildSudoCommand(command, credType, secret string, sudoNoPasswd bool) (Command, bool) {
	prepared := Command{Text: command}
	if sudoNoPasswd {
		prepared.Text = "sudo -n -- /bin/sh -c " + ShellQuote(command)
		return prepared, true
	}
	if credType != "password" || secret == "" {
		return prepared, false
	}
	prepared.Text = "sudo -S -p '' -- /bin/sh -c " + ShellQuote(command)
	prepared.Stdin = secret + "\n"
	return prepared, true
}
