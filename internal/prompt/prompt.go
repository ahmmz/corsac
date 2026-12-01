package prompt

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

var ErrNonInteractive = errors.New("prompt requires an interactive terminal")

type Reader interface {
	Interactive() bool
	Text(label, defaultValue string) (string, error)
	Confirm(label string) (bool, error)
	Secret(label string) ([]byte, error)
}

type Prompter interface {
	Prompt(label, hint string) error
}

type Options struct {
	Interactive bool
	ReadSecret  func() ([]byte, error)
	Prompter    Prompter
}

type Terminal struct {
	input       *bufio.Reader
	output      io.Writer
	interactive bool
	readSecret  func() ([]byte, error)
	prompter    Prompter
}

func Auto(input io.Reader, output io.Writer, prompter Prompter) *Terminal {
	options := Options{Prompter: prompter}
	inputFile, inputOK := input.(*os.File)
	outputFile, outputOK := output.(*os.File)
	if inputOK && outputOK && term.IsTerminal(int(inputFile.Fd())) && term.IsTerminal(int(outputFile.Fd())) {
		options.Interactive = true
		options.ReadSecret = func() ([]byte, error) {
			return term.ReadPassword(int(inputFile.Fd()))
		}
	}
	return New(input, output, options)
}

func New(input io.Reader, output io.Writer, options Options) *Terminal {
	if input == nil {
		input = strings.NewReader("")
	}
	if output == nil {
		output = io.Discard
	}
	return &Terminal{
		input:       bufio.NewReader(input),
		output:      output,
		interactive: options.Interactive,
		readSecret:  options.ReadSecret,
		prompter:    options.Prompter,
	}
}

func (t *Terminal) Interactive() bool {
	return t.interactive
}

func (t *Terminal) Text(label, defaultValue string) (string, error) {
	if !t.interactive {
		return "", ErrNonInteractive
	}
	hint := ""
	if defaultValue != "" {
		hint = "[" + defaultValue + "]"
	}
	if err := t.writePrompt(label, hint); err != nil {
		return "", fmt.Errorf("write prompt: %w", err)
	}
	value, err := t.input.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read prompt: %w", err)
	}
	if errors.Is(err, io.EOF) && value == "" {
		return "", io.EOF
	}
	value = strings.TrimSpace(value)
	if value == "" {
		value = defaultValue
	}
	return value, nil
}

// Confirm asks a yes/no question. The default is no: only "y" or "yes" returns
// true. It requires an interactive terminal.
func (t *Terminal) Confirm(label string) (bool, error) {
	if !t.interactive {
		return false, ErrNonInteractive
	}
	if err := t.writePrompt(label, "[y/N]"); err != nil {
		return false, fmt.Errorf("write prompt: %w", err)
	}
	value, err := t.input.ReadString('\n')
	if err != nil {
		return false, fmt.Errorf("read prompt: %w", err)
	}
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "y", "yes":
		return true, nil
	default:
		return false, nil
	}
}

func (t *Terminal) Secret(label string) ([]byte, error) {
	if !t.interactive || t.readSecret == nil {
		return nil, ErrNonInteractive
	}
	if err := t.writePrompt(label, "(input hidden)"); err != nil {
		return nil, fmt.Errorf("write prompt: %w", err)
	}
	value, err := t.readSecret()
	if _, writeErr := fmt.Fprintln(t.output); writeErr != nil && err == nil {
		err = fmt.Errorf("finish prompt: %w", writeErr)
	}
	if err != nil {
		return nil, fmt.Errorf("read secret: %w", err)
	}
	return value, nil
}

func (t *Terminal) writePrompt(label, hint string) error {
	if t.prompter != nil {
		return t.prompter.Prompt(label, hint)
	}
	text := sanitize(label)
	if hint != "" {
		text += " " + sanitize(hint)
	}
	_, err := fmt.Fprintf(t.output, "%s: ", text)
	return err
}

func sanitize(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
		}
	}
	return b.String()
}
