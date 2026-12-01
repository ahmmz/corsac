package prompt

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

func TestTextUsesDefaultAndPreservesSpaces(t *testing.T) {
	var output bytes.Buffer
	p := New(strings.NewReader("\nmultiple words here\n"), &output, Options{Interactive: true})
	value, err := p.Text("Source host", "local")
	if err != nil || value != "local" {
		t.Fatalf("default text = %q, %v", value, err)
	}
	value, err = p.Text("Notes", "")
	if err != nil || value != "multiple words here" {
		t.Fatalf("notes = %q, %v", value, err)
	}
	if !strings.Contains(output.String(), "Source host [local]:") {
		t.Fatalf("prompt omitted default: %q", output.String())
	}
}

func TestSecretUsesInjectedReaderWithoutEcho(t *testing.T) {
	var output bytes.Buffer
	p := New(nil, &output, Options{
		Interactive: true,
		ReadSecret:  func() ([]byte, error) { return []byte("private-value"), nil },
	})
	value, err := p.Secret("Passphrase")
	if err != nil || string(value) != "private-value" {
		t.Fatalf("secret = %q, %v", value, err)
	}
	if strings.Contains(output.String(), "private-value") {
		t.Fatalf("secret was echoed: %q", output.String())
	}
}

func TestNonInteractivePromptIsRejected(t *testing.T) {
	p := New(nil, nil, Options{})
	if _, err := p.Text("Value", ""); !errors.Is(err, ErrNonInteractive) {
		t.Fatalf("text error = %v", err)
	}
	if _, err := p.Secret("Secret"); !errors.Is(err, ErrNonInteractive) {
		t.Fatalf("secret error = %v", err)
	}
	if _, err := p.Confirm("Delete records?"); !errors.Is(err, ErrNonInteractive) {
		t.Fatalf("confirmation error = %v", err)
	}
}

func TestConfirmRequiresCompleteAnswerAndDefaultsToNo(t *testing.T) {
	for _, test := range []struct {
		input    string
		accepted bool
		eof      bool
	}{
		{"y\n", true, false}, {" YES \n", true, false},
		{"\n", false, false}, {"no\n", false, false}, {"invalid\n", false, false},
		{"", false, true}, {"yes", false, true},
	} {
		t.Run(test.input, func(t *testing.T) {
			var output bytes.Buffer
			p := New(strings.NewReader(test.input), &output, Options{Interactive: true})
			accepted, err := p.Confirm("Delete records?")
			if accepted != test.accepted || (test.eof && !errors.Is(err, io.EOF)) || (!test.eof && err != nil) {
				t.Fatalf("accepted = %v, error = %v", accepted, err)
			}
			if output.String() != "Delete records? [y/N]: " {
				t.Fatalf("unexpected prompt: %q", output.String())
			}
		})
	}
}

type testPrompter struct {
	output io.Writer
	err    error
}

func (tp testPrompter) Prompt(label, hint string) error {
	if tp.err != nil {
		return tp.err
	}
	text := label
	if hint != "" {
		text += " " + hint
	}
	_, err := fmt.Fprintf(tp.output, "%s: ", text)
	return err
}

func TestStyledPromptsPreserveInputAndSecretSemantics(t *testing.T) {
	var output bytes.Buffer
	tp := testPrompter{output: &output}
	p := New(strings.NewReader("\nYES\n"), &output, Options{
		Interactive: true, Prompter: tp,
		ReadSecret: func() ([]byte, error) { return []byte("unprinted-passphrase"), nil },
	})
	if value, err := p.Text("Source host", "local"); err != nil || value != "local" {
		t.Fatalf("styled default = %q, %v", value, err)
	}
	if accepted, err := p.Confirm("Delete records?"); err != nil || !accepted {
		t.Fatalf("styled confirmation = %v, %v", accepted, err)
	}
	if secret, err := p.Secret("Passphrase"); err != nil || string(secret) != "unprinted-passphrase" {
		t.Fatalf("styled secret failed: %v", err)
	}
	if got := output.String(); strings.Contains(got, "unprinted-passphrase") || !strings.Contains(got, "(input hidden): ") || !strings.Contains(got, "[y/N]: ") {
		t.Fatalf("prompt guidance or secret visibility incorrect: %q", got)
	}
}

func TestStyledConfirmationStillRejectsIncompleteAnswer(t *testing.T) {
	for _, input := range []string{"", "yes"} {
		var output bytes.Buffer
		tp := testPrompter{output: &output}
		p := New(strings.NewReader(input), &output, Options{Interactive: true, Prompter: tp})
		if accepted, err := p.Confirm("Delete records?"); accepted || !errors.Is(err, io.EOF) {
			t.Fatalf("input %q accepted=%v error=%v", input, accepted, err)
		}
	}
}

func TestPromptWriteFailurePreventsSecretRead(t *testing.T) {
	read := false
	failure := errors.New("prompt output failed")
	tp := testPrompter{err: failure}
	p := New(nil, io.Discard, Options{Interactive: true, Prompter: tp, ReadSecret: func() ([]byte, error) {
		read = true
		return nil, nil
	}})
	if _, err := p.Secret("Passphrase"); !errors.Is(err, failure) || read {
		t.Fatalf("prompt error=%v secret reader called=%v", err, read)
	}
}
