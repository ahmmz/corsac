// Package render formats application data with terminal components.
package render

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/charmbracelet/x/ansi"
	"golang.org/x/term"
)

const defaultWidth = 80
const timestampLayout = "2006-01-02 15:04:05"

type terminalContextKey struct{}

func WithTerminal(ctx context.Context, p *Terminal) context.Context {
	return context.WithValue(ctx, terminalContextKey{}, p)
}

func FromContext(ctx context.Context) (*Terminal, bool) {
	if ctx == nil {
		return nil, false
	}
	p, ok := ctx.Value(terminalContextKey{}).(*Terminal)
	return p, ok && p != nil
}

type capabilities struct {
	Interactive bool
	Color       bool
	Unicode     bool
	Width       int
}

type testOptions struct {
	Interactive bool
	Color       bool
	Unicode     bool
	Width       int
	Quiet       bool
	Verbose     bool
}

type stream struct {
	writer       io.Writer
	width        int
	interactive  bool
	color        bool
	colorCapable bool
	unicode      bool
	theme        theme
	symbols      symbols
	err          error
}

func newStream(writer io.Writer, caps capabilities) stream {
	width := caps.Width
	if width <= 0 {
		width = defaultWidth
	}
	return stream{
		writer:       writer,
		width:        width,
		interactive:  caps.Interactive,
		color:        caps.Color,
		colorCapable: caps.Color,
		unicode:      caps.Unicode,
		theme:        pickTheme(caps.Color),
		symbols:      pickSymbols(caps.Unicode),
	}
}

func (s *stream) currentWidth() int {
	if file, ok := s.writer.(*os.File); ok {
		if width, _, err := term.GetSize(int(file.Fd())); err == nil && width > 0 {
			return width
		}
	}
	if s.width > 0 {
		return s.width
	}
	return defaultWidth
}

func (s *stream) setColor(enabled bool) {
	s.color = enabled && s.colorCapable
	s.theme = pickTheme(s.color)
}

// Terminal writes formatted command results and status messages to separate streams.
type Terminal struct {
	result            stream
	status            stream
	quiet             bool
	verbose           bool
	mu                sync.Mutex
	progressStop      chan struct{}
	progressDone      chan struct{}
	latestProgress    Progress
	progressActive    bool
	progressLines     int
	hasResult         bool
	lastResultBlank   bool
	bannerShown       bool
	sprayResultsShown bool
	spinnerIdx        int
}

// Auto creates a Terminal with auto-detected capabilities for stdout and stderr.
func Auto(result, status io.Writer, quiet bool) *Terminal {
	if result == nil {
		result = os.Stdout
	}
	if status == nil {
		status = os.Stderr
	}
	return &Terminal{
		result: newStream(result, detectCapabilities(result)),
		status: newStream(status, detectCapabilities(status)),
		quiet:  quiet,
	}
}

func newTest(result, status io.Writer, caps capabilities) *Terminal {
	return newTestTerminalWithOptions(result, status, testOptions{
		Interactive: caps.Interactive,
		Color:       caps.Color,
		Unicode:     caps.Unicode,
		Width:       caps.Width,
	})
}

// NewTestTerminal returns a Terminal with fixed terminal capabilities for tests.
func NewTestTerminal(result, status io.Writer, color, interactive bool, width int) *Terminal {
	return newTestTerminalWithOptions(result, status, testOptions{
		Interactive: interactive,
		Color:       color,
		Unicode:     interactive || color,
		Width:       width,
	})
}

func newTestTerminalWithOptions(result, status io.Writer, opts testOptions) *Terminal {
	if result == nil {
		result = io.Discard
	}
	if status == nil {
		status = io.Discard
	}
	caps := capabilities{
		Interactive: opts.Interactive,
		Color:       opts.Color,
		Unicode:     opts.Unicode,
		Width:       opts.Width,
	}
	return &Terminal{
		result:  newStream(result, caps),
		status:  newStream(status, caps),
		quiet:   opts.Quiet,
		verbose: opts.Verbose,
	}
}

func detectCapabilities(w io.Writer) capabilities {
	caps := capabilities{Width: defaultWidth}
	file, ok := w.(*os.File)
	if !ok || !term.IsTerminal(int(file.Fd())) {
		return caps
	}

	caps.Interactive = true
	dumb := os.Getenv("TERM") == "dumb"
	noColor := os.Getenv("NO_COLOR") != ""
	caps.Color = !dumb && !noColor
	caps.Unicode = !dumb && supportsUnicode()
	if width, _, err := term.GetSize(int(file.Fd())); err == nil && width > 0 {
		caps.Width = width
	}
	return caps
}

func supportsUnicode() bool {
	if os.Getenv("TERM") == "linux" {
		return false
	}
	for _, variable := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if locale := os.Getenv(variable); locale != "" {
			locale = strings.ToUpper(locale)
			return strings.Contains(locale, "UTF-8") || strings.Contains(locale, "UTF8")
		}
	}
	return false
}

func (p *Terminal) ResultWriter() io.Writer {
	if p.result.writer != nil {
		return p.result.writer
	}
	return os.Stdout
}

func (p *Terminal) StatusWriter() io.Writer {
	if p.status.writer != nil {
		return p.status.writer
	}
	return os.Stderr
}

func (p *Terminal) ResultInteractive() bool {
	return p.result.interactive
}

func (p *Terminal) StatusInteractive() bool {
	return p.status.interactive
}

func (p *Terminal) ResultWidth() int {
	return p.result.currentWidth()
}

func (p *Terminal) width() int {
	return p.result.currentWidth()
}

func (p *Terminal) statusWidth() int {
	return p.status.currentWidth()
}

func (p *Terminal) StatusColor() bool {
	return p.status.color
}

// SetColor applies the user's color preference independently to each stream.
func (p *Terminal) SetColor(enabled bool) {
	p.result.setColor(enabled)
	p.status.setColor(enabled)
}

func (p *Terminal) Quiet() bool {
	return p.quiet
}

func (p *Terminal) SetQuiet(quiet bool) {
	p.quiet = quiet
}

func (p *Terminal) SetVerbose(verbose bool) {
	p.verbose = verbose
}

func (p *Terminal) Err() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.result.err
}

func (p *Terminal) needsBlankSeparator() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.hasResult && !p.lastResultBlank
}

func (p *Terminal) writeResult(text string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.result.color {
		text = ansi.Strip(text)
	}
	if text == "" || text == "\n" && (!p.hasResult || p.lastResultBlank) {
		return
	}
	p.clearProgressLocked()
	p.hasResult = true
	p.lastResultBlank = text == "\n" || strings.HasSuffix(text, "\n\n")
	if p.result.writer != nil {
		if _, err := p.result.writer.Write([]byte(text)); err != nil && p.result.err == nil {
			p.result.err = err
		}
	}
	if p.status.interactive && p.progressStop != nil && !p.quiet && p.status.err == nil {
		p.drawProgressLocked()
	}
}

func (p *Terminal) writeStatus(text string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.status.color {
		text = ansi.Strip(text)
	}
	p.clearProgressLocked()
	if p.status.writer != nil {
		if _, err := p.status.writer.Write([]byte(text)); err != nil && p.status.err == nil {
			p.status.err = err
		}
	}
	if p.result.interactive && p.status.interactive && text != "" {
		p.hasResult = true
		p.lastResultBlank = text == "\n" || strings.HasSuffix(text, "\n\n")
	}
	if p.status.interactive && p.progressStop != nil && !p.quiet && p.status.err == nil {
		p.drawProgressLocked()
	}
}

func (p *Terminal) Prompt(label, hint string) error {
	prefix := ""
	if p.status.interactive {
		prefix = "  " + p.status.theme.Title.Render(p.status.symbols.Question+" ")
	}
	text := prefix + p.status.theme.Body.Bold(true).Render(sanitize(label))
	if hint != "" {
		text += " " + p.status.theme.Muted.Render(sanitize(hint))
	}
	if !p.status.color {
		text = ansi.Strip(text)
	}
	_, err := fmt.Fprintf(p.StatusWriter(), "%s: ", text)
	return err
}

func (p *Terminal) JSON(v any) error {
	enc := json.NewEncoder(p.ResultWriter())
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
