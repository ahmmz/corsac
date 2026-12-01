package shell

import (
	_ "embed"
)

// DefaultInitScript is the built-in shell init script used when no custom one is
// provided. The {{PORT}} placeholder is replaced with the actual port.
//
//go:embed corsacrc.sh
var DefaultInitScript string
