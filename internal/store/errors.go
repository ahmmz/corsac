package store

import (
	"fmt"
)

// wrapErr annotates err with a message using the stdlib %w verb. It returns nil
// when err is nil, so a successful operation never returns a wrapped nil.
func wrapErr(err error, message string) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", message, err)
}
