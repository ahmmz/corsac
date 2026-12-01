package main

import (
	"os"

	"github.com/ahmmz/corsac/cmd"
)

func main() {
	if err := cmd.Execute(); err != nil {
		os.Exit(cmd.ExitCode(err))
	}
}
