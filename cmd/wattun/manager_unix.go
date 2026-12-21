//go:build !windows

package main

import (
	"os"
	"strings"

	"github.com/JohnWatsoon/WatTunnel/cmd/wattun/mgr"
)

// runManager makes `wattun` the one command users need: with no arguments, or a first argument that is not a flag
// (`wattun heal`, `wattun daemon status`), it opens the Go manager. Every engine invocation (`-config`, `-daemon`,
// `-version`, `-panel`, `-update-job`) passes flags, so it returns straight to main().
func runManager() {
	if len(os.Args) > 1 && strings.HasPrefix(os.Args[1], "-") {
		return
	}
	os.Exit(mgr.Run(os.Args[1:]))
}
