package main

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/JohnWatsoon/WatTunnel/cmd/wattun/mgr"
	"github.com/JohnWatsoon/WatTunnel/internal/sysutil"
	"github.com/JohnWatsoon/WatTunnel/wat"
)

func init() {
	mgr.ScepterSockCall = sysutil.ScepterCallSock
}

func findEngineBin() string {
	if v := os.Getenv("WAT_ENGINE_BIN"); v != "" {
		return v
	}
	if exe, err := os.Executable(); err == nil {
		sib := filepath.Join(filepath.Dir(exe), "wattund")
		if _, err := os.Stat(sib); err == nil {
			return sib
		}
	}
	if _, err := os.Stat("/usr/local/bin/wattund"); err == nil {
		return "/usr/local/bin/wattund"
	}
	if p, err := exec.LookPath("wattund"); err == nil {
		return p
	}
	return ""
}

func main() {
	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "-version", "--version":
			fmt.Println("wattun " + wat.Version)
			return
		case "-panel", "--panel":
			if len(args) < 2 || strings.TrimSpace(args[1]) == "" {
				log.Fatal("-panel requires a config file path")
			}
			log.Fatal(runPanel(args[1]))
		}
		if strings.HasPrefix(args[0], "-panel=") {
			log.Fatal(runPanel(strings.TrimPrefix(args[0], "-panel=")))
		}
		if strings.HasPrefix(args[0], "--panel=") {
			log.Fatal(runPanel(strings.TrimPrefix(args[0], "--panel=")))
		}
		// Backward compatibility: forward engine flags directly to wattund.
		if strings.HasPrefix(args[0], "-") && args[0] != "-h" && args[0] != "--help" && args[0] != "help" {
			eng := findEngineBin()
			if eng == "" {
				fmt.Fprintln(os.Stderr, "wattun: wattund engine binary is not installed (expected next to wattun or in /usr/local/bin/wattund)")
				os.Exit(1)
			}
			if err := execEngine(eng, args); err != nil {
				fmt.Fprintf(os.Stderr, "wattun: exec %s: %v\n", eng, err)
				os.Exit(1)
			}
			return
		}
	}
	os.Exit(mgr.Run(args))
}
