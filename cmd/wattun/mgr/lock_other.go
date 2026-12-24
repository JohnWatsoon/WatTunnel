//go:build !linux

package mgr

import (
	"os"
	"time"
)

func lockFile(string) bool                    { return true }
func lockFileWait(string, time.Duration) bool { return true }
func flockFile(string) (*os.File, bool)       { return nil, true }
