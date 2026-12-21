//go:build !linux

package mgr

import "time"

func lockFile(string) bool                    { return true }
func lockFileWait(string, time.Duration) bool { return true }
