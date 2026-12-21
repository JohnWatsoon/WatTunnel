//go:build !linux

package sysutil

// DiskUsedPct returns 0 off Linux.
func DiskUsedPct(string) float64 { return 0 }
