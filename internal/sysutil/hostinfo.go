package sysutil

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// HostMetrics holds lightweight /proc host resource readings shared by wattund and the web panel.
type HostMetrics struct {
	CPUs    int
	Uptime  int64
	Load1   float64
	MemPct  float64
	DiskPct float64
}

// ReadHostMetrics reads uptime, load average, CPU count, memory percentage, and root disk usage.
func ReadHostMetrics() HostMetrics {
	var h HostMetrics
	h.CPUs = runtime.NumCPU()
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		f, _ := strconv.ParseFloat(strings.Fields(string(b) + " 0")[0], 64)
		h.Uptime = int64(f)
	}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		h.Load1, _ = strconv.ParseFloat(strings.Fields(string(b) + " 0")[0], 64)
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		var total, avail float64
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(l)
			if len(f) < 2 {
				continue
			}
			v, _ := strconv.ParseFloat(f[1], 64)
			switch f[0] {
			case "MemTotal:":
				total = v
			case "MemAvailable:":
				avail = v
			}
		}
		if total > 0 {
			h.MemPct = (total - avail) * 100 / total
		}
	}
	h.DiskPct = DiskUsedPct("/")
	return h
}

// TunnelOfConfig derives the logical parent tunnel name from a config path.
// A companion -e-SHAPE or -r half is reported under its parent's name.
func TunnelOfConfig(path string) string {
	n := strings.TrimSuffix(filepath.Base(path), ".yml")
	if i := strings.Index(n, "-e-"); i > 0 {
		return n[:i]
	}
	if p, ok := strings.CutSuffix(n, "-r"); ok {
		if _, err := os.Stat(filepath.Join(filepath.Dir(path), p+".yml")); err == nil {
			return p
		}
	}
	return n
}
