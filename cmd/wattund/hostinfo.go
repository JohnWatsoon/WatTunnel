package main

import (
	"sync/atomic"

	"github.com/JohnWatsoon/WatTunnel/internal/sysutil"
	"github.com/JohnWatsoon/WatTunnel/wat"
)

// engineTunnel holds the active logical tunnel name reported in scepter.hello (for single-tunnel mode).
// In multi-tunnel daemon mode each tunnel reports its own name through Supervisor or TunnelOfConfig.
var engineTunnel atomic.Value

func init() {
	engineTunnel.Store("")
	wat.ScepterHostInfo = func() map[string]any {
		h := sysutil.ReadHostMetrics()
		tun, _ := engineTunnel.Load().(string)
		return map[string]any{
			"load1":    h.Load1,
			"cpus":     h.CPUs,
			"mem_pct":  h.MemPct,
			"disk_pct": h.DiskPct,
			"uptime_s": h.Uptime,
			"ip":       sysutil.OwnPublicIP(),
			"tunnel":   tun,
		}
	}
}
