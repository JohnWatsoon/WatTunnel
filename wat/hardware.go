package wat

import (
	"runtime"
	"sync"
)

type HardwareTier string

const (
	TierLean     HardwareTier = "lean"
	TierStandard HardwareTier = "standard"
	TierHighPerf HardwareTier = "highperf"
)

type HardwareProfile struct {
	NumCPU           int
	TotalRAMMB       int
	Tier             HardwareTier
	DefaultPoolConns int
	DefaultSessions  int
	WinCap           uint64
	MaxSessionWin    uint64
	PoolLowat        int
	SockBuf          int
}

var (
	hostProfileOnce sync.Once
	hostProfile     HardwareProfile
)

// HostProfile caches startup resources; Go parallelism may round up CPU quotas.
func HostProfile() HardwareProfile {
	hostProfileOnce.Do(func() {
		cpus := min(runtime.NumCPU(), runtime.GOMAXPROCS(0))
		hostProfile = profileForResources(cpus, totalSystemRAMMB())
	})
	return hostProfile
}

func sockBufSize() int {
	if n := HostProfile().SockBuf; n > 0 {
		return n
	}
	return 1 << 20
}

func profileForResources(cpus, ram int) HardwareProfile {
	cpus = max(1, cpus)
	ram = max(0, ram)
	tier := TierStandard
	if ram <= 2560 || cpus <= 1 {
		tier = TierLean
	} else if ram >= 3500 && cpus >= 2 {
		tier = TierHighPerf
	}

	conns := 8
	sessions := 1
	winCap := uint64(8 << 20)
	maxSessWin := uint64(48 << 20)
	lowat := 128 << 10
	sockBuf := 2 << 20

	switch tier {
	case TierLean:
		conns = 4
		sessions = 1
		winCap = 4 << 20 // Pin to the base window to bound per-stream buffering.
		maxSessWin = 24 << 20
		lowat = 64 << 10
		sockBuf = 1 << 20
	case TierStandard:
		conns = 8
		sessions = 1
		winCap = 8 << 20
		maxSessWin = 48 << 20
		lowat = 128 << 10
		sockBuf = 2 << 20
	case TierHighPerf:
		conns = 16
		if cpus >= 4 {
			conns = 24
		}
		sessions = 2 // 4 sessions on one pair: 147 MB/s, 2 sessions: 261 (their pacers read each other's queue, 3.2.0)
		winCap = 16 << 20
		maxSessWin = 96 << 20
		lowat = 256 << 10
		sockBuf = 4 << 20
	}

	return HardwareProfile{
		NumCPU:           cpus,
		TotalRAMMB:       ram,
		Tier:             tier,
		DefaultPoolConns: conns,
		DefaultSessions:  sessions,
		WinCap:           winCap,
		MaxSessionWin:    maxSessWin,
		PoolLowat:        lowat,
		SockBuf:          sockBuf,
	}
}
