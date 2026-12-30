package main

// The web panel's data comes from the manager's own functions (cmd/wattun/mgr), so the panel shows exactly what
// the console shows (AGENTS.md, "Every feature reaches every surface"). Kharej is read through the pairing with the
// same scepter commands the cockpit uses; the pairing's caps decide what answers.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/JohnWatsoon/WatTunnel/cmd/wattun/mgr"
	"github.com/JohnWatsoon/WatTunnel/cmd/wattun/panel"
	"github.com/JohnWatsoon/WatTunnel/internal/sysutil"
	"github.com/JohnWatsoon/WatTunnel/wat"
)

func runPanel(ctx context.Context, file string) error {
	if err := mgr.InitPaths(); err != nil {
		return err
	}
	mgr.WireSystem() // the real public-IP, port and firewall helpers (only the manager's Run wired them before)
	return panel.RunContext(ctx, file, mgrBackend{})
}

type mgrBackend struct{}

func (mgrBackend) Host() panel.Host {
	h := panel.Host{Version: wat.Version, IP: mgr.PublicIPCached(), IP6: sysutil.PublicIPv6(), Role: mgr.ServerSide()}
	h.Name, _ = os.Hostname()
	hostRes(&h)
	h.ClockNTP = clockSynced()
	h.CPUPct, h.WatCPUPct, h.WatMemMB, h.WatProcs = cpuUse()
	if di := mgr.DaemonStatusInfo(); di.Active {
		h.EngineMode = "single"
		h.DaemonStale = di.Stale
		h.DaemonRunning = di.Running
		h.DaemonTunnels = di.Tunnels
	} else {
		h.EngineMode = "per-unit"
	}
	return h
}

// cpuUse is the machine's CPU use and wattun's share since the last sample, from /proc: the busy jiffies of
// /proc/stat, and utime+stime of every process whose command is wattun (tunnels, the panel, heal), with their RSS.
// A Kharej often runs other heavy services (xray, panels, bots); this tells the owner which part is ours.
//
// Samples are rate-limited to at least minCPUSample (2 s) and minCPUJiffies (50): without a minimum window,
// back-to-back callers (/api/overview + SSE refresh + /api/updates on the panel, or concurrent scepter.hello
// calls across tunnels inside wattund.service) divide by 1-5 jiffies while the process itself is busy handling
// the request and produce phantom 90-100% CPU spikes (5.0.0).
const (
	minCPUSample  = 2 * time.Second
	minCPUJiffies = 50.0
)

var cpuPrev struct {
	sync.Mutex
	at          time.Time
	busy, total float64
	wat         map[int]float64
	lastCPU     float64
	lastWat     float64
	lastMem     float64
	lastProcs   int
	hasSample   bool
}

func readProcCPU() (busy, total, memMB float64, procs int, cur map[int]float64, ok bool) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, 0, 0, nil, false
	}
	line := strings.SplitN(string(b), "\n", 2)[0]
	for i, f := range strings.Fields(line)[1:] {
		v, _ := strconv.ParseFloat(f, 64)
		total += v
		if i != 3 && i != 4 { // idle, iowait
			busy += v
		}
	}
	cur = map[int]float64{}
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		st, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		s := string(st)
		o, c := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
		if o < 0 || c < o {
			continue
		}
		comm := s[o+1 : c]
		if comm != "wattun" && comm != "wattund" {
			continue
		}
		f := strings.Fields(s[c+1:]) // f[0] is the state; utime, stime are fields 14, 15 of the line
		if len(f) < 22 {
			continue
		}
		u, _ := strconv.ParseFloat(f[11], 64)
		k, _ := strconv.ParseFloat(f[12], 64)
		rss, _ := strconv.ParseFloat(f[21], 64)
		cur[pid] = u + k
		memMB += rss * float64(os.Getpagesize()) / (1 << 20)
		procs++
	}
	return busy, total, memMB, procs, cur, true
}

func cpuUse() (cpu, wat, memMB float64, procs int) {
	return cpuUseSample(time.Now(), readProcCPU)
}

func cpuUseSample(now time.Time, readFn func() (busy, total, memMB float64, procs int, cur map[int]float64, ok bool)) (cpu, wat, memMB float64, procs int) {
	cpuPrev.Lock()
	defer cpuPrev.Unlock()
	if !cpuPrev.at.IsZero() && now.Sub(cpuPrev.at) < minCPUSample {
		if cpuPrev.hasSample {
			return cpuPrev.lastCPU, cpuPrev.lastWat, cpuPrev.lastMem, cpuPrev.lastProcs
		}
		return -1, -1, cpuPrev.lastMem, cpuPrev.lastProcs
	}
	busy, total, mem, pr, cur, ok := readFn()
	if !ok {
		return -1, -1, 0, 0
	}
	cpu, wat = -1, -1
	if cpuPrev.total > 0 {
		dt := total - cpuPrev.total
		if dt >= minCPUJiffies {
			cpu = (busy - cpuPrev.busy) / dt * 100
			if cpu < 0 {
				cpu = 0
			} else if cpu > 100 {
				cpu = 100
			}
			var w float64
			for pid, t := range cur {
				if p, ok := cpuPrev.wat[pid]; ok && t >= p {
					w += t - p
				}
			}
			// /proc/stat sums every core; a process's jiffies are per process: both share USER_HZ
			wat = w / dt * 100
			if wat < 0 {
				wat = 0
			} else if wat > cpu {
				wat = cpu
			}
			cpuPrev.lastCPU, cpuPrev.lastWat, cpuPrev.hasSample = cpu, wat, true
			cpuPrev.busy, cpuPrev.total, cpuPrev.wat, cpuPrev.at = busy, total, cur, now
		} else if cpuPrev.hasSample {
			// Clock advanced but too few jiffies elapsed to compute a stable ratio; keep last sample.
			cpu, wat = cpuPrev.lastCPU, cpuPrev.lastWat
		}
	} else {
		cpuPrev.busy, cpuPrev.total, cpuPrev.wat, cpuPrev.at = busy, total, cur, now
	}
	cpuPrev.lastMem, cpuPrev.lastProcs = mem, pr
	return cpu, wat, mem, pr
}

// hostRes fills the cheap /proc numbers.
func hostRes(h *panel.Host) {
	m := sysutil.ReadHostMetrics()
	h.CPUs, h.Uptime, h.Load1, h.DiskPct = m.CPUs, m.Uptime, m.Load1, m.DiskPct
	h.MemPct, h.MemMB, h.SwapPct, h.SwapMB, h.NetRx, h.NetTx = m.MemPct, m.MemMB, m.SwapPct, m.SwapMB, m.NetRx, m.NetTx
}

// hostProcs is the answer of host.procs and of the panel's own process list.
func hostProcs() map[string]any {
	l, n := sysutil.TopProcs(40)
	return map[string]any{"procs": l, "total": n}
}

func (mgrBackend) Procs() map[string]any { return hostProcs() }

func (mgrBackend) LocalIPs() []panel.LocalIP {
	raw := sysutil.LocalNICIPs()
	out := make([]panel.LocalIP, len(raw))
	for i, x := range raw {
		out[i] = panel.LocalIP{IP: x.IP, Iface: x.Iface, Family: x.Family}
	}
	return out
}

// engineTunnel is the tunnel this engine process runs in standalone mode (a companion -e-SHAPE or -r half is
// reported as its parent), sent in scepter.hello so Iran learns its twin's name on Kharej (4.0.11).
// Stored atomically; in single-daemon mode each tunnel installs its own ScepterState.SetHostInfo closure (4.7.0).
var engineTunnel atomic.Value

func setEngineTunnel(name string) { engineTunnel.Store(name) }

func tunnelOfConfig(path string) string { return sysutil.TunnelOfConfig(path) }

func buildScepterHostInfo(tun string) map[string]any {
	var h panel.Host
	hostRes(&h)
	cpu, watCPU, watMem, watProcs := cpuUse()
	// ip (4.0.1): an Iran tunnel with no peer address (reverse, auto-linked) learns which server this is from it.
	// cpu_pct (4.6.7): real /proc/stat CPU utilization so the exit server gauge does not misread Linux loadavg as 100% CPU.
	// daemon (4.7.0): whether this server is running single-daemon mode (wattund.service).
	info := map[string]any{"load1": h.Load1, "cpus": h.CPUs, "mem_pct": h.MemPct, "disk_pct": h.DiskPct, "uptime_s": h.Uptime,
		"ip": mgr.OwnPublicIP(), "ip6": sysutil.PublicIPv6(), // ip6 (5.0.2): what the IPv6 switch dials, "" = none here
		"tunnel": tun, "wat_mem_mb": watMem, "wat_procs": watProcs, "daemon": activeSupervisor() != nil,
		// 5.0.0: swap (-1 = none) and the default interface's byte counters (-1 = unknown), for the panel's history
		"mem_mb": h.MemMB, "swap_pct": h.SwapPct, "swap_mb": h.SwapMB, "net_rx": h.NetRx, "net_tx": h.NetTx}
	if cpu >= 0 {
		info["cpu_pct"] = cpu
		info["wat_cpu_pct"] = watCPU
	}
	return info
}

// Kharej's answer to scepter.hello carries these, so the Iran panel can draw its gauges (3.6.1; an older Kharej
// leaves them out and the card shows none)
func init() {
	engineTunnel.Store("")
	wat.ScepterHostProcs = hostProcs
	wat.ScepterHostInfo = func() map[string]any {
		tun, _ := engineTunnel.Load().(string)
		return buildScepterHostInfo(tun)
	}
}

var (
	ntpMu sync.Mutex
	ntpAt time.Time
	ntpOK bool
)

// clockSynced asks timedatectl at most every 5 minutes: the overview reads Host every 10 s.
func clockSynced() bool {
	ntpMu.Lock()
	defer ntpMu.Unlock()
	if time.Since(ntpAt) > 5*time.Minute {
		out, err := exec.Command("timedatectl", "show", "-p", "NTPSynchronized", "--value").Output()
		ntpOK, ntpAt = err == nil && strings.TrimSpace(string(out)) == "yes", time.Now()
	}
	return ntpOK
}

// Tunnels is read by the 1 s live sampler, the overview and most actions: it is cached for tunnelsTTL and
// reads every unit's state in one systemctl call (see mgr.UnitStates). An action drops the cache (dropTunnels)
// so the page shows a start or stop at once.
func (mgrBackend) Tunnels() []panel.Tunnel {
	tunMu.Lock()
	defer tunMu.Unlock()
	if time.Since(tunAt) < tunnelsTTL {
		return tunCache
	}
	names := mgr.Tunnels()
	unitMap := make(map[string][]string, len(names))
	seenUnit := map[string]bool{}
	units := make([]string, 0, len(names))
	for _, n := range names {
		su := statsUnits(n)
		unitMap[n] = su
		for _, u := range su {
			un := mgr.Unit(u)
			if !seenUnit[un] {
				seenUnit[un] = true
				units = append(units, un)
			}
		}
	}
	st := mgr.UnitStates(units)
	out := make([]panel.Tunnel, 0, len(names))
	metrics := make(map[string][]string, len(names))
	for _, n := range names {
		u := st[mgr.Unit(n)]
		t := panel.Tunnel{
			Name: n, Role: mgr.Role(n), Carrier: mgr.Cfg(n, "carrier"), Reverse: mgr.IsReverse(n),
			Active: u.Active, Enabled: u.Enabled, Paired: mgr.IsPaired(n), Uptime: u.Uptime, Restarts: u.Restarts,
			Auto: fileExists(filepath.Join(mgr.P.Conf, n+".auto")),
		}
		if t.Role == "Iran" {
			t.Peer = mgr.Cfg(n, "peer")
		}
		for _, m := range mgr.YmlMaps(n) {
			t.Ports = append(t.Ports, mgr.SpecHuman(m))
		}
		out = append(out, t)
		// Cache only active unit metrics endpoints (parent + active helpers) so the 1 s sampler never
		// globs disk or polls stopped helpers.
		var addrs []string
		for _, su := range unitMap[n] {
			if !st[mgr.Unit(su)].Active {
				continue
			}
			if a := mgr.Cfg(su, "metrics"); a != "" {
				addrs = append(addrs, a)
			}
		}
		metrics[n] = addrs
	}
	tunCache, tunMetrics, tunAt = out, metrics, time.Now()
	return out
}

const tunnelsTTL = 3 * time.Second

var (
	tunMu      sync.Mutex
	tunAt      time.Time
	tunCache   []panel.Tunnel
	tunMetrics map[string][]string
)

func dropTunnels() {
	tunMu.Lock()
	tunAt = time.Time{}
	tunMetrics = nil
	tunMu.Unlock()
}

// statsUnits returns name followed by any hidden helper units carrying its traffic (auto Kharej's NAME-r and
// NAME-e-* units, or a standalone NAME-r companion), so the panel reports live link and throughput whichever
// leg the entry server chose (4.6.1).
func statsUnits(name string) []string {
	units := []string{name}
	if mgr.IsAutoKharej(name) {
		units = append(units, mgr.AutoHelpers(name)...)
	} else if mgr.CompanionOf(name+"-r") == name {
		units = append(units, name+"-r")
	}
	return units
}

// activeMetricsAddrs returns the cached metrics endpoints of name and any active helpers (falling back to a
// direct config lookup if Tunnels() has not populated the cache yet).
func activeMetricsAddrs(name string) []string {
	tunMu.Lock()
	if time.Since(tunAt) < tunnelsTTL && tunMetrics != nil {
		addrs, ok := tunMetrics[name]
		tunMu.Unlock()
		if ok {
			return addrs
		}
	} else {
		tunMu.Unlock()
	}
	var addrs []string
	for _, u := range statsUnits(name) {
		if a := mgr.Cfg(u, "metrics"); a != "" {
			addrs = append(addrs, a)
		}
	}
	return addrs
}

// aggregateStats polls every metrics endpoint in addrs (concurrently when multiple helpers are active) and
// folds their counters together: Alive is OR'd, throughput/packet/stream/conn counters are summed, and
// RTT/loss come from an alive unit (lowest positive RTT when several legs are up; first answering unit when
// none are up).
func aggregateStats(addrs []string, fetch func(string) (*mgr.Stats, error)) (panel.Counters, bool) {
	if len(addrs) == 0 {
		return panel.Counters{}, false
	}
	results := make([]*mgr.Stats, len(addrs))
	if len(addrs) == 1 {
		if st, err := fetch(addrs[0]); err == nil {
			results[0] = st
		}
	} else {
		var wg sync.WaitGroup
		for i, a := range addrs {
			wg.Add(1)
			go func(i int, a string) {
				defer wg.Done()
				if st, err := fetch(a); err == nil {
					results[i] = st
				}
			}(i, a)
		}
		wg.Wait()
	}
	var agg panel.Counters
	var got, gotAlive bool
	var fallbackRTT, fallbackLoss float64
	var from []string
	for i, st := range results {
		if st == nil {
			continue
		}
		from = append(from, addrs[i])
		if !got {
			fallbackRTT, fallbackLoss = st.RTTms, st.LossPct
		}
		got = true
		in, _ := strconv.ParseFloat(st.BytesIn, 64)
		out, _ := strconv.ParseFloat(st.BytesOut, 64)
		agg.BytesIn += in
		agg.BytesOut += out
		agg.Streams += st.Streams
		agg.Conns += st.ConnsActive
		agg.PktsOut += float64(st.PktsOut)
		if st.KernFwd != "" {
			agg.KernFwd, agg.KernFwdWhy = st.KernFwd, st.KernFwdWhy
		}
		agg.Retrans += float64(st.Retrans)
		if st.Alive {
			if !gotAlive || (st.RTTms > 0 && (agg.RTTms == 0 || st.RTTms < agg.RTTms)) {
				agg.RTTms = st.RTTms
				agg.LossPct = st.LossPct
			}
			agg.Alive = true
			gotAlive = true
		}
	}
	if !got {
		return panel.Counters{}, false
	}
	if !gotAlive {
		agg.RTTms, agg.LossPct = fallbackRTT, fallbackLoss
	}
	agg.From = strings.Join(from, " ")
	return agg, true
}

func (mgrBackend) Stats(name string) (panel.Counters, bool) {
	return aggregateStats(activeMetricsAddrs(name), mgr.FetchStats)
}

var panelHTTP = &http.Client{Timeout: 2 * time.Second}

func (mgrBackend) History(name string) []byte {
	addrs := activeMetricsAddrs(name)
	if len(addrs) == 0 {
		return nil
	}
	addr := addrs[0]
	// 4.6.1: on an auto Kharej tunnel whose traffic rides a hidden helper (-r or -e-*), pull the history from
	// the active helper when the main unit has no live link.
	if len(addrs) > 1 {
		if st, err := mgr.FetchStats(addr); err != nil || !st.Alive {
			for _, ha := range addrs[1:] {
				if hst, err := mgr.FetchStats(ha); err == nil && hst.Alive {
					addr = ha
					break
				}
			}
		}
	}
	r, err := panelHTTP.Get("http://" + addr + "/stats/history")
	if err != nil {
		return nil
	}
	defer r.Body.Close()
	b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil || r.StatusCode != http.StatusOK {
		return nil
	}
	return b
}

func (mgrBackend) Logs(name string, n int) []string {
	out, err := exec.Command("journalctl", "-u", mgr.Unit(name), "-n", strconv.Itoa(n), "--no-pager", "-o", "short-iso").Output()
	if err != nil {
		return nil
	}
	s := strings.TrimRight(string(out), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// Kharej groups this server's paired Iran tunnels by their Kharej host and asks each host once, through the
// first running paired tunnel to it: hello (version, caps) and tunnels.list.
func (mgrBackend) Kharej() []panel.Kharej {
	byHost := map[string]*panel.Kharej{}
	var order []string
	names := mgr.ManagedTunnels()
	sort.SliceStable(names, func(i, j int) bool { return mgr.ExplicitPaired(names[i]) && !mgr.ExplicitPaired(names[j]) }) // ask through a 3.5+ pair before a legacy one
	for _, n := range names {
		if mgr.Role(n) != "Iran" || !mgr.IsPaired(n) {
			continue
		}
		host := mgr.PairHost(n)
		if host == "" {
			host = learnedHost(n)
		}
		k := byHost[host]
		if k == nil {
			k = &panel.Kharej{Host: host, Tunnels: []panel.RemoteTunnel{}}
			byHost[host] = k
			order = append(order, host)
		}
		if mgr.IsLinkTunnel(n) { // the link is up whenever the pair is: ask through it first
			k.Link = n
			k.Via = append([]string{n}, k.Via...)
		} else {
			k.Via = append(k.Via, n)
		}
	}
	var units []string
	for _, k := range byHost {
		for _, via := range k.Via {
			units = append(units, mgr.Unit(via))
		}
	}
	st := mgr.UnitStates(units)
	out := []panel.Kharej{}
	for _, h := range order {
		k := byHost[h]
		for _, via := range k.Via {
			if !st[mgr.Unit(via)].Active {
				continue
			}
			if err := askKharej(k, via); err != nil {
				k.Err = err.Error()
				continue
			}
			k.Online, k.Err, k.Seen = true, "", time.Now().Unix()
			// 4.6.2: when a host has no .link tunnel (paired directly over individual tunnels), tunnels.list on
			// one tunnel only returns THAT tunnel's exit unit. Merge each other active tunnel's own tunnels.list
			// so every local tunnel is matched and port-checked against its own exit unit, never an unrelated one.
			if k.Link == "" {
				seenT := map[string]bool{}
				for _, t := range k.Tunnels {
					seenT[t.Name] = true
				}
				for _, v := range k.Via {
					if v == via || !st[mgr.Unit(v)].Active {
						continue
					}
					for _, rt := range askKharejList(v) {
						if !seenT[rt.Name] {
							seenT[rt.Name] = true
							k.Tunnels = append(k.Tunnels, rt)
						}
					}
				}
			}
			names := []string{}
			for _, t := range k.Tunnels {
				names = append(names, t.Name)
			}
			k.Twins = map[string]string{}
			for _, v := range k.Via {
				if st[mgr.Unit(v)].Active {
					kharejMu.Lock()
					twin := mgr.KharejTwin(v, names)
					k.Twins[v] = twin
					kharejMu.Unlock()
					for _, t := range k.Tunnels {
						if t.Name == twin {
							if bad := mgr.PortsNotAllowed(v, t.Ports); len(bad) > 0 {
								if k.Blocked == nil {
									k.Blocked = map[string]string{}
								}
								k.Blocked[v] = strings.Join(bad, ",")
							}
						}
					}
				} else if twin := mgr.CachedKharejTwin(v, names); twin != "" {
					// 4.6.3: keep twin mapping for stopped tunnels so Delete still offers removing the exit half
					k.Twins[v] = twin
				}
			}
			break
		}
		if !k.Online && k.Err == "" {
			k.Err = "no running tunnel to this server"
		}
		out = append(out, *k)
	}
	return out
}

// learned is the Kharej address a tunnel without a peer address (reverse, auto-linked) heard in the hello: the panel
// lists that server by its address, not by the tunnel's name. Until the first answer the name stands in.
var (
	learnMu sync.Mutex
	learned = map[string]string{}
)

func learnedHost(n string) string {
	learnMu.Lock()
	defer learnMu.Unlock()
	if ip := learned[n]; ip != "" {
		return ip
	}
	return n
}

// kharejMu serializes every pairing call of the panel (the 15 s poller and the actions): one channel at a time.
var kharejMu sync.Mutex

func askKharej(k *panel.Kharej, via string) error {
	kharejMu.Lock()
	defer kharejMu.Unlock()
	cl, err := mgr.DialScepter(via)
	if err != nil {
		return err
	}
	r, err := cl.Call("scepter.hello", nil)
	if err != nil {
		return err
	}
	if r.Code != wat.CodeOK {
		return fmt.Errorf("The exit server refused (code %d)", r.Code)
	}
	k.Version, _ = r.Params["ver"].(string)
	k.Caps, _ = r.Params["caps"].(string)
	if m, ok := r.Params["host"].(map[string]any); ok {
		f := func(k string) float64 { v, _ := m[k].(float64); return v }
		cpuPct := -1.0
		if v, ok := m["cpu_pct"].(float64); ok {
			cpuPct = v
		}
		engMode := ""
		if d, ok := m["daemon"].(bool); ok {
			if d {
				engMode = "single"
			} else {
				engMode = "per-unit"
			}
		}
		opt := func(k string) float64 { // -1: an exit server before 5.0.0 does not send it
			if v, ok := m[k].(float64); ok {
				return v
			}
			return -1
		}
		ip6, _ := m["ip6"].(string)
		k.Res = &panel.Host{
			IP6:   ip6,
			MemMB: f("mem_mb"), SwapPct: opt("swap_pct"), SwapMB: f("swap_mb"), NetRx: opt("net_rx"), NetTx: opt("net_tx"),
			Load1: f("load1"), CPUs: int(f("cpus")), MemPct: f("mem_pct"), DiskPct: f("disk_pct"), Uptime: int64(f("uptime_s")),
			CPUPct: cpuPct, WatCPUPct: f("wat_cpu_pct"), WatMemMB: f("wat_mem_mb"), WatProcs: int(f("wat_procs")),
			EngineMode: engMode,
		}
		if ip, _ := m["ip"].(string); ip != "" && mgr.PairHost(via) == "" {
			learnMu.Lock()
			learned[via] = ip
			learnMu.Unlock()
		}
	}
	r, err = cl.Call("tunnels.list", nil)
	if err != nil {
		return err
	}
	k.Tunnels = parseRemoteTunnels(r)
	return nil
}

// askKharejList runs tunnels.list over one active paired tunnel (used to collect sibling exit units on hosts
// without a .link tunnel).
func askKharejList(via string) []panel.RemoteTunnel {
	kharejMu.Lock()
	defer kharejMu.Unlock()
	cl, err := mgr.DialScepter(via)
	if err != nil {
		return nil
	}
	r, err := cl.Call("tunnels.list", nil)
	if err != nil {
		return nil
	}
	return parseRemoteTunnels(r)
}

func parseRemoteTunnels(r mgr.ScepterResult) []panel.RemoteTunnel {
	out := []panel.RemoteTunnel{}
	if r.Code != wat.CodeOK {
		return out
	}
	list, _ := r.Params["tunnels"].([]any)
	for _, x := range list {
		m, _ := x.(map[string]any)
		s := func(k string) string { v, _ := m[k].(string); return v }
		out = append(out, panel.RemoteTunnel{Name: s("name"), Carrier: s("carrier"), Ports: s("ports"),
			State: s("state"), Health: s("health")})
	}
	return out
}

// ---- actions (phase 2): the console's own functions ----

func (mgrBackend) Unit(name, action string) error {
	defer dropTunnels()
	switch action {
	case "start":
		return mgr.StartFamily(name)
	case "stop":
		return mgr.StopFamily(name)
	case "restart":
		return mgr.RestartFamily(name)
	}
	return fmt.Errorf("unknown action %q", action)
}

func (mgrBackend) SetPorts(name string, specs []string) error {
	defer dropTunnels()
	kharejMu.Lock()
	defer kharejMu.Unlock()
	return mgr.SetPorts(name, specs)
}

func (mgrBackend) AllowPorts(name string) error {
	kharejMu.Lock()
	defer kharejMu.Unlock()
	return mgr.AllowMissingOnKharej(name)
}

func (mgrBackend) SetLimit(name, port, rate, quota, period string) error {
	return mgr.SetPortLimit(name, port, rate, quota, period)
}

func (mgrBackend) SpeedTest(name, dir string, mb int) (panel.Speed, error) {
	r, err := mgr.SpeedTestOnce(name, dir, mb)
	return panel.Speed{Dir: r.Dir, OK: r.OK, MBps: r.MBps, Seconds: r.Seconds, Error: r.Error}, err
}

func (mgrBackend) Token(name string) string { return mgr.TokenOf(name) }

func (mgrBackend) ManagerArgv(args ...string) []string {
	self, err := os.Executable()
	if err != nil {
		self = "wattun"
	}
	return append([]string{self}, args...)
}

func (mgrBackend) KharejCall(via, cmd string, args map[string]any) (map[string]any, string, error) {
	kharejMu.Lock()
	defer kharejMu.Unlock()
	return mgr.KharejCall(via, cmd, args)
}

func (mgrBackend) KharejCreate(via, name, carrier, ports, domain string) (string, string, error) {
	kharejMu.Lock()
	defer kharejMu.Unlock()
	return mgr.KharejCreate(via, name, carrier, ports, domain)
}

func (mgrBackend) KharejKeyRotate(via, name string) (string, string, error) {
	kharejMu.Lock()
	defer kharejMu.Unlock()
	return mgr.KharejKeyRotate(via, name)
}

func (mgrBackend) KharejBackup(p map[string]any) ([]byte, error) { return mgr.KharejBackup(p) }

func (mgrBackend) Settings(name string) any { return mgr.Settings(name) }

func (mgrBackend) ApplySettings(name string, set map[string]string) error {
	kharejMu.Lock()
	defer kharejMu.Unlock()
	return mgr.ApplySettings(name, set)
}

func (mgrBackend) ApplySettingsNote(name string, set map[string]string) (string, error) {
	kharejMu.Lock()
	defer kharejMu.Unlock()
	return mgr.ApplySettingsNote(name, set)
}

func (mgrBackend) SetBoot(name string, on bool) error { return mgr.SetBoot(name, on) }

func (mgrBackend) MovePorts(from, to string, specs []string) error {
	kharejMu.Lock()
	defer kharejMu.Unlock()
	return mgr.MovePorts(from, to, specs)
}

func (mgrBackend) Carriers(name string) (int64, string, []string, []string) {
	at, pr, rows := mgr.AutoResults(name)
	return at, pr, rows, mgr.AutoInUse(name)
}

func (mgrBackend) ACPreset(name, preset string) ([]string, error) {
	kharejMu.Lock()
	defer kharejMu.Unlock()
	return mgr.ACPreset(name, preset)
}

func (mgrBackend) RestartSelf() {
	_ = exec.Command("systemctl", "--no-block", "restart", mgr.PanelUnit()+".service").Run()
}

func (mgrBackend) Ports(name string) []panel.PortUse {
	addr := mgr.Cfg(name, "metrics")
	if addr == "" {
		return nil
	}
	r, err := panelHTTP.Get("http://" + addr + "/ports")
	if err != nil {
		return nil
	}
	defer r.Body.Close()
	var m map[string]map[string]any
	if json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&m) != nil {
		return nil
	}
	f := func(v any) float64 { x, _ := v.(float64); return x }
	cur := map[string]bool{}           // the engine keeps counters of ports removed while it runs: show only configured ones
	client := mgr.Role(name) == "Iran" // a client counts its listen port, a server the target it dials
	for _, s := range mgr.YmlMaps(name) {
		if client {
			cur[mgr.SpecL(s)] = true
		} else {
			cur[mgr.SpecT(s)] = true
		}
	}
	var out []panel.PortUse
	for port, p := range m {
		if !cur[port] {
			continue
		}
		u := panel.PortUse{Port: port, Up: f(p["bytes_up_total"]), Down: f(p["bytes_down_total"]), RateUp: f(p["rate_bps_up"]),
			RateDown: f(p["rate_bps_down"]), Conns: f(p["conns_active"]), RateLimit: f(p["rate_limit_bps"]),
			QuotaLimit: f(p["quota_limit"]), QuotaUsed: f(p["quota_used"]), ResetsAt: int64(f(p["quota_resets_at"]))}
		u.Exceeded, _ = p["quota_exceeded"].(bool)
		u.Period, _ = p["quota_period"].(string)
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool {
		a, _ := strconv.Atoi(out[i].Port)
		b, _ := strconv.Atoi(out[j].Port)
		return a < b
	})
	return out
}

func (mgrBackend) QuotaReset(name string, port int) error {
	addr := mgr.Cfg(name, "metrics")
	if addr == "" {
		return fmt.Errorf("the tunnel has no metrics server")
	}
	r, err := panelHTTP.Post("http://"+addr+"/quota/reset?port="+strconv.Itoa(port), "", nil)
	if err != nil {
		return err
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return fmt.Errorf("the tunnel answered %s", r.Status)
	}
	return nil
}

func (mgrBackend) LatestVersion() string { return mgr.LatestVersion() }
func (mgrBackend) Paths(name string) (string, []panel.Path) {
	mode, ps := mgr.BondPaths(name)
	out := make([]panel.Path, len(ps))
	for i, p := range ps {
		out[i] = panel.Path{Name: p.Name, Alive: p.Alive, Muted: p.Muted, RTT: p.RTT, Loss: p.Loss, Share: p.Share}
	}
	return mode, out
}

func (mgrBackend) Pairing() (string, string) { return mgr.PairingTokenNow(), mgr.PairingState() }

func (mgrBackend) Geo(addr string) (panel.Geo, error) {
	lat, lon, cc, city, err := mgr.GeoLookup(addr)
	return panel.Geo{Lat: lat, Lon: lon, CC: cc, City: city}, err
}
func (mgrBackend) PairRotate(via []string) error {
	kharejMu.Lock()
	defer kharejMu.Unlock()
	return mgr.KharejPairRotate(via)
}
func (mgrBackend) PairForget(name string) error  { return mgr.PairForget(name) }
func (mgrBackend) PanelFirewall(open, close int) { mgr.PanelFirewall(open, close) }

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }
