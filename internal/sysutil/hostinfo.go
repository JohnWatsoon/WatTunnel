package sysutil

import (
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// HostMetrics holds lightweight /proc host resource readings shared by wattund and the web panel.
type HostMetrics struct {
	CPUs    int
	Uptime  int64
	Load1   float64
	MemPct  float64
	MemMB   float64 // total
	SwapPct float64 // -1: this server has no swap
	SwapMB  float64
	DiskPct float64
	// bytes received and sent since boot by the interface with the default route; -1 = unknown
	NetRx, NetTx float64
}

// ReadHostMetrics reads uptime, load average, CPU count, memory, swap, root disk usage and the network counters.
func ReadHostMetrics() HostMetrics {
	h := readHostMetrics("/proc")
	h.DiskPct = DiskUsedPct("/")
	return h
}

func readHostMetrics(proc string) HostMetrics {
	h := HostMetrics{CPUs: runtime.NumCPU(), SwapPct: -1, NetRx: -1, NetTx: -1}
	h.Uptime = int64(firstNumber(proc + "/uptime"))
	h.Load1 = firstNumber(proc + "/loadavg")
	if b, err := os.ReadFile(proc + "/meminfo"); err == nil {
		m := map[string]float64{}
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Fields(l); len(f) >= 2 {
				m[f[0]], _ = strconv.ParseFloat(f[1], 64)
			}
		}
		if t := m["MemTotal:"]; t > 0 {
			h.MemPct, h.MemMB = (t-m["MemAvailable:"])*100/t, t/1024
		}
		if t := m["SwapTotal:"]; t > 0 {
			h.SwapPct, h.SwapMB = (t-m["SwapFree:"])*100/t, t/1024
		}
	}
	if dev := defaultIface(proc); dev != "" {
		b, _ := os.ReadFile(proc + "/net/dev")
		for _, l := range strings.Split(string(b), "\n") {
			n, rest, ok := strings.Cut(l, ":")
			if f := strings.Fields(rest); ok && strings.TrimSpace(n) == dev && len(f) >= 9 {
				h.NetRx, _ = strconv.ParseFloat(f[0], 64)
				h.NetTx, _ = strconv.ParseFloat(f[8], 64)
			}
		}
	}
	return h
}

func firstNumber(file string) float64 {
	b, _ := os.ReadFile(file)
	v, _ := strconv.ParseFloat(strings.Fields(string(b) + " 0")[0], 64)
	return v
}

// defaultIface is the interface of the IPv4 default route with the lowest metric.
// shortcut: a server with IPv6 only has none here and shows no network chart; read ipv6_route when one turns up.
func defaultIface(proc string) string {
	b, _ := os.ReadFile(proc + "/net/route")
	dev, best := "", 0
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		if m, _ := strconv.Atoi(f[6]); dev == "" || m < best {
			dev, best = f[0], m
		}
	}
	return dev
}

// Proc is one running process. Name is the kernel's short command name: arguments can hold secrets, so they are never
// read. CPU is the share of the whole machine since the previous call.
type Proc struct {
	PID   int     `json:"pid"`
	Name  string  `json:"name"`
	User  string  `json:"user"`
	CPU   float64 `json:"cpu"`
	MemMB float64 `json:"mem_mb"`
	Up    int64   `json:"up_s"`
	Ours  bool    `json:"ours,omitempty"` // this program
	ticks float64
}

var procPrev struct {
	sync.Mutex
	at    time.Time
	total float64
	ticks map[int]float64
}

// TopProcs is the processes that use the most CPU or memory, busiest first, and how many run in all. The first call,
// or one after a long pause, measures for 400 ms.
func TopProcs(n int) ([]Proc, int) {
	procPrev.Lock()
	defer procPrev.Unlock()
	if time.Since(procPrev.at) > 30*time.Second {
		l, total := readProcs("/proc")
		rememberProcs(l, total)
		time.Sleep(400 * time.Millisecond)
	}
	l, total := readProcs("/proc")
	if dt := total - procPrev.total; dt > 0 {
		for i := range l {
			if p, ok := procPrev.ticks[l[i].PID]; ok && l[i].ticks >= p {
				l[i].CPU = (l[i].ticks - p) * 100 / dt
			}
		}
	}
	rememberProcs(l, total)
	out := topOf(l, n)
	users := map[string]string{}
	b, _ := os.ReadFile("/etc/passwd")
	for _, s := range strings.Split(string(b), "\n") {
		if f := strings.Split(s, ":"); len(f) > 2 {
			users[f[2]] = f[0]
		}
	}
	for i := range out {
		uid := procUID("/proc", out[i].PID)
		if out[i].User = users[uid]; out[i].User == "" {
			out[i].User = uid
		}
	}
	return out, len(l)
}

func rememberProcs(l []Proc, total float64) {
	procPrev.at, procPrev.total, procPrev.ticks = time.Now(), total, map[int]float64{}
	for _, p := range l {
		procPrev.ticks[p.PID] = p.ticks
	}
}

// topOf keeps the n/2 busiest and fills up with the ones that hold the most memory.
func topOf(l []Proc, n int) []Proc {
	l = append([]Proc(nil), l...)
	sort.SliceStable(l, func(i, j int) bool { return l[i].CPU > l[j].CPU })
	if len(l) > n {
		rest := l[n/2:]
		sort.SliceStable(rest, func(i, j int) bool { return rest[i].MemMB > rest[j].MemMB })
		l = l[:n]
	}
	sort.SliceStable(l, func(i, j int) bool {
		if l[i].CPU != l[j].CPU {
			return l[i].CPU > l[j].CPU
		}
		return l[i].MemMB > l[j].MemMB
	})
	return l
}

func readProcs(proc string) (out []Proc, total float64) {
	b, _ := os.ReadFile(proc + "/stat")
	if f := strings.Fields(strings.SplitN(string(b), "\n", 2)[0]); len(f) > 8 {
		for _, s := range f[1:9] { // guest time (9, 10) is already in user time
			v, _ := strconv.ParseFloat(s, 64)
			total += v
		}
	}
	up := firstNumber(proc + "/uptime")
	ents, _ := os.ReadDir(proc)
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join(proc, e.Name(), "stat"))
		if err != nil {
			continue // it ended meanwhile
		}
		s := string(b)
		o, c := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
		if o < 0 || c < o {
			continue
		}
		f := strings.Fields(s[c+1:]) // f[0] is field 3 of the line, the state
		if len(f) < 22 {
			continue
		}
		num := func(i int) float64 { v, _ := strconv.ParseFloat(f[i], 64); return v }
		name := s[o+1 : c]
		out = append(out, Proc{PID: pid, Name: name, Ours: name == "wattun" || name == "wattund", ticks: num(11) + num(12),
			Up: int64(up - num(19)/100), MemMB: num(21) * float64(os.Getpagesize()) / (1 << 20)})
	}
	return out, total
}

func procUID(proc string, pid int) string {
	b, _ := os.ReadFile(filepath.Join(proc, strconv.Itoa(pid), "status"))
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) > 1 && f[0] == "Uid:" {
			return f[1]
		}
	}
	return ""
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
