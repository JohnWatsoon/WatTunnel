//go:build linux

// Command carriers measures every carrier on one Linux machine (root): two network namespaces joined by a veth pair
// with netem delay, loss and rate, a wattun client in one and a server in the other, each pinned to its own CPUs.
// Per case it prints download and upload goodput, CPU seconds per GB on both ends, a many-small-requests load, UDP
// forwarding, idle CPU and RAM. Compare two binaries with two runs.
//
//	go build -o /tmp/carriers ./bench/carriers && /tmp/carriers -bin ./wattun -cases tcp,tls-r,udp
package main

import (
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const allCases = "icmp,icmp-r,udp,udp-r,udp+hop,udp+dns,tcp,tcp-r,tls,tls-r,ws,ws-r,wss,wss-r,h2,h2-r,h2c,h2c-r,grpc,grpc-r," +
	"gre,ipip,ptcp,spray,sit,6to4,xfrm-ipsec,etherip,l2tpv3,fou-gre,gue-ipip,vxlan,geneve,dnscrypt-udp,ntp-direct," +
	"openvpn-dco,srtp-direct,bond:tcp+tls+ws,bond:icmp+tcp,bond:udp+tcp"

var (
	bin    = flag.String("bin", "./wattun", "wattun binary (both ends)")
	cases  = flag.String("cases", allCases, "comma list; -r = reverse")
	lanes  = flag.Int("lanes", 3, "cases measured at the same time")
	delay  = flag.Duration("delay", 20*time.Millisecond, "one-way delay")
	loss   = flag.Float64("loss", 0, "random loss, percent, both ways")
	rate   = flag.String("rate", "1gbit", "link rate, empty = unlimited")
	buf    = flag.Int("buf", 20000, "queue of the link in wire packets, 8000 = delay + ~50 ms of a router's buffer at 1 Gbit (default: practically no limit)")
	secs   = flag.Float64("secs", 4, "seconds per measurement")
	conns  = flag.Int("conns", 8, "bulk connections")
	extra  = flag.String("extra", "", "extra config lines for both ends, ;-separated")
	prof   = flag.String("prof", "", "directory for CPU and heap profiles of the bulk and light phases")
	parts  = flag.String("parts", "idle,down,up,light,udp", "what to measure")
	out    = flag.String("json", "", "write the rows to this file")
	role   = flag.String("role", "", "internal: load generator role")
	target = flag.String("target", "", "internal")
	pids   = flag.String("pids", "", "internal")
)

type row struct {
	Case                     string
	Err                      string  `json:",omitempty"`
	Down, Up                 float64 // MB/s
	DownC, DownS             float64 // CPU seconds per GB, client and server
	UpC, UpS                 float64
	LightP50, LightP99       float64 // ms
	LightRPS, LightC, LightS float64 // CPU percent of one core
	UDP, UDPLoss, UDPC, UDPS float64 // Mbit/s echoed, percent, CPU percent
	IdleC, IdleS             float64 // CPU percent of one core
	RSSIdleC, RSSIdleS       float64 // MB, private memory
	RSSPeakC, RSSPeakS       float64
	SwitchC, SwitchS         float64 // context switches per second, idle
}

type sample struct {
	cpu float64
	t   time.Time
}

func cpuOf(pid int) sample {
	var ns float64 // sum the threads' schedstat: nanosecond exact, /proc/PID/stat has 10 ms ticks
	ts, _ := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/schedstat", pid))
	for _, f := range ts {
		b, _ := os.ReadFile(f)
		if fs := strings.Fields(string(b)); len(fs) > 0 {
			v, _ := strconv.ParseFloat(fs[0], 64)
			ns += v
		}
	}
	return sample{ns / 1e9, time.Now()}
}

func ctxOf(pid int) float64 {
	n := 0.0
	ts, _ := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/status", pid))
	for _, f := range ts {
		b, _ := os.ReadFile(f)
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "voluntary_ctxt") {
				v, _ := strconv.ParseFloat(strings.TrimSpace(strings.SplitN(l, ":", 2)[1]), 64)
				n += v
			}
		}
	}
	return n
}

func rss(pid int) float64 { // anonymous memory: what the process really costs, without the shared binary pages
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "RssAnon:") {
			v, _ := strconv.ParseFloat(strings.Fields(l)[1], 64)
			return v / 1024
		}
	}
	return 0
}

// ---- load generator (runs inside a namespace) ----

func sink() { // the service behind the tunnel: D = send, U = receive, E = echo
	go func() {
		pc, err := net.ListenPacket("udp", "127.0.0.1:9000")
		if err != nil {
			return
		}
		pc.(*net.UDPConn).SetReadBuffer(16 << 20)
		b := make([]byte, 2048)
		for {
			n, a, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			pc.WriteTo(b[:n], a)
		}
	}()
	ln, err := net.Listen("tcp", "127.0.0.1:9000")
	if err != nil {
		panic(err)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			b := make([]byte, 64<<10)
			if _, err := io.ReadFull(c, b[:1]); err != nil {
				return
			}
			switch b[0] {
			case 'D':
				for {
					if _, err := c.Write(b); err != nil {
						return
					}
				}
			case 'U':
				var n atomic.Uint64
				go func() {
					var q [8]byte
					for range time.Tick(50 * time.Millisecond) {
						binary.BigEndian.PutUint64(q[:], n.Load())
						if _, err := c.Write(q[:]); err != nil {
							return
						}
					}
				}()
				for {
					k, err := c.Read(b)
					n.Add(uint64(k))
					if err != nil {
						return
					}
				}
			case 'E':
				for {
					if _, err := io.ReadFull(c, b[:200]); err != nil {
						return
					}
					if _, err := c.Write(b[:1000]); err != nil {
						return
					}
				}
			}
		}()
	}
}

type result struct{ A, B, C, D, E float64 }

func load() {
	var ps []int
	for _, p := range strings.Split(*pids, ",") {
		n, _ := strconv.Atoi(p)
		ps = append(ps, n)
	}
	const addr = "127.0.0.1:9100"
	dial := func(k byte) net.Conn {
		c, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			fmt.Println(`{"A":-1}`)
			os.Exit(1)
		}
		c.Write([]byte{k})
		return c
	}
	window := func(f func() float64) (dv, dt, c1, c2 float64) {
		time.Sleep(2 * time.Second) // slow start
		v0, a0, b0 := f(), cpuOf(ps[0]), cpuOf(ps[1])
		time.Sleep(time.Duration(*secs * float64(time.Second)))
		v1, a1, b1 := f(), cpuOf(ps[0]), cpuOf(ps[1])
		return v1 - v0, a1.t.Sub(a0.t).Seconds(), a1.cpu - a0.cpu, b1.cpu - b0.cpu
	}
	var r result
	switch *target {
	case "down", "up":
		var total atomic.Int64
		for i := 0; i < *conns; i++ {
			c := dial(map[string]byte{"down": 'D', "up": 'U'}[*target])
			if *target == "down" {
				go func() {
					b := make([]byte, 256<<10)
					for {
						n, err := c.Read(b)
						total.Add(int64(n))
						if err != nil {
							return
						}
					}
				}()
				continue
			}
			go func() {
				b := make([]byte, 64<<10)
				for {
					if _, err := c.Write(b); err != nil {
						return
					}
				}
			}()
			go func() {
				var q [8]byte
				last := uint64(0)
				for {
					if _, err := io.ReadFull(c, q[:]); err != nil {
						return
					}
					v := binary.BigEndian.Uint64(q[:])
					total.Add(int64(v - last))
					last = v
				}
			}()
		}
		dv, dt, c1, c2 := window(func() float64 { return float64(total.Load()) })
		gb := dv / 1e9
		r = result{A: dv / dt / 1e6, B: c1 / gb, C: c2 / gb}
	case "light": // 200 users, one 200 B request / 1000 B answer each 400 ms
		var n atomic.Int64
		var mu sync.Mutex
		var lat []float64
		var on atomic.Bool
		for i := 0; i < 200; i++ {
			c := dial('E')
			go func() {
				b := make([]byte, 1000)
				time.Sleep(time.Duration(i*2) * time.Millisecond)
				for {
					t := time.Now()
					if _, err := c.Write(b[:200]); err != nil {
						return
					}
					if _, err := io.ReadFull(c, b); err != nil {
						return
					}
					n.Add(1)
					d := time.Since(t)
					if on.Load() {
						mu.Lock()
						lat = append(lat, d.Seconds()*1000)
						mu.Unlock()
					}
					time.Sleep(400*time.Millisecond - d)
				}
			}()
		}
		dv, dt, c1, c2 := window(func() float64 { on.Store(true); return float64(n.Load()) })
		mu.Lock()
		sort.Float64s(lat)
		if len(lat) > 0 {
			r = result{lat[len(lat)/2], lat[len(lat)*99/100], dv / dt, 100 * c1 / dt, 100 * c2 / dt}
		} else {
			r = result{A: -1}
		}
	case "udp": // WireGuard-like: 8 flows of 1300 B, 200 Mbit/s together, echoed
		var rx, tx atomic.Int64
		for i := 0; i < 8; i++ {
			c, _ := net.Dial("udp", addr)
			c.(*net.UDPConn).SetReadBuffer(8 << 20)
			go func() {
				b := make([]byte, 2048)
				for {
					if _, err := c.Read(b); err == nil {
						rx.Add(1)
					}
				}
			}()
			go func() {
				b := make([]byte, 1300)
				t := time.Now()
				for k := 0; ; k += 5 {
					for range 5 {
						c.Write(b)
					}
					tx.Add(5)
					t = t.Add(time.Duration(5 * 1300 * 8 * 8 * 1e9 / 200e6))
					time.Sleep(time.Until(t))
				}
			}()
		}
		var t0, t1 int64
		first := true
		dv, dt, c1, c2 := window(func() float64 {
			if first {
				t0, first = tx.Load(), false
			}
			t1 = tx.Load()
			return float64(rx.Load())
		})
		r = result{dv * 1300 * 8 / dt / 1e6, 100 * (1 - dv/float64(t1-t0)), 100 * c1 / dt, 100 * c2 / dt, 0}
	}
	json.NewEncoder(os.Stdout).Encode(r)
	os.Exit(0)
}

// ---- orchestration ----

func sh(f string, a ...any) error {
	o, err := exec.Command("sh", "-c", fmt.Sprintf(f, a...)).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(o)))
	}
	return nil
}

func setupLane(k int) error {
	sh("ip netns del wbc%d; ip netns del wbs%d", k, k)
	r := ""
	if *rate != "" {
		r = "rate " + *rate
	}
	l := ""
	if *loss > 0 {
		l = fmt.Sprintf("loss %g%%", *loss)
	}
	c := fmt.Sprintf(`set -e
ip netns add wbc%[1]d; ip netns add wbs%[1]d
ip link add wbv%[1]d netns wbc%[1]d type veth peer name wbv%[1]d netns wbs%[1]d
for n in c s; do
  ip netns exec wb${n}%[1]d sh -c 'ip link set lo up; ip link set wbv%[1]d up; sysctl -qw net.ipv4.tcp_rmem="4096 131072 67108864" net.ipv4.tcp_wmem="4096 65536 67108864" net.ipv4.ping_group_range="0 0" net.ipv4.tcp_congestion_control=bbr net.ipv4.icmp_echo_ignore_all=1'
  ip netns exec wb${n}%[1]d tc qdisc add dev wbv%[1]d root netem delay %[2]dus %[3]s %[4]s limit %[5]d
done
ip netns exec wbc%[1]d ip addr add 10.77.0.1/24 dev wbv%[1]d
ip netns exec wbs%[1]d ip addr add 10.77.0.2/24 dev wbv%[1]d`, k, delay.Microseconds(), l, r, *buf)
	if *loss > 0 || *buf < 20000 { // loss and the queue limit must count wire packets, not 64 KB super-packets
		c += fmt.Sprintf("\nfor n in c s; do ip netns exec wb${n}%[1]d ethtool -K wbv%[1]d tso off gso off gro off 2>/dev/null || ip netns exec wb${n}%[1]d ip link set wbv%[1]d gso_max_segs 1; done", k)
	}
	return sh("%s", c)
}

func configs(name string) (cl, sv string) {
	const key = "key: 5a4d8f0e1c2b3a495867768594a3b2c1d0e0f1a2b3c4d5e6f708192a3b4c5d6e\n"
	ex := strings.ReplaceAll(*extra, ";", "\n") + "\n"
	cl = "mode: client\nmetrics: 127.0.0.1:19700\npprof: true\n" + key + "ports:\n  - 9100:9000\n  - 9100:9000/udp\n"
	sv = "mode: server\nmetrics: 127.0.0.1:19700\npprof: true\n" + key
	if b, ok := strings.CutPrefix(name, "bond:"); ok {
		cl, sv = "carrier: "+b+"\npeer: 10.77.0.2\n"+cl, "carrier: "+b+"\n"+sv
		for i, n := range strings.Split(b, "+") {
			if n != "icmp" {
				cl = fmt.Sprintf("peer-%s: 10.77.0.2:%d\n", n, 14443+i) + cl
				sv = fmt.Sprintf("listen-%s: \":%d\"\n", n, 14443+i) + sv
			}
		}
		return ex + cl, ex + sv
	}
	c, rev := strings.CutSuffix(name, "-r")
	c, opt, _ := strings.Cut(c, "+")
	switch opt {
	case "hop":
		cl = "udp-hop: 12\n" + cl
	case "dns":
		ex += "udp-dns: true\n"
	}
	raw := map[string]bool{"icmp": true, "gre": true, "ipip": true, "sit": true, "6to4": true, "xfrm-ipsec": true, "etherip": true, "l2tpv3": true}[c]
	port, listen := ":14443", ":14443"
	if c == "spray" {
		port, listen = ":14443-14543", ":14443-14543"
	}
	ex += "carrier: " + c + "\n"
	switch {
	case raw && !rev:
		cl = "peer: 10.77.0.2\n" + cl
	case raw:
		cl, sv = "reverse: true\npeer: 10.77.0.2\n"+cl, "reverse: true\npeer: 10.77.0.1\n"+sv
	case rev:
		cl, sv = "reverse: true\nlisten: \""+listen+"\"\n"+cl, "reverse: true\npeer: 10.77.0.1"+port+"\n"+sv
	default:
		cl, sv = "peer: 10.77.0.2"+port+"\n"+cl, "listen: \""+listen+"\"\n"+sv
	}
	return ex + cl, ex + sv
}

func bench(k int, name string) (r row) {
	r.Case = name
	if err := setupLane(k); err != nil {
		r.Err = "netns: " + err.Error()
		return
	}
	dir, _ := os.MkdirTemp("", "wbench")
	defer os.RemoveAll(dir)
	cl, sv := configs(name)
	os.WriteFile(dir+"/s.yml", []byte(sv), 0o600)
	os.WriteFile(dir+"/c.yml", []byte(cl), 0o600)
	per := runtime.NumCPU() / *lanes &^ 1 // even: SMT siblings are adjacent, so lanes never share a core
	base := k * per
	self, _ := os.Executable()
	start := func(ns string, cpus string, log string, argv ...string) *exec.Cmd {
		c := exec.Command("ip", append([]string{"netns", "exec", ns, "taskset", "-c", cpus}, argv...)...)
		f, _ := os.Create(log)
		c.Stdout, c.Stderr = f, f
		c.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
		c.Start()
		return c
	}
	nc, nsv := fmt.Sprintf("wbc%d", k), fmt.Sprintf("wbs%d", k)
	loadCPU := fmt.Sprintf("%d-%d", base+4, base+max(per, 5)-1)
	sk := start(nsv, loadCPU, dir+"/sink.log", self, "-role", "sink")
	s := start(nsv, fmt.Sprintf("%d,%d", base+2, base+3), dir+"/s.log", *bin, "-config", dir+"/s.yml")
	time.Sleep(300 * time.Millisecond)
	c := start(nc, fmt.Sprintf("%d,%d", base, base+1), dir+"/c.log", *bin, "-config", dir+"/c.yml")
	defer func() {
		for _, p := range []*exec.Cmd{c, s, sk} {
			p.Process.Kill()
			p.Wait()
		}
	}()
	fail := func(what string) row {
		t := func(f string) string {
			b, _ := os.ReadFile(f)
			return string(b[max(0, len(b)-500):])
		}
		r.Err = what + "\n  client: " + t(dir+"/c.log") + "\n  server: " + t(dir+"/s.log")
		return r
	}
	up := false
	for i := 0; i < 100 && !up; i++ {
		time.Sleep(150 * time.Millisecond)
		o, _ := os.ReadFile(dir + "/c.log")
		up = strings.Contains(string(o), "forwarding udp") // logged once the ports are open
	}
	if !up {
		return fail("not up after 15 s")
	}
	// the ports open before the session is up, and until then a connection is refused (fail fast); a reverse udp
	// server knocks once a second
	time.Sleep(2500 * time.Millisecond)
	cp, sp := c.Process.Pid, s.Process.Pid // ip netns exec and taskset both exec, the pid stays
	profile := func(part string) {
		if *prof == "" {
			return
		}
		os.MkdirAll(*prof, 0o755)
		n := strings.NewReplacer(":", "_", "+", "_").Replace(name) + "-" + part
		for ns, side := range map[string]string{nc: "c", nsv: "s"} {
			for kind, u := range map[string]string{"cpu": fmt.Sprintf("/debug/pprof/profile?seconds=%d", max(1, int(*secs)-1)), "heap": "/debug/pprof/allocs", "gor": "/debug/pprof/goroutine?debug=1", "stats": "/stats"} {
				exec.Command("ip", "netns", "exec", ns, self, "-role", "fetch", "-target", "http://127.0.0.1:19700"+u,
					"-json", fmt.Sprintf("%s/%s-%s.%s", *prof, n, side, kind)).Start()
			}
		}
	}
	run := func(part string) (result, bool) {
		profile(part)
		o, _ := exec.Command("ip", "netns", "exec", nc, "taskset", "-c", loadCPU, self, "-role", "load", "-target", part,
			"-pids", fmt.Sprintf("%d,%d", cp, sp), "-secs", fmt.Sprint(*secs), "-conns", fmt.Sprint(*conns)).CombinedOutput()
		var x result
		ok := json.Unmarshal(o, &x) == nil && x.A >= 0
		if !ok {
			fmt.Fprintf(os.Stderr, "%s %s: %.300q\n", name, part, o)
		}
		r.RSSPeakC, r.RSSPeakS = max(r.RSSPeakC, rss(cp)), max(r.RSSPeakS, rss(sp))
		return x, ok
	}
	if strings.Contains(*parts, "idle") {
		time.Sleep(3 * time.Second)
		profile("idle")
		a0, b0, x0, y0 := cpuOf(cp), cpuOf(sp), ctxOf(cp), ctxOf(sp)
		time.Sleep(time.Duration(*secs * float64(time.Second)))
		a1, b1, x1, y1 := cpuOf(cp), cpuOf(sp), ctxOf(cp), ctxOf(sp)
		dt := a1.t.Sub(a0.t).Seconds()
		r.IdleC, r.IdleS = 100*(a1.cpu-a0.cpu)/dt, 100*(b1.cpu-b0.cpu)/dt
		r.SwitchC, r.SwitchS = (x1-x0)/dt, (y1-y0)/dt
		r.RSSIdleC, r.RSSIdleS = rss(cp), rss(sp)
	}
	for _, p := range []string{"light", "udp", "down", "up"} {
		if !strings.Contains(*parts, p) {
			continue
		}
		x, ok := run(p)
		if !ok {
			return fail(p + " failed")
		}
		switch p {
		case "light":
			r.LightP50, r.LightP99, r.LightRPS, r.LightC, r.LightS = x.A, x.B, x.C, x.D, x.E
		case "udp":
			r.UDP, r.UDPLoss, r.UDPC, r.UDPS = x.A, x.B, x.C, x.D
		case "down":
			r.Down, r.DownC, r.DownS = x.A, x.B, x.C
		case "up":
			r.Up, r.UpC, r.UpS = x.A, x.B, x.C
		}
	}
	return
}

func main() {
	flag.Parse()
	switch *role {
	case "sink":
		sink()
		return
	case "load":
		load()
		return
	case "fetch": // a profile, taken inside the namespace once the load is past slow start
		time.Sleep(2 * time.Second)
		if r, err := http.Get(*target); err == nil {
			b, _ := io.ReadAll(r.Body)
			os.WriteFile(*out, b, 0o644)
		}
		return
	}
	for _, f := range []string{"net.core.rmem_max=67108864", "net.core.wmem_max=67108864", "net.core.netdev_max_backlog=65536"} {
		sh("sysctl -qw %s", f)
	}
	list := strings.Split(*cases, ",")
	rows := make([]row, len(list))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for k := 0; k < *lanes; k++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runtime.LockOSThread() // Pdeathsig follows the starting thread
			for i := range jobs {
				rows[i] = bench(k, list[i])
				fmt.Fprintf(os.Stderr, "%s done %.0f/%.0f MB/s\n", list[i], rows[i].Down, rows[i].Up)
			}
			sh("ip netns del wbc%d; ip netns del wbs%d", k, k)
		}()
	}
	for i := range list {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	fmt.Printf("%-16s|%6s %6s|%6s %6s %6s %6s|%6s %6s %5s %5s|%5s %5s %5s %5s|%5s %5s %5s %5s|%4s %4s %4s %4s\n", "case",
		"down", "up", "dn-c", "dn-s", "up-c", "up-s", "p50ms", "p99ms", "lt-c%", "lt-s%", "udpMb", "loss%", "ud-c%", "ud-s%",
		"idlC%", "idlS%", "swC/s", "swS/s", "MBiC", "MBiS", "MBpC", "MBpS")
	for _, r := range rows {
		if r.Err != "" {
			fmt.Printf("%-16s| FAIL %s\n", r.Case, r.Err)
			continue
		}
		fmt.Printf("%-16s|%6.0f %6.0f|%6.2f %6.2f %6.2f %6.2f|%6.1f %6.1f %5.1f %5.1f|%5.0f %5.1f %5.1f %5.1f|%5.2f %5.2f %5.0f %5.0f|%4.0f %4.0f %4.0f %4.0f\n", r.Case,
			r.Down, r.Up, r.DownC, r.DownS, r.UpC, r.UpS, r.LightP50, r.LightP99, r.LightC, r.LightS, r.UDP, r.UDPLoss, r.UDPC, r.UDPS,
			r.IdleC, r.IdleS, r.SwitchC, r.SwitchS, r.RSSIdleC, r.RSSIdleS, r.RSSPeakC, r.RSSPeakS)
	}
	if *out != "" {
		b, _ := json.MarshalIndent(rows, "", " ")
		os.WriteFile(*out, b, 0o644)
	}
}
