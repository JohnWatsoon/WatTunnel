package main

import (
	"math"
	"net"
	"testing"
	"time"
)

func TestConnLimiterPerIP(t *testing.T) {
	l := newConnLimiter(100, 2)
	if !l.acquire("192.0.2.1") || !l.acquire("192.0.2.1") {
		t.Fatal("two connections from one IP should be admitted")
	}
	if l.acquire("192.0.2.1") {
		t.Fatal("a third connection from one IP over the per-IP cap should be refused")
	}
	if !l.acquire("192.0.2.2") {
		t.Fatal("the per-IP cap must not block another source")
	}
}

func TestConnLimiterGlobal(t *testing.T) {
	l := newConnLimiter(2, 100)
	if !l.acquire("192.0.2.1") || !l.acquire("192.0.2.2") {
		t.Fatal("two connections under the global cap should be admitted")
	}
	if l.acquire("192.0.2.3") {
		t.Fatal("a connection over the global cap should be refused")
	}
}

func TestConnLimiterRelease(t *testing.T) {
	l := newConnLimiter(1, 1)
	if !l.acquire("192.0.2.1") {
		t.Fatal("first connection should be admitted")
	}
	if l.acquire("192.0.2.1") {
		t.Fatal("second connection should be refused")
	}
	l.release("192.0.2.1")
	l.mu.Lock()
	total, perIP := l.total, len(l.perIP)
	l.mu.Unlock()
	if total != 0 || perIP != 0 {
		t.Fatalf("after release: total=%d, per-IP entries=%d, want 0 and 0", total, perIP)
	}
	if !l.acquire("192.0.2.1") {
		t.Fatal("a released slot should be reusable")
	}
}

// stringAddr is a net.Addr whose String is exactly what the test supplied.
type stringAddr string

func (a stringAddr) Network() string { return "tcp" }
func (a stringAddr) String() string  { return string(a) }

func TestRemoteIP(t *testing.T) {
	for _, c := range []struct {
		addr net.Addr
		want string
	}{
		{nil, ""},
		{&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5555}, "127.0.0.1"},
		{stringAddr("192.0.2.7:1234"), "192.0.2.7"},
		{stringAddr("[2001:db8::1]:443"), "2001:db8::1"},
		{stringAddr("not-a-host-port"), "not-a-host-port"},
		{stringAddr(""), ""},
	} {
		if got := remoteIP(c.addr); got != c.want {
			t.Errorf("remoteIP(%v) = %q, want %q", c.addr, got, c.want)
		}
	}
}

func TestConnLimiterPerTunnelCounters(t *testing.T) {
	l1 := newConnLimiter(1, 1)
	l2 := newConnLimiter(4, 4)

	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln1.Close()
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()

	hold := make(chan struct{})
	ready1 := make(chan struct{}, 2)
	ready2 := make(chan struct{}, 2)
	go acceptLoopWith(ln1, l1, func(string, ...any) {}, func(c net.Conn) {
		ready1 <- struct{}{}
		<-hold
		c.Close()
	})
	go acceptLoopWith(ln2, l2, func(string, ...any) {}, func(c net.Conn) {
		ready2 <- struct{}{}
		<-hold
		c.Close()
	})

	c1, err := net.Dial("tcp", ln1.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	<-ready1

	// Exceed l1's cap (max=1) so l1 records a drop, while l2 holds 2 connections cleanly.
	c1Extra, err := net.Dial("tcp", ln1.Addr().String())
	if err == nil {
		c1Extra.Close()
	}
	c2a, err := net.Dial("tcp", ln2.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2a.Close()
	c2b, err := net.Dial("tcp", ln2.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2b.Close()
	<-ready2
	<-ready2

	// Wait briefly for l1's refused dial to be observed.
	deadline := time.Now().Add(2 * time.Second)
	for l1.drops.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	if got := l1.active.Load(); got != 1 {
		t.Fatalf("l1.active = %d, want 1", got)
	}
	if got := l2.active.Load(); got != 2 {
		t.Fatalf("l2.active = %d, want 2 (must not include l1)", got)
	}
	if got := l1.drops.Load(); got != 1 {
		t.Fatalf("l1.drops = %d, want 1", got)
	}
	if got := l2.drops.Load(); got != 0 {
		t.Fatalf("l2.drops = %d, want 0", got)
	}
	close(hold)
}

func TestCPUUseSampleAntiSpikeWindow(t *testing.T) {
	// Save and reset global cpuPrev so the test is hermetic.
	cpuPrev.Lock()
	savedAt := cpuPrev.at
	savedBusy, savedTotal, savedWat := cpuPrev.busy, cpuPrev.total, cpuPrev.wat
	savedCPU, savedWatCPU, savedMem, savedProcs, savedHas :=
		cpuPrev.lastCPU, cpuPrev.lastWat, cpuPrev.lastMem, cpuPrev.lastProcs, cpuPrev.hasSample
	cpuPrev.at = time.Time{}
	cpuPrev.busy, cpuPrev.total, cpuPrev.wat = 0, 0, nil
	cpuPrev.lastCPU, cpuPrev.lastWat, cpuPrev.lastMem, cpuPrev.lastProcs, cpuPrev.hasSample = 0, 0, 0, 0, false
	cpuPrev.Unlock()
	defer func() {
		cpuPrev.Lock()
		cpuPrev.at = savedAt
		cpuPrev.busy, cpuPrev.total, cpuPrev.wat = savedBusy, savedTotal, savedWat
		cpuPrev.lastCPU, cpuPrev.lastWat, cpuPrev.lastMem, cpuPrev.lastProcs, cpuPrev.hasSample =
			savedCPU, savedWatCPU, savedMem, savedProcs, savedHas
		cpuPrev.Unlock()
	}()

	t0 := time.Unix(1_700_000_000, 0)
	reads := 0
	// Seed baseline at t0.
	cpu, watCPU, mem, procs := cpuUseSample(t0, func() (float64, float64, float64, int, map[int]float64, bool) {
		reads++
		return 1000, 5000, 60, 1, map[int]float64{100: 500}, true
	})
	if cpu != -1 || watCPU != -1 || mem != 60 || procs != 1 {
		t.Fatalf("seed sample = (%v, %v, %v, %d), want (-1, -1, 60, 1)", cpu, watCPU, mem, procs)
	}

	// Normal 3s sample: 25% total CPU (150/600), 15% wat (90/600).
	cpu, watCPU, _, _ = cpuUseSample(t0.Add(3*time.Second), func() (float64, float64, float64, int, map[int]float64, bool) {
		reads++
		return 1150, 5600, 62, 1, map[int]float64{100: 590}, true
	})
	if math.Abs(cpu-25.0) > 0.01 || math.Abs(watCPU-15.0) > 0.01 {
		t.Fatalf("3s sample = (%.2f%%, %.2f%%), want (25%%, 15%%)", cpu, watCPU)
	}

	// Rapid back-to-back call 20 ms later with a 100% 2-jiffy micro-burst: MUST return cached 25%/15% without re-reading /proc.
	readsBefore := reads
	cpu, watCPU, _, _ = cpuUseSample(t0.Add(3*time.Second+20*time.Millisecond), func() (float64, float64, float64, int, map[int]float64, bool) {
		reads++
		return 1152, 5602, 62, 1, map[int]float64{100: 592}, true
	})
	if reads != readsBefore {
		t.Fatalf("rapid call re-read /proc (reads %d -> %d)", readsBefore, reads)
	}
	if math.Abs(cpu-25.0) > 0.01 || math.Abs(watCPU-15.0) > 0.01 {
		t.Fatalf("rapid call spiked to (%.2f%%, %.2f%%), want cached (25%%, 15%%)", cpu, watCPU)
	}

	// After 2.5s but with tiny dt < minCPUJiffies (e.g. 2 jiffies both busy = 100%): must keep previous 25%/15%.
	cpu, watCPU, _, _ = cpuUseSample(t0.Add(5500*time.Millisecond), func() (float64, float64, float64, int, map[int]float64, bool) {
		reads++
		return 1152, 5602, 63, 1, map[int]float64{100: 592}, true
	})
	if math.Abs(cpu-25.0) > 0.01 || math.Abs(watCPU-15.0) > 0.01 {
		t.Fatalf("tiny-dt call spiked to (%.2f%%, %.2f%%), want previous (25%%, 15%%)", cpu, watCPU)
	}
}
