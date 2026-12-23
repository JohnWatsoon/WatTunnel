package panel

import (
	"testing"
	"time"
)

func TestHostHistory(t *testing.T) {
	dir := t.TempDir()
	hh := newHostHist(dir)
	t0 := time.Now().Truncate(time.Hour).Add(-20 * time.Minute)
	add := func(sec int, cpu, rx float64) {
		hh.add("here", Host{CPUPct: cpu, MemPct: 40, SwapPct: -1, DiskPct: 60, NetRx: rx, NetTx: rx / 2}, t0.Add(time.Duration(sec)*time.Second))
	}
	add(0, 10, 1000)
	add(10, 30, 2000)
	add(20, -1, 500) // the server restarted: no speed from a counter that went back, and no CPU reading
	r := hostRows(hh.h["here"].fine, 0, 60)
	if len(r) != 1 || r[0][1] != 20 || r[0][3] != -1 || r[0][5] != 100 || r[0][6] != 50 {
		t.Fatalf("rows %v, want cpu 20, no swap, 100 and 50 B/s", r)
	}
	if hh.h["here"].rate[0] != -1 {
		t.Fatal("a restarted counter gave a speed")
	}
	hh.mu.Lock()
	hh.saveLocked(time.Now())
	hh.mu.Unlock()
	back := newHostHist(dir)
	if b := back.h["here"]; b == nil || len(b.fine) != 1 || len(b.coarse) != 1 || b.rate[0] != -1 {
		t.Fatalf("not read back: %+v", b)
	}
	hh.add("here", Host{SwapPct: -1}, t0.Add(25*time.Hour))
	if len(hh.h["here"].fine) != 1 {
		t.Fatal("minutes older than a day were kept")
	}
	if len(hh.h["here"].coarse) != 2 {
		t.Fatal("half hours must stay for 30 days")
	}
}
