package sysutil

import (
	"os"
	"path/filepath"
	"testing"
)

func fakeProc(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for n, s := range files {
		p := filepath.Join(dir, n)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestReadHostMetrics(t *testing.T) {
	dir := fakeProc(t, map[string]string{
		"uptime":  "1000.50 3000\n",
		"loadavg": "0.52 0.4 0.3 1/200 99\n",
		"meminfo": "MemTotal: 1024000 kB\nMemFree: 1 kB\nMemAvailable: 256000 kB\nSwapTotal: 2048 kB\nSwapFree: 1024 kB\n",
		"net/route": "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" +
			"wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n" +
			"eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" +
			"docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n",
		"net/dev": "Inter-|   Receive\n face |bytes\n    lo: 9 1 0 0 0 0 0 0 9 1 0 0 0 0 0 0\n  eth0:5000 1 0 0 0 0 0 0 7000 1 0 0 0 0 0 0\n",
	})
	h := readHostMetrics(dir)
	if h.Uptime != 1000 || h.Load1 != 0.52 || h.MemPct != 75 || h.MemMB != 1000 || h.SwapPct != 50 || h.NetRx != 5000 || h.NetTx != 7000 {
		t.Fatalf("%+v", h)
	}
	if h = readHostMetrics(t.TempDir()); h.SwapPct != -1 || h.NetRx != -1 {
		t.Fatalf("unknown numbers must be -1: %+v", h)
	}
}

func TestReadProcs(t *testing.T) {
	tail := " 0 0 0 0 0 0 0 0 0 0 30 12 0 0 20 0 1 0 5000 100000 256 0\n"
	dir := fakeProc(t, map[string]string{
		"stat":     "cpu  100 0 50 800 50 0 0 0 77 0\n",
		"uptime":   "1000 1\n",
		"7/stat":   "7 (my (odd) name) S" + tail,
		"8/stat":   "8 (wattun) S" + tail,
		"8/status": "Name:\twattun\nUid:\t1001\t1001\t1001\t1001\n",
		"9/stat":   "9 (short) S 1\n",
	})
	l, total := readProcs(dir)
	if total != 1000 || len(l) != 2 {
		t.Fatalf("total %v, %+v", total, l)
	}
	for _, p := range l {
		if p.ticks != 42 || p.Up != 950 || p.MemMB <= 0 {
			t.Fatalf("%+v", p)
		}
		if p.PID == 7 && (p.Name != "my (odd) name" || p.Ours) || p.PID == 8 && !p.Ours {
			t.Fatalf("%+v", p)
		}
	}
	if u := procUID(dir, 8); u != "1001" {
		t.Fatalf("uid %q", u)
	}
	top := topOf([]Proc{{PID: 1, CPU: 5}, {PID: 2, CPU: 4}, {PID: 3, CPU: 3}, {PID: 4, MemMB: 900}}, 2)
	if len(top) != 2 || top[0].PID != 1 || top[1].PID != 4 {
		t.Fatalf("want the busiest and the biggest: %+v", top)
	}
}
