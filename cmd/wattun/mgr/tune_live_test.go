package mgr

import (
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/JohnWatsoon/WatTunnel/wat"
)

// A route's speed moves between runs. Auto tune must find a setting that is really faster and must leave the
// current one alone when nothing is.
func TestTuneSearchUnderNoise(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	run := func(truth map[string]float64) (kept map[string]int) {
		kept = map[string]int{}
		for i := 0; i < 1000; i++ {
			drift := 1.0
			res := tuneSearch([]string{"4", "8", "32"}, func(v string) float64 {
				drift *= 1 + r.NormFloat64()*0.01
				return truth[v] * drift * (1 + r.NormFloat64()*0.05)
			})
			kept[res.keep]++
		}
		return kept
	}
	if k := run(map[string]float64{"": 20, "4": 15, "8": 26, "32": 19}); k["8"] < 950 {
		t.Errorf("a value 30 %% faster was kept %d times of 1000", k["8"])
	}
	if k := run(map[string]float64{"": 20, "4": 20, "8": 20, "32": 20}); k[""] < 700 {
		t.Errorf("equal values: the current one stayed only %d times of 1000", k[""])
	}
	if k := run(map[string]float64{"": 20, "4": 14, "8": 12, "32": 0}); k[""] != 1000 {
		t.Errorf("slower values were kept: %v", k)
	}
}

func TestTuneSearchFailures(t *testing.T) {
	if r := tuneSearch([]string{"4"}, func(v string) float64 { return -1 }); r.keep != "" {
		t.Errorf("a value that could not be set was kept: %+v", r)
	}
	// the current setting has no link at all and a candidate works
	if r := tuneSearch([]string{"4"}, func(v string) float64 { return map[string]float64{"4": 9}[v] }); r.keep != "4" {
		t.Errorf("the only working value was not kept: %+v", r)
	}
}

func TestLiveKnobs(t *testing.T) {
	small := wat.HardwareProfile{TotalRAMMB: 1024, WinCap: 4 << 20, DefaultPoolConns: 8, DefaultSessions: 1}
	if k := liveKnobs("tcp", "tcp", small); !strings.Contains(k, "win-max:8,16") || strings.Contains(k, "win-max:8,16,32") {
		t.Errorf("a 1 GB host must not try big windows: %s", k)
	}
	if k := liveKnobs("reverse", "tcp", small); strings.Contains(k, "sessions") || strings.Contains(k, "mtu") {
		t.Errorf("reverse tunes only what the engine allows there: %s", k)
	}
	if k := liveKnobs("icmp", "icmp", small); strings.Contains(k, "conns") || strings.Contains(k, "sessions") {
		t.Errorf("icmp has no sessions or conns: %s", k)
	}
	if liveAuto("conns", "tcp", small, 1) != "8" || liveAuto("conns", "bond", small, 1) != "" {
		t.Error("liveAuto")
	}
}

// The exit server takes 128 connections from one address. Auto tune never tries, or keeps, more than half of that in
// all sessions together, whichever of the two numbers it is changing (PR 13).
func TestLiveValsStayUnderServerLimit(t *testing.T) {
	big := wat.HardwareProfile{DefaultPoolConns: 32, DefaultSessions: 2}
	conns := []string{"4", "8", "16", "24", "32", "48", "64"}
	for _, c := range []struct {
		k, kind         string
		vals            []string
		sessions, conns int
		want            string
	}{
		{"conns", "tcp", conns, 1, 0, "4 8 16 24 48 64"}, // 32 is what the engine picks itself
		{"conns", "tcp", conns, 0, 0, "4 8 16 24"},       // not set: the engine runs 2 sessions here
		{"conns", "tcp", conns, 8, 0, "4"},               // 8 is the engine's own number with 8 sessions
		{"conns", "tcp", conns, 8, 8, "4 8"},
		{"conns", "bond", conns, 0, 0, "4 8 16 24 32 48 64"},
		{"sessions", "tcp", []string{"1", "2", "4", "8"}, 0, 0, "1 4 8"}, // conns not set: the engine shares them out
		{"sessions", "tcp", []string{"1", "2", "4", "8"}, 1, 32, "1 2"},
		{"sessions", "udp", []string{"1", "2", "4"}, 1, 32, "1 2 4"}, // udp has no pool
		{"mtu", "tcp", []string{"8192", "16384"}, 8, 8, "8192 16384"},
	} {
		if got := strings.Join(liveVals(c.k, c.kind, c.vals, big, c.sessions, c.conns), " "); got != c.want {
			t.Errorf("%s on %s with sessions %d conns %d: %q, want %q", c.k, c.kind, c.sessions, c.conns, got, c.want)
		}
	}
}

// The tuning after a carrier test obeys the same limit.
func TestAtTuneStaysUnderServerLimit(t *testing.T) {
	oldAv, oldAr, oldSpawn, oldStats, oldSpeed, oldSleep, oldBusy, oldOut := av, ar, envSpawnClient, p1FetchStats, p1Speedtest, timeSleep, p2PortBusy, Stdout
	t.Cleanup(func() {
		av, ar, envSpawnClient, p1FetchStats, p1Speedtest, timeSleep, p2PortBusy, Stdout = oldAv, oldAr, oldSpawn, oldStats, oldSpeed, oldSleep, oldBusy, oldOut
	})
	timeSleep = func(int) {}
	p2PortBusy = func(int, string) bool { return false }
	p1FetchStats = func(string) string { return `{"alive":true,"rtt_ms":40}` }
	var last string
	envSpawnClient = func(args []string, _ string) (clientProc, error) {
		last = strings.Join(args, " ")
		return &killCount{}, nil
	}
	num := func(k string) int {
		_, v, _ := strings.Cut(last, "-"+k+"=")
		v, _, _ = strings.Cut(v, " ")
		return atoi(v)
	}
	// more is always faster here, so every step keeps the largest value it may try
	p1Speedtest = func(int, string) (bool, float64) {
		return true, float64(max(1, num("sessions")) * 100 * max(1, num("conns")))
	}
	av, ar = nil, nil
	avAdd("tcp", "tcp", "d", "203.0.113.10:20443", "20443", "", "", "", "", "", "", "")
	var tune string
	capture(t, func() { tune, _, _ = atTune([]int{0}) })
	if tune != "sessions: 16\nconns: 4" {
		t.Errorf("tuned %q, want 16 sessions with 4 connections each (64 in all)", tune)
	}
}

// tunePair is a paired reverse tunnel as Auto tune sees it. After an exit-only restart the entry side goes on saying
// "alive" while every stream it opens is about to be reset, until it is restarted too (field 2026-12-24, rws1).
// As on a real exit server, a pairing lists only its own unit and may not edit it: that takes the second pairing, tune2.
type tunePair struct {
	speed         func(conns string) float64 // 0 = the speed test fails
	conns         string                     // on the exit server, "" = automatic
	exit, entry   int                        // restarts of the exit half; the last one the entry half knows
	edits, probes int
	lose          int // the next edits are done, but their answer does not arrive
}

func newTunePair(t *testing.T, conns string, speed func(string) float64) *tunePair {
	t.Helper()
	f := &tunePair{speed: speed, conns: conns}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.probes++
		v := f.speed(f.conns)
		if f.entry != f.exit {
			v = 0
		}
		fmt.Fprintf(w, `{"ok":%v,"mb_per_s":%f,"seconds":1,"error":"stream reset"}`, v > 0, v/2)
	}))
	oldP, oldDial, oldRun, oldStats, oldNI, oldTTY := P, scepterDial, sysdRun, p1Stats, NonInteractive, IsTTY
	t.Cleanup(func() {
		srv.Close()
		P, scepterDial, sysdRun, p1Stats, NonInteractive, IsTTY = oldP, oldDial, oldRun, oldStats, oldNI, oldTTY
		twinMu.Lock()
		delete(twins, "tune1")
		twinMu.Unlock()
	})
	P.Conf, NonInteractive, IsTTY = t.TempDir(), true, false
	os.WriteFile(filepath.Join(P.Conf, "tune1.yml"), []byte("mode: client\ncarrier: tls\nreverse: true\npairing: true\npeer: 203.0.113.9:24200\nlisten: \":24200\"\nmetrics: "+
		strings.TrimPrefix(srv.URL, "http://")+"\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "tune2.yml"), []byte("mode: client\ncarrier: tls\npairing: true\npeer: 203.0.113.9:24201\n"), 0o600)
	p1Stats = func(string) (map[string]any, error) { return map[string]any{"alive": true, "rtt_ms": 40.0}, nil }
	sysdRun = func(a ...string) error {
		if a[0] == "restart" {
			f.entry = f.exit
		}
		return nil
	}
	scepterDial = func(via string) (ScepterClient, error) {
		return fnScepterClient(func(cmd string, a map[string]any) (ScepterResult, error) {
			ok := func(p map[string]any) (ScepterResult, error) {
				return ScepterResult{Code: scepterCodeOK, Params: p}, nil
			}
			switch cmd {
			case "scepter.hello":
				return ok(map[string]any{"host": map[string]any{"tunnel": "tune1-r"}})
			case "tunnel.edit":
				if a["name"] != "tune1-r" {
					t.Errorf("edited %v", a["name"])
				}
				if via == "tune1" {
					return ScepterResult{Code: scepterCodeBad, Params: map[string]any{"self": "tune1-r"}}, nil
				}
				set, _ := a["set"].(map[string]string)
				f.conns = set["conns"]
				f.exit++
				f.edits++
				if f.lose > 0 {
					f.lose--
					return ScepterResult{}, fmt.Errorf("no answer")
				}
				return ok(nil)
			}
			row := map[string]any{"name": "tune1-r", "conns": f.conns}
			if via != "tune1" {
				row = map[string]any{"name": via}
			}
			return ok(map[string]any{"ver": "5.0.0", "state_seq": 1.0, "tunnels": []any{row}})
		}), nil
	}
	return f
}

// Every connection count of a reverse tunnel is measured after both halves restarted, so none of them reads "no link".
func TestTuneLiveReverseMeasures(t *testing.T) {
	speed := map[string]float64{"": 60, "4": 30, "8": 60, "16": 90, "24": 70, "32": 65, "48": 50}
	f := newTunePair(t, "", func(c string) float64 { return speed[c] })
	var err error
	out := capture(t, func() { err = TuneLive("tune1") })
	if err != nil || f.conns != "16" || !strings.Contains(out, "TUNEKEEP=conns|16|90.0") {
		t.Errorf("err %v, the exit server ended on conns %q:\n%s", err, f.conns, out)
	}
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "TUNEROW=conns|") && (strings.HasSuffix(l, "|0.0") || strings.Contains(l, "|-")) {
			t.Errorf("a working value was reported as failed: %s", l)
		}
	}
}

// A number the owner set on the exit server is the current setting: it is what the others are compared with, and it
// comes back when none of them is faster.
func TestTuneLiveKeepsTheExitServersOwnConns(t *testing.T) {
	f := newTunePair(t, "20", func(c string) float64 {
		if c == "20" {
			return 60
		}
		return 40
	})
	var err error
	out := capture(t, func() { err = TuneLive("tune1") })
	if err != nil || f.conns != "20" || !strings.Contains(out, "TUNECUR=conns|20|") {
		t.Errorf("err %v, conns %q, want 20 back:\n%s", err, f.conns, out)
	}
}

// When nothing can be measured, Auto tune stops after two tries, puts the setting back and says so. It used to cut the
// tunnel once per value and then call the result "already at its fastest".
func TestTuneLiveStopsWhenNothingWorks(t *testing.T) {
	f := newTunePair(t, "20", func(string) float64 { return 0 })
	var err error
	out := capture(t, func() { err = TuneLive("tune1") })
	if err == nil || strings.Contains(out, "fastest") || strings.Contains(out, "TUNEDONE") {
		t.Errorf("err %v:\n%s", err, out)
	}
	if f.conns != "20" || f.edits > 3 || f.probes > 2 || f.entry != f.exit {
		t.Errorf("conns %q after %d edits and %d speed tests, entry side restarted: %v", f.conns, f.edits, f.probes, f.entry == f.exit)
	}
	if !strings.Contains(out, "TUNEROW=conns|now|-2.0") {
		t.Errorf("a failed speed test on a live link must not read as \"no link\":\n%s", out)
	}
}

// An edit whose answer got lost may have been done all the same: the owner's value is still put back.
func TestTuneLivePutsBackAfterLostAnswers(t *testing.T) {
	f := newTunePair(t, "20", func(string) float64 { return 60 })
	f.lose = 4 // both channels of the first two tries
	var err error
	out := capture(t, func() { err = TuneLive("tune1") })
	if err == nil || f.conns != "20" {
		t.Errorf("err %v, conns %q, want 20 back:\n%s", err, f.conns, out)
	}
}

// A search that ended early has not shown that the current settings are the fastest, and must not say so.
func TestTuneLiveSaysWhatItLeftOut(t *testing.T) {
	f := newTunePair(t, "20", func(c string) float64 {
		if c == "20" {
			return 60
		}
		return 0
	})
	var err error
	out := capture(t, func() { err = TuneLive("tune1") })
	if err != nil || f.conns != "20" || !strings.Contains(out, "TUNELEFT=conns|16,24,32,48") || strings.Contains(out, "fastest") {
		t.Errorf("err %v, conns %q:\n%s", err, f.conns, out)
	}
}

// Values the tunnel cannot run (two in a row) end the list, and the best of the others is still found.
func TestTuneSearchStopsAfterTwoFailures(t *testing.T) {
	var ran []string
	r := tuneSearch([]string{"4", "16", "32", "48", "64"}, func(v string) float64 {
		ran = append(ran, v)
		return map[string]float64{"": 20, "4": 15, "16": 30}[v]
	})
	if r.keep != "16" || strings.Join(ran[:5], " ") != " 4 16 32 48" || len(ran) != 9 {
		t.Errorf("kept %q after %q", r.keep, ran)
	}
	if r := tuneSearch([]string{"4", "8"}, func(string) float64 { return 0 }); !r.none || r.keep != "" {
		t.Errorf("nothing worked: %+v", r)
	}
}
