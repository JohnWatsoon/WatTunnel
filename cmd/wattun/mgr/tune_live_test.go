package mgr

import (
	"math/rand"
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
