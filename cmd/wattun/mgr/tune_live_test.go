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
	if liveAuto("conns", "tcp", small) != "8" || liveAuto("conns", "bond", small) != "" {
		t.Error("liveAuto")
	}
}
