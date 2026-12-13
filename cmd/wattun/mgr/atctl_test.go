package mgr

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

type killCount struct{ n atomic.Int32 }

func (k *killCount) Kill() error { k.n.Add(1); return nil }

// The panel's skip/stop buttons append to the control file; a skip counts only for the carrier it names, a stop
// always, and a line is acted on once.
func TestAtCtlSkipStop(t *testing.T) {
	f := filepath.Join(t.TempDir(), "job.ctl")
	oldPath, oldSeen := atCtlPath, atCtlSeen
	t.Cleanup(func() { atCtlPath, atCtlSeen = oldPath, oldSeen; atCtlHit.Store(0) })
	atCtlPath, atCtlSeen = f, 0
	add := func(l string) {
		fh, _ := os.OpenFile(f, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		fh.WriteString(l + "\n")
		fh.Close()
	}
	if h := atCtlPoll("udp"); h != 0 {
		t.Fatalf("no file: %d", h)
	}
	add("skip udp")
	if h := atCtlPoll("tcp"); h != 0 {
		t.Fatalf("a skip for udp hit tcp: %d", h)
	}
	add("skip tcp")
	if h := atCtlPoll("tcp"); h != atCtlSkip {
		t.Fatalf("skip tcp: %d", h)
	}
	if h := atCtlPoll("tcp"); h != 0 {
		t.Fatalf("the same line acted on twice: %d", h)
	}
	// a running probe: the watcher kills its client on stop
	k := &killCount{}
	stop := atWatch("tls", k)
	add("stop")
	deadline := time.Now().Add(3 * time.Second)
	for atCtlHit.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	stop()
	if atCtlHit.Load() != atCtlStop || k.n.Load() != 1 {
		t.Fatalf("stop: hit=%d kills=%d", atCtlHit.Load(), k.n.Load())
	}
}

// The console's own keys during a carrier test (field report 2026-12-04): s skips, q stops, other keys do nothing.
func TestAtKeyPoll(t *testing.T) {
	defer feed("xs")()
	if h := atKeyPoll(); h != atCtlSkip {
		t.Fatalf("s: got %d", h)
	}
	defer feed("q")()
	if h := atKeyPoll(); h != atCtlStop {
		t.Fatalf("q: got %d", h)
	}
	defer feed("[A")()
	if h := atKeyPoll(); h != 0 {
		t.Fatalf("Enter or an arrow key must not stop the test: got %d", h)
	}
}

// 4.6.3: a previous carrier test stopped with 'q' (atStop=true) or a stale atCtlHit must NEVER poison
// subsequent autoTest runs in the same wattun session, and reverse-only tests must send a brief direct knock
// to wake Kharej's autowatch before probing reverse carriers.
func TestAutoTestResetsStaleStopAndWakesReverse(t *testing.T) {
	oldSpawn, oldStats, oldSpeed, oldSleep, oldBusy, oldVer, oldPreset, oldQuiet, oldOut :=
		envSpawnClient, p1FetchStats, p1Speedtest, timeSleep, p2PortBusy, engineVer, atPreset, atQuiet, Stdout
	t.Cleanup(func() {
		envSpawnClient, p1FetchStats, p1Speedtest, timeSleep, p2PortBusy, engineVer, atPreset, atQuiet, Stdout =
			oldSpawn, oldStats, oldSpeed, oldSleep, oldBusy, oldVer, oldPreset, oldQuiet, oldOut
		atStop = false
		atGSkip = ""
		atCtlHit.Store(0)
	})
	timeSleep = func(int) {}
	p2PortBusy = func(int, string) bool { return false }
	engineVer = func() string { return "4.6.3" }
	atQuiet = true
	p1FetchStats = func(string) string { return `{"alive":true,"rtt_ms":40}` }
	p1Speedtest = func(int, string) (bool, float64) { return true, 10 }
	var spawned []string
	envSpawnClient = func(args []string, _ string) (clientProc, error) {
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "-carrier" {
				rev := ""
				for _, a := range args {
					if a == "-reverse" {
						rev = ":rev"
					}
				}
				spawned = append(spawned, args[i+1]+rev)
				break
			}
		}
		return &killCount{}, nil
	}

	// Poison global state as if a prior test was ended with 'q'
	atStop = true
	atGSkip = "tcp"
	atCtlHit.Store(atCtlStop)
	atPreset = "reverse"

	tok := Token{
		Carrier: "auto",
		Peer:    "203.0.113.10",
		Key:     "testkey1234567890",
		Auto:    "d=udp:12345,tcp:12346;r=tcp:22346",
	}
	done := autoTest(tok)
	defer done()

	if atStop {
		t.Fatal("atStop remained true after autoTest")
	}
	if len(av) == 0 {
		t.Fatal("autoTest truncated all variants due to stale atStop")
	}
	// First spawn must be the direct icmp knock to wake Kharej's autowatch, followed by reverse probes
	if len(spawned) < 2 || spawned[0] != "icmp" {
		t.Fatalf("expected initial direct icmp knock before reverse probes, got %v", spawned)
	}
	if got := atWaitFor(variant{Kind: "r"}); got < 36 {
		t.Fatalf("atWaitFor(reverse) = %d, want >= 36", got)
	}
}
