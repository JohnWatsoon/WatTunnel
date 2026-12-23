package panel

import (
	"testing"
	"time"
)

type countBE struct {
	fakeBE
	in *float64
}

func (b countBE) Stats(string) (Counters, bool) {
	*b.in += 1e6
	return Counters{Alive: true, BytesIn: *b.in}, true
}

// A browser that joins just after a sample must not turn the rate into 0.
func TestQuickSecondSampleKeepsTheRate(t *testing.T) {
	s, _ := newTestServer(t, "")
	s.be = countBE{in: new(float64)}
	names := s.be.Tunnels()
	if len(names) == 0 {
		t.Fatal("the fake backend has no tunnel")
	}
	now := time.Now().Add(time.Hour)
	s.sample(now)
	s.sample(now.Add(time.Second))
	rate := func() float64 { r := s.live[names[0].Name]; return r.Down + r.Up }
	want := rate()
	if want <= 0 {
		t.Fatalf("rate after two samples = %v", want)
	}
	s.sample(now.Add(time.Second + 50*time.Millisecond))
	if got := rate(); got != want {
		t.Fatalf("rate after a quick third sample = %v, want %v", got, want)
	}
}
