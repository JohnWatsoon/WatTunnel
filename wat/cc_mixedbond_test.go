package wat

import (
	"testing"
	"time"
)

// udp+tcp bond stuck at the pace floor: the TCP leg's kernel pacing adds 14 ms to every sample while the udp leg shows
// no queue. The rate must climb; the same delay on the udp leg is a queue and must still cut.
func TestMixedBondTCPLegDelayIsNotAQueue(t *testing.T) {
	run := func(udp time.Duration) float64 {
		now := time.Now()
		c := newCC(2e6, 2e5, 100e6, 8*time.Millisecond)
		c.anyRel = true
		c.sample(40*time.Millisecond, now)
		for i := 0; i < 60; i++ {
			now = now.Add(50 * time.Millisecond)
			c.limited = true
			c.relLeg = true
			c.sample(54*time.Millisecond, now)
			if i%3 == 0 { // some ticks see only the TCP leg
				c.relLeg = false
				c.sample(udp, now)
			}
			c.tick(now)
		}
		return c.rate
	}
	if r := run(42 * time.Millisecond); r < 50e6 {
		t.Errorf("rate %.1f MB/s, want it to climb", r/1e6)
	}
	if clean, queued := run(42*time.Millisecond), run(60*time.Millisecond); queued >= clean {
		t.Errorf("a queue on the udp leg did not slow the bond: %.1f against %.1f MB/s", queued/1e6, clean/1e6)
	}
}

// While the other direction fills the link, the idle direction of a udp+tcp bond sees that queue. It must keep its rate.
func TestMixedBondIdleDirectionKeepsRate(t *testing.T) {
	now := time.Now()
	c := newCC(8e6, 2e5, 100e6, 8*time.Millisecond)
	c.anyRel = true
	c.sample(40*time.Millisecond, now)
	for i := 0; i < 60; i++ {
		now = now.Add(50 * time.Millisecond)
		c.sample(100*time.Millisecond, now) // not limited: nothing of ours is waiting to be sent
		c.tick(now)
	}
	if c.rate < 8e6 {
		t.Fatalf("idle direction cut to %.2f MB/s", c.rate/1e6)
	}
}
