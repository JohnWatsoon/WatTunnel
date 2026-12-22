package wat

import (
	"io"
	"testing"
	"time"
)

// Round trip above the 120 ms timer floor: without a first RTT sample every packet was declared lost before its ack
// came, a lost packet gives no sample, and the sender resent the same window forever (Iran-Kharej at 150 ms, 2026-12-22).
func TestFarPathFirstTransfer(t *testing.T) {
	cli, srv, _, _ := newPair(t, 0, 90*time.Millisecond, 20e6, Config{})
	defer cli.Close()
	defer srv.Close()
	const n = 4 << 20
	go func() {
		if st, err := srv.Accept(); err == nil {
			io.ReadFull(st, make([]byte, 1))
			st.Write(make([]byte, n))
		}
	}()
	st, err := cli.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	st.Write([]byte{1})
	defer time.AfterFunc(20*time.Second, func() { cli.Close() }).Stop()
	t0 := time.Now()
	if got, err := io.CopyN(io.Discard, st, n); err != nil {
		t.Fatalf("stuck after %d of %d bytes: %v", got, n, err)
	}
	s := srv.Stats()
	t.Logf("%.1f s, %d of %d packets resent", time.Since(t0).Seconds(), s.Retrans, s.PktsOut)
	if s.Retrans*20 > s.PktsOut {
		t.Errorf("%d of %d packets resent on a link without loss", s.Retrans, s.PktsOut)
	}
}

// One fast route must not turn the usual, longer one into a "queue" that pins udp-hop at the pace floor; a queue the
// sender builds itself must still be drained.
func TestSpreadLongRouteIsNotAQueue(t *testing.T) {
	run := func(link float64, ticks int) (rate float64, queue time.Duration) {
		now := time.Now()
		c := newCC(3e6, 2e5, 100e6, 8*time.Millisecond)
		c.spread = true
		var q, sum float64 // bytes waiting at the link, and their delay
		for i := 0; i < ticks; i++ {
			now = now.Add(50 * time.Millisecond)
			q = max(0, q+(c.rate-link)*0.05)
			sum += q / link
			rtt := 150 * time.Millisecond
			if i%100 == 0 {
				rtt = 115 * time.Millisecond
			}
			c.limited = true
			c.sample(rtt+time.Duration(q/link*1e9), now)
			c.tick(now)
		}
		return c.rate, time.Duration(sum / float64(ticks) * 1e9)
	}
	if r, _ := run(1e9, 120); r < 30e6 {
		t.Errorf("free link: %.1f MB/s after 6 s, want it to climb", r/1e6)
	}
	for _, link := range []float64{1e6, 4e6, 10e6, 30e6} {
		if r, q := run(link, 1200); r < link/3 || q > 150*time.Millisecond {
			t.Errorf("%.0f MB/s link: rate %.1f MB/s, mean queue %v", link/1e6, r/1e6, q)
		}
	}
}
