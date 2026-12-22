package wat

import (
	"io"
	"math/rand"
	"sync"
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
			c.onDelivered(int(min(c.rate, link) * 0.05))
			c.tokLim = true
			c.limited = true
			for k := max(1, int(c.rate*0.05/1400/6)); k > 0; k-- { // an ack for every 6 packets
				c.sample(150*time.Millisecond+time.Duration(q/link*1e9), now)
			}
			if i%100 == 0 {
				c.sample(115*time.Millisecond+time.Duration(q/link*1e9), now)
			}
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
		} else {
			t.Logf("%.0f MB/s link: rate %.1f MB/s, mean queue %v", link/1e6, r/1e6, q)
		}
	}
}

// routesIO is a lossless link that sends each run of 12 packets over a route 15 to 75 ms long, like udp-hop.
type routesIO struct {
	*simIO
	mu    sync.Mutex
	n     int
	delay time.Duration
}

func (r *routesIO) Profile() Profile { return Profile{MTU: 1372, InitBps: 4e6, Spread: true} }
func (r *routesIO) Send(p []byte, _ int) error {
	r.mu.Lock()
	if r.n%12 == 0 {
		r.delay = time.Duration(15+rand.Intn(61)) * time.Millisecond
	}
	r.n++
	d := r.delay
	r.mu.Unlock()
	b := append([]byte(nil), p...)
	time.AfterFunc(d, func() { r.tx.out <- b })
	return nil
}

// Routes of different length are not loss: half of all packets were resent on such a path.
func TestSpreadRoutesAreNotLoss(t *testing.T) {
	up, down := newSimDir(0, 0, 1e9, time.Second, 1), newSimDir(0, 0, 1e9, time.Second, 2)
	open := func(server bool, tx, rx *simDir) *Session {
		s, err := NewSession(Config{Key: []byte("test-key"), SID: 7, Paths: 4, Server: server, MaxBps: 4e6},
			&routesIO{simIO: &simIO{tx, rx, make(chan struct{}), sync.Once{}}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	cli, srv := open(false, up, down), open(true, down, up)
	go func() {
		if st, err := srv.Accept(); err == nil {
			io.ReadFull(st, make([]byte, 1))
			st.Write(make([]byte, 12<<20))
		}
	}()
	st, err := cli.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	st.Write([]byte{1})
	defer time.AfterFunc(20*time.Second, func() { cli.Close() }).Stop()
	n, err := io.CopyN(io.Discard, st, 12<<20)
	s := srv.Stats()
	if err != nil {
		t.Fatalf("%d bytes, then %v; sender %+v", n, err, s)
	}
	t.Logf("%d of %d packets resent", s.Retrans, s.PktsOut)
	if s.Retrans*10 > s.PktsOut {
		t.Errorf("%d of %d packets resent on a link without loss", s.Retrans, s.PktsOut)
	}
}

// Widening the window of a running session must not let an old packet in twice.
func TestGrowReplayKeepsProtection(t *testing.T) {
	s := &Session{replayWin: replayWin, rxBits: make([]uint64, replayWin/64)}
	now := time.Now()
	for pn := uint64(0); pn < 5000; pn++ {
		if pn%7 != 0 {
			s.rxMark(pn, now)
		}
	}
	s.growReplay()
	for pn := uint64(0); pn < 5000; pn++ {
		missing := pn%7 == 0 && s.rxLargest-pn < replayWin
		if s.rxDup(pn) == missing {
			t.Fatalf("packet %d: refused=%v, missing=%v", pn, !missing, missing)
		}
	}
	s.rxMark(9000, now)
	if s.rxDup(8000) || !s.rxDup(9000) || !s.rxDup(4999) {
		t.Fatal("window wrong after moving on")
	}
}
