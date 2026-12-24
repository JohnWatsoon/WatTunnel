package wat

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// pacedPoolDir models a reliable TCP/H2-like carrier:
//   - queuedBytes counts ONLY bytes sitting in the local/socket send queue before wire serialization (d.free),
//     NOT bytes already in propagation flight (d.delay), matching poolConn.qb / TCPPoolClient.Backlogged().
//   - backlogLim flips Backlogged() true (like poolBacklogBytes).
//   - hardLim drops overflow packets (like poolConn.enqueue when poolQueue overflows).
type pacedPoolDir struct {
	mu         sync.Mutex
	delay      time.Duration
	bps        float64
	backlogLim int64
	hardLim    int64
	stallEvery time.Duration
	stallFor   time.Duration
	lastStall  time.Time
	stallUntil time.Time
	free       time.Time
	drops      atomic.Int64
	q          chan simItem
	out        chan []byte
	done       chan struct{}
}

func newPacedPoolDir(delay time.Duration, bps float64, backlogLim, hardLim int64, stallEvery, stallFor time.Duration, done chan struct{}) *pacedPoolDir {
	now := time.Now()
	d := &pacedPoolDir{
		delay:      delay,
		bps:        bps,
		backlogLim: backlogLim,
		hardLim:    hardLim,
		stallEvery: stallEvery,
		stallFor:   stallFor,
		lastStall:  now,
		q:          make(chan simItem, 16384),
		out:        make(chan []byte, 16384),
		done:       done,
	}
	go func() {
		for {
			select {
			case <-done:
				return
			case it := <-d.q:
				if w := time.Until(it.at); w > 0 {
					t := time.NewTimer(w)
					select {
					case <-done:
						t.Stop()
						return
					case <-t.C:
					}
				}
				select {
				case d.out <- it.p:
				case <-done:
					return
				}
			}
		}
	}()
	return d
}

func (d *pacedPoolDir) queuedBytesLocked(now time.Time) int64 {
	if !d.free.After(now) {
		return 0
	}
	return int64(d.free.Sub(now).Seconds() * d.bps)
}

func (d *pacedPoolDir) backlogged() bool {
	if d.backlogLim <= 0 {
		return false
	}
	d.mu.Lock()
	q := d.queuedBytesLocked(time.Now())
	d.mu.Unlock()
	return q >= d.backlogLim
}

func (d *pacedPoolDir) send(p []byte) {
	d.mu.Lock()
	now := time.Now()
	if d.hardLim > 0 && d.queuedBytesLocked(now) >= d.hardLim {
		d.mu.Unlock()
		d.drops.Add(1)
		return
	}
	if d.stallEvery > 0 && now.Sub(d.lastStall) >= d.stallEvery {
		d.lastStall = now
		d.stallUntil = now.Add(d.stallFor)
	}
	start := d.free
	if start.Before(now) {
		start = now
	}
	if start.Before(d.stallUntil) {
		start = d.stallUntil
	}
	d.free = start.Add(time.Duration(float64(len(p)+40) / d.bps * float64(time.Second)))
	at := d.free.Add(d.delay)
	d.mu.Unlock()
	cp := append([]byte(nil), p...)
	select {
	case d.q <- simItem{at, cp}:
	default:
		d.drops.Add(1)
	}
}

type pacedPoolLink struct {
	up, down *pacedPoolDir
	prof     Profile
	done     chan struct{}
}

func newPacedPoolLink(t testing.TB, delay time.Duration, bps float64, backlogLim, hardLim int64, stallEvery, stallFor time.Duration, prof Profile) *pacedPoolLink {
	l := &pacedPoolLink{prof: prof, done: make(chan struct{})}
	l.up = newPacedPoolDir(delay, bps, backlogLim, hardLim, stallEvery, stallFor, l.done)
	l.down = newPacedPoolDir(delay, bps, backlogLim, hardLim, stallEvery, stallFor, l.done)
	t.Cleanup(func() { close(l.done) })
	return l
}

type pacedPoolClient struct {
	l    *pacedPoolLink
	done chan struct{}
	once sync.Once
}

func (c *pacedPoolClient) Send(p []byte, _ int) error { c.l.up.send(p); return nil }
func (c *pacedPoolClient) Recv() ([]byte, int, net.Addr, error) {
	select {
	case p := <-c.l.down.out:
		return p, 0, strAddr("srv"), nil
	case <-c.done:
		return nil, 0, nil, io.EOF
	}
}
func (c *pacedPoolClient) SetPeer(net.Addr)   {}
func (c *pacedPoolClient) Close() error       { c.once.Do(func() { close(c.done) }); return nil }
func (c *pacedPoolClient) Profile() Profile   { return c.l.prof }
func (c *pacedPoolClient) Backlogged() bool   { return c.l.up.backlogged() }
func (c *pacedPoolClient) CopiesOnSend() bool { return true }

type pacedPoolRaw struct {
	l    *pacedPoolLink
	done chan struct{}
	once sync.Once
}

func (r *pacedPoolRaw) Recv() ([]byte, int, net.Addr, error) {
	select {
	case p := <-r.l.up.out:
		return p, 0, strAddr("cli"), nil
	case <-r.done:
		return nil, 0, nil, io.EOF
	}
}
func (r *pacedPoolRaw) SendTo(p []byte, _ int, _ net.Addr) error { r.l.down.send(p); return nil }
func (r *pacedPoolRaw) Close() error                             { r.once.Do(func() { close(r.done) }); return nil }
func (r *pacedPoolRaw) Profile() Profile                         { return r.l.prof }
func (r *pacedPoolRaw) BackloggedTo(_ net.Addr) bool             { return r.l.down.backlogged() }
func (r *pacedPoolRaw) CopiesOnSend() bool                       { return true }

func newPacedBondRig(t *testing.T, names []string, links []*pacedPoolLink, winMax uint64) (*Server, *Session, func() *Session) {
	t.Helper()
	key := []byte("bond-balanced-key")
	raws := make([]RawIO, len(links))
	kids := make([]PacketIO, len(links))
	for i, l := range links {
		raws[i] = &pacedPoolRaw{l: l, done: make(chan struct{})}
		kids[i] = &pacedPoolClient{l: l, done: make(chan struct{})}
	}
	srv := NewServer(Config{Key: key, WinMax: winMax}, NewMultiRaw(names, raws))
	srv.IdleTimeout = 30 * time.Second
	var srvSess atomic.Pointer[Session]
	go func() {
		for s := range srv.New {
			srvSess.Store(s)
			go func(s *Session) {
				for {
					st, err := s.Accept()
					if err != nil {
						return
					}
					go serveEndlessDownload(st)
				}
			}(s)
		}
	}()
	t.Cleanup(srv.Close)
	b, err := NewBondIO(kids, BondOptions{Names: names})
	if err != nil {
		t.Fatal(err)
	}
	cli, err := NewSession(Config{Key: key, WinMax: winMax}, b)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cli.Close)
	return srv, cli, func() *Session { return srvSess.Load() }
}

func serveEndlessDownload(st *Stream) {
	defer st.CloseWrite()
	var h [4]byte
	if _, err := io.ReadFull(st, h[:]); err != nil {
		return
	}
	total := int(binary.BigEndian.Uint32(h[:]))
	buf := make([]byte, 32<<10)
	for i := range buf {
		buf[i] = byte(i)
	}
	sent := 0
	for {
		n := len(buf)
		if total > 0 && total-sent < n {
			n = total - sent
		}
		if n == 0 {
			return
		}
		k, err := st.Write(buf[:n])
		sent += k
		if err != nil {
			return
		}
	}
}

func runSustainedMultiStream(t *testing.T, cli *Session, getSrv func() *Session, streams int, dur time.Duration) (earlyMBps, lateMBps float64, perSec []float64) {
	t.Helper()
	var totalBytes atomic.Int64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < streams; i++ {
		st, err := cli.OpenStream()
		if err != nil {
			t.Fatalf("open stream %d: %v", i, err)
		}
		var h [4]byte
		if _, err := st.Write(h[:]); err != nil {
			t.Fatalf("write hdr %d: %v", i, err)
		}
		wg.Add(1)
		go func(st *Stream) {
			defer wg.Done()
			defer st.Reset()
			buf := make([]byte, 64<<10)
			for {
				select {
				case <-stop:
					return
				default:
				}
				n, err := st.Read(buf)
				if n > 0 {
					totalBytes.Add(int64(n))
				}
				if err != nil {
					return
				}
			}
		}(st)
	}
	secs := int(dur / time.Second)
	perSec = make([]float64, 0, secs)
	var prev int64
	for s := 1; s <= secs; s++ {
		time.Sleep(time.Second)
		cur := totalBytes.Load()
		mbps := float64(cur-prev) / 1e6
		prev = cur
		perSec = append(perSec, mbps)
		if ss := getSrv(); ss != nil {
			st := ss.Stats()
			cs := ss.CarrierStats()
			t.Logf("t=%2ds rx=%.2f MB/s | srv rate=%.2f ceil=%.2f cwnd=%dKB inf=%dKB srtt=%v min=%v cuts=%d lost=%d spur=%d full=%d | legs=%+v",
				s, mbps, st.RateBps/1e6, st.CeilingBps/1e6, st.Cwnd/1024, st.Inflight/1024,
				st.SRTT.Round(time.Millisecond), st.MinRTT.Round(time.Millisecond), st.CC.LossCuts, st.CC.Lost, st.CC.Spurious, st.CC.PoolFull, cs)
		}
	}
	close(stop)
	cli.Close()
	wg.Wait()
	if len(perSec) >= 8 {
		for _, v := range perSec[1:5] {
			earlyMBps += v
		}
		earlyMBps /= 4
		for _, v := range perSec[len(perSec)-4:] {
			lateMBps += v
		}
		lateMBps /= 4
	}
	return earlyMBps, lateMBps, perSec
}

// ---- Fast deterministic unit tests pinning every balanced-mode bug fix ----

// Pin 1: 10s minRTT expiry on a queued slow leg must never flip qmin=0 onto it and crush a healthy fast leg.
func TestPathSetMinRTTNo10sInversion(t *testing.T) {
	ps := newPathSet([]string{"fast", "slow"}, true, PathTimings{}, false)
	base := time.Now().Add(-20 * time.Second)
	ps.mu.Lock()
	ps.p[0].minRTT, ps.p[0].srtt, ps.p[0].minAt = 80*time.Millisecond, 115*time.Millisecond, time.Now().Add(-3*time.Second)
	ps.p[0].w = 1.0
	ps.p[1].minRTT, ps.p[1].srtt, ps.p[1].minAt = 85*time.Millisecond, 500*time.Millisecond, base
	ps.p[1].w = 0.05
	ps.mu.Unlock()

	// Feed 20 rounds of ACKs (past 10s since slow's minAt): slow stays queued at 500ms, fast at 115ms (35ms queue).
	for range 20 {
		ps.mu.Lock()
		ps.p[0].adjAt = time.Now().Add(-200 * time.Millisecond)
		ps.p[1].adjAt = time.Now().Add(-200 * time.Millisecond)
		ps.mu.Unlock()
		ps.onAck(1, 500*time.Millisecond)
		ps.onAck(0, 115*time.Millisecond)
	}
	ps.mu.Lock()
	fastW, slowW, slowMin := ps.p[0].w, ps.p[1].w, ps.p[1].minRTT
	ps.mu.Unlock()
	if slowMin > 120*time.Millisecond {
		t.Fatalf("queued slow leg minRTT jumped to %v after >10s", slowMin)
	}
	if fastW < 0.9 || slowW > 0.1 {
		t.Fatalf("weights inverted: fast.w=%.3f slow.w=%.3f", fastW, slowW)
	}
}

// Pin 2: When a heavy leg is transiently full, a tiny-weight leg (<25% of max) gets at most 1 packet of earned
// credit and then bulkHeld pauses spillover until the next tick; if the heavy leg dies, the remaining leg resumes.
func TestPathSetSpilloverHoldAndBurstScale(t *testing.T) {
	ps := newPathSet([]string{"fast", "slow"}, true, PathTimings{}, false)
	ps.setProfiles([]Profile{
		{Reliable: true, MTU: 4096, MaxMTU: 16384},
		{Reliable: true, MTU: 4096, MaxMTU: 16384},
	})
	ps.mu.Lock()
	ps.p[0].w, ps.p[1].w = 1.0, 0.005
	ps.p[1].credit = 0.5 // slow earned a little credit
	ps.mu.Unlock()

	// Fast leg transiently full: slow has positive credit so allBulkBlocked returns false for 1 micro-burst.
	if ps.allBulkBlocked(1<<0, true) {
		t.Fatalf("expected slow leg with positive credit to get 1 packet before holding")
	}
	if p := ps.choose(16000, false); p != 1 {
		t.Fatalf("expected slow leg 1, got %d", p)
	}
	if !ps.isBulkHeld() {
		t.Fatalf("expected bulkHeld=true after slow leg spent its single micro-burst while heavy leg is full")
	}
	if ps.burstLeft != 0 {
		t.Fatalf("expected burstLeft=0 (1-pkt micro-burst) for tiny-weight leg, got %d", ps.burstLeft)
	}
	// Next pump round with fast still full and slow credit now <= 0: allBulkBlocked must hold immediately.
	if !ps.allBulkBlocked(1<<0, true) {
		t.Fatalf("expected allBulkBlocked=true once slow leg has credit<=0 while heavy leg is full")
	}
	// If fast leg actually dies, slow leg immediately becomes unblocked and carries full traffic.
	ps.mu.Lock()
	ps.p[0].state = pDead
	ps.mu.Unlock()
	if ps.allBulkBlocked(1<<0, true) {
		t.Fatalf("slow leg stayed blocked after heavy leg died")
	}
}

// Pin 3: PROBE_RTT drainFloor covers the largest bonded path's packet size and draining never wipes maxBW.
func TestCCProbeRTTDrainFloorAndNoBWWipe(t *testing.T) {
	c := newCC(8e6, 2e5, 200e6, 8*time.Millisecond)
	c.reliable = true
	c.maxPlain = 4096 - overhead
	c.maxPathPlain = 16384 - overhead
	c.minRTT = 80 * time.Millisecond
	c.srtt = 160 * time.Millisecond
	c.maxBW = 15e6
	c.bwSeen = true
	c.bwRing[0] = 15e6
	c.bwLen = 1

	oneBigPkt := 16384 + ipIcmpHdr
	if floor := c.drainFloor(); floor < 4*oneBigPkt {
		t.Fatalf("drainFloor=%d < 4 * big packet (%d): mixed 4KB+16KB bond would deadlock PROBE_RTT", floor, 4*oneBigPkt)
	}

	// Simulate 2 seconds of draining while inflight stays above drainFloor (e.g. a slow leg still in flight)
	// with zero delivered bytes and cwndLim=true (busy=true): maxBW must not be wiped during PROBE_RTT.
	now := time.Now()
	c.draining = true
	c.probeAt = now.Add(probeRTTEvery)
	c.probeStart = now
	c.inflight = c.drainFloor() + 1000
	c.bwAt = now
	for i := 1; i <= 20; i++ {
		c.tickReliable(now.Add(time.Duration(i)*100*time.Millisecond), false, true)
	}
	if !c.draining {
		t.Fatalf("expected draining to still be active at 2s (< probeRTTMax=%v)", probeRTTMax)
	}
	if c.maxBW < 14e6 {
		t.Fatalf("PROBE_RTT drain wiped maxBW: got %.2f MB/s, want >= 14 MB/s", c.maxBW/1e6)
	}
}

// Pin 4: Late spurious ACKs arriving on a subsequent tick (lost==0, spur>0) still stretch relLossMul and unwind ceiling.
func TestCCReliableLossV2LateSpurious(t *testing.T) {
	if !relV2 {
		t.Skip("v1 forced")
	}
	c := newCC(20e6, 2e5, 100e6, 8*time.Millisecond)
	c.reliable, c.direct, c.minRate, c.hardMin = true, false, 8e6, 2e5
	// Tick 1: premature timeout before TCP delivers late packets.
	c.sentN, c.lostN, c.spuriousN = 200, 20, 0
	if !c.reliableLoss(c.sentN, c.lostN) {
		t.Fatal("expected initial cut on non-direct reliable carrier")
	}
	ceilAfterCut := c.ceiling
	mulBefore := c.relLossMul
	// Tick 2: late TCP ACKs arrive -> lost=0, spur=20.
	c.sentN, c.lostN, c.spuriousN = 200, 0, 20
	if c.reliableLoss(c.sentN, c.lostN) {
		t.Fatal("spurious-only tick must not cut")
	}
	if c.relLossMul <= mulBefore {
		t.Fatalf("relLossMul did not stretch on late spurious tick: %.2f -> %.2f", mulBefore, c.relLossMul)
	}
	if c.ceiling <= ceilAfterCut*1.05 {
		t.Fatalf("spurious ceiling did not unwind faster: %.2f -> %.2f", ceilAfterCut/1e6, c.ceiling/1e6)
	}
}

// ---- End-to-end balanced-bond regression tests ----

// inTries runs a measurement up to three times and fails when every run is too slow (run returns why, "" is fine). The
// speeds vary from run to run: 1 run in 7 of the first test below is under its bound, on 4.7.0 as on 5.0.0. A collapse
// is there every time.
func inTries(t *testing.T, run func(t *testing.T) string) {
	t.Helper()
	var slow string
	for try := 0; try < 3; try++ {
		t.Run("try", func(t *testing.T) { slow = run(t) })
		if slow == "" || raceBuild || t.Failed() {
			return
		}
		t.Log(slow)
	}
	t.Fatalf("%s, in 3 tries", slow)
}

// End-to-end 1: Lean VPS (4 MB WinMax) single-stream download over 20 MB/s fast + 0.3 MB/s slow balanced bond.
// Before fix: collapsed to ~3.1 MB/s (drops to 0.29 MB/s) due to 256 KB spillover bursts and 1.3s HOL stalls.
func TestBondBalancedLeanWinHOL(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	inTries(t, func(t *testing.T) string {
		pDir := Profile{Reliable: true, NoDirect: false, MTU: 4096, MaxMTU: 16384, InitBps: 4e6}
		links := []*pacedPoolLink{
			newPacedPoolLink(t, 40*time.Millisecond, 20e6, 512<<10, 2<<20, 0, 0, pDir),
			newPacedPoolLink(t, 45*time.Millisecond, 0.3e6, 256<<10, 1<<20, 0, 0, pDir),
		}
		_, cli, getSrv := newPacedBondRig(t, []string{"fast-tcp", "slow-h2"}, links, 4<<20)
		early, late, _ := runSustainedMultiStream(t, cli, getSrv, 1, 10*time.Second)
		t.Logf("summary: early=%.2f MB/s late=%.2f MB/s", early, late)
		if late < 12.0 {
			return fmt.Sprintf("balanced single-stream lean-win HOL collapsed: early=%.2f MB/s, late=%.2f MB/s (fast leg alone is 20 MB/s)", early, late)
		}
		return ""
	})
}

// End-to-end 2: NoDirect h2 (4KB) + Direct tcp (16KB) bond past 8s PROBE_RTT and 10s minRTT window.
// Before fix: PROBE_RTT deadlocked at cwnd=15KB < 16KB packet and wiped maxBW, dropping rx to 0.20 MB/s at t=10s.
func TestBondBalancedNoDirectProbeRTTWipe(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	inTries(t, func(t *testing.T) string {
		pNoDir := Profile{Reliable: true, NoDirect: true, MTU: 4096, MaxMTU: 16384, InitBps: 4e6}
		pDir := Profile{Reliable: true, NoDirect: false, MTU: 4096, MaxMTU: 16384, InitBps: 4e6}
		links := []*pacedPoolLink{
			newPacedPoolLink(t, 40*time.Millisecond, 1e6, 300<<10, 1<<20, 0, 0, pNoDir),
			newPacedPoolLink(t, 40*time.Millisecond, 10e6, 700<<10, 2<<20, 0, 0, pDir),
		}
		_, cli, getSrv := newPacedBondRig(t, []string{"h2", "tcp"}, links, 0)
		early, late, perSec := runSustainedMultiStream(t, cli, getSrv, 4, 14*time.Second)
		minSec := 1e9
		for _, v := range perSec[7:] {
			if v < minSec {
				minSec = v
			}
		}
		t.Logf("summary: early=%.2f MB/s late=%.2f MB/s minSec(t>=8s)=%.2f MB/s", early, late, minSec)
		if late < 8.0 || minSec < 4.0 {
			return fmt.Sprintf("balanced NoDirect PROBE_RTT collapsed: early=%.2f late=%.2f minSec=%.2f MB/s", early, late, minSec)
		}
		return ""
	})
}

// End-to-end 3: Forward h2+tls+tcp bond where h2 has periodic 500ms TCP retransmit stalls.
// Before fix: repeated spurious loss cuts throttled the bond and wrongly declared h2 dead.
func TestBondBalancedNoDirectStallRecovery(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	inTries(t, func(t *testing.T) string {
		pNoDir := Profile{Reliable: true, NoDirect: true, MTU: 4096, MaxMTU: 16384, InitBps: 4e6}
		pDir := Profile{Reliable: true, NoDirect: false, MTU: 4096, MaxMTU: 16384, InitBps: 4e6}
		links := []*pacedPoolLink{
			newPacedPoolLink(t, 45*time.Millisecond, 0.5e6, 256<<10, 1<<20, 4*time.Second, 500*time.Millisecond, pNoDir),
			newPacedPoolLink(t, 40*time.Millisecond, 10e6, 512<<10, 2<<20, 0, 0, pDir),
			newPacedPoolLink(t, 40*time.Millisecond, 10e6, 512<<10, 2<<20, 0, 0, pDir),
		}
		_, cli, getSrv := newPacedBondRig(t, []string{"h2", "tls", "tcp"}, links, 0)
		early, late, _ := runSustainedMultiStream(t, cli, getSrv, 4, 12*time.Second)
		t.Logf("summary: early=%.2f MB/s late=%.2f MB/s", early, late)
		if late < 13.0 {
			return fmt.Sprintf("balanced h2+tls+tcp with periodic h2 stalls collapsed: early=%.2f late=%.2f MB/s", early, late)
		}
		return ""
	})
}

// End-to-end 4: Mixed udp+tcp balanced bond past 10s — tcp's minRTT must not expire to its queued RTT and invert share.
func TestBondBalancedMixedUDPTCP(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	inTries(t, func(t *testing.T) string {
		pUDP := Profile{Reliable: false, MTU: 1400, MaxMTU: 1400, InitBps: 4e6}
		pTCP := Profile{Reliable: true, NoDirect: false, MTU: 4096, MaxMTU: 16384, InitBps: 4e6}
		links := []*pacedPoolLink{
			newPacedPoolLink(t, 30*time.Millisecond, 8e6, 0, 200<<10, 0, 0, pUDP),
			newPacedPoolLink(t, 40*time.Millisecond, 10e6, 500<<10, 2<<20, 0, 0, pTCP),
		}
		_, cli, getSrv := newPacedBondRig(t, []string{"udp", "tcp"}, links, 0)
		early, late, _ := runSustainedMultiStream(t, cli, getSrv, 4, 12*time.Second)
		t.Logf("summary: early=%.2f MB/s late=%.2f MB/s", early, late)
		if late < 10.0 {
			return fmt.Sprintf("balanced mixed udp+tcp collapsed: early=%.2f MB/s, late=%.2f MB/s", early, late)
		}
		return ""
	})
}
