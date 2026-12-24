package wat

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func TestRelLossMulDecaysOnCleanTicks(t *testing.T) {
	c := newCC(8e6, 2e5, 64e6, 8*time.Millisecond)
	c.reliable = true
	c.srtt = 80 * time.Millisecond
	c.rttvar = 10 * time.Millisecond

	// Drive relLossMul to its ceiling via spurious retransmits.
	for i := 0; i < 20; i++ {
		c.spuriousN = 4
		c.reliableLossV2(100, 4)
	}
	if c.relLossMul < relLossMulMax-0.01 {
		t.Fatalf("relLossMul = %.2f, want ~%d", c.relLossMul, relLossMulMax)
	}
	if got := c.pto(); got < 3*time.Second {
		t.Fatalf("bulk pto = %v, want >= 3s at max relLossMul", got)
	}
	// Interactive prioPTO must stay well under 1 s even when relLossMul is maxed.
	if got := c.prioPTO(); got > 600*time.Millisecond {
		t.Fatalf("prioPTO = %v, want <= 600ms regardless of relLossMul", got)
	}

	// Clean ticks (lost == 0, spur == 0) must smoothly unwind relLossMul back to 1.0.
	for i := 0; i < 600; i++ {
		c.reliableLossV2(100, 0)
	}
	if c.relLossMul != 1 {
		t.Fatalf("relLossMul after clean ticks = %.4f, want 1.0", c.relLossMul)
	}
}

func TestSweepBlackholesSkipAndKill(t *testing.T) {
	c1a, c1b := net.Pipe()
	c2a, c2b := net.Pipe()
	defer c1a.Close()
	defer c1b.Close()
	defer c2a.Close()
	defer c2b.Close()

	p1 := newPoolConn(c1a, nil)
	p2 := newPoolConn(c2a, nil)
	defer p1.fail()
	defer p2.fail()
	// Give each conn a distinct dummy *net.TCPConn pointer so the probe seam can tell them apart.
	var t1, t2 net.TCPConn
	p1.tc, p2.tc = &t1, &t2

	state := map[*net.TCPConn]struct {
		unacked uint32
		retrans uint8
	}{
		&t1: {0, 0},
		&t2: {0, 0},
	}
	orig := tcpRTOProbe
	tcpRTOProbe = func(tc *net.TCPConn) (uint32, uint8, bool) {
		if st, ok := state[tc]; ok {
			return st.unacked, st.retrans, true
		}
		return 0, 0, false
	}
	t.Cleanup(func() { tcpRTOProbe = orig })

	conns := []*poolConn{p1, p2}

	// 3 RTOs marks p1 suspect: leastQueued and pinnedConn skip it while p2 is healthy, without killing p1 yet.
	state[&t1] = struct {
		unacked uint32
		retrans uint8
	}{2, poolRTOSuspect}
	sweepBlackholes(conns)
	if !p1.suspect.Load() || p2.suspect.Load() {
		t.Fatalf("suspect p1=%v p2=%v, want true/false", p1.suspect.Load(), p2.suspect.Load())
	}
	if got := leastQueued(conns, 0); got != p2 {
		t.Fatalf("leastQueued picked suspect conn instead of healthy sibling")
	}
	if got := pinnedConn(conns, PinLaneBase); got != nil {
		t.Fatalf("pinnedConn returned suspect conn, want nil")
	}
	select {
	case <-p1.done:
		t.Fatal("p1 killed too early at poolRTOSuspect")
	default:
	}

	// Recovery clears suspect.
	state[&t1] = struct {
		unacked uint32
		retrans uint8
	}{0, 0}
	sweepBlackholes(conns)
	if p1.suspect.Load() {
		t.Fatal("suspect did not clear after recovery")
	}

	// If both conns sit at poolRTOKill (brief route blip), neither is killed until poolRTOKillSolo.
	state[&t1] = struct {
		unacked uint32
		retrans uint8
	}{1, poolRTOKill}
	state[&t2] = struct {
		unacked uint32
		retrans uint8
	}{1, poolRTOKill}
	sweepBlackholes(conns)
	select {
	case <-p1.done:
		t.Fatal("p1 killed when no healthy sibling existed below solo threshold")
	default:
	}

	// When p2 is healthy and p1 hits poolRTOKill, p1 is killed immediately.
	state[&t2] = struct {
		unacked uint32
		retrans uint8
	}{0, 0}
	before := PoolBlackholeKills()
	sweepBlackholes(conns)
	select {
	case <-p1.done:
	default:
		t.Fatal("p1 was not killed at poolRTOKill with healthy sibling")
	}
	if PoolBlackholeKills() <= before {
		t.Fatal("PoolBlackholeKills did not increment")
	}
}

type fakeClampChooser struct {
	profs  []Profile
	clamps []int
}

func (f *fakeClampChooser) NumPaths() int             { return len(f.profs) }
func (f *fakeClampChooser) PathProfile(i int) Profile { return f.profs[i] }
func (f *fakeClampChooser) ChoosePath(int, bool) int  { return 0 }
func (f *fakeClampChooser) PathClamp(i int) int       { return f.clamps[i] }

func TestDgramBurstAndClampedMTUUnstall(t *testing.T) {
	// 1. Burst absorption: 200 WireGuard-sized datagrams fit without DgramDropRx.
	s := &Session{dgIn: make(chan Datagram, dgramRxCap)}
	payload := make([]byte, 1280)
	for i := 0; i < 200; i++ {
		s.onDgram(1, 51820, payload)
	}
	if s.stats.DgramDropRx != 0 || s.stats.DgramRecv != 200 {
		t.Fatalf("burst recv=%d dropRx=%d, want 200 / 0", s.stats.DgramRecv, s.stats.DgramDropRx)
	}

	// 2. Clamped bond: an oversize queued datagram must be dropped instead of head-of-line stalling smaller ones.
	fc := &fakeClampChooser{
		profs:  []Profile{{MTU: 1400, MaxMTU: 1400}},
		clamps: []int{640},
	}
	s2 := &Session{
		maxPlain: 1400 - overhead,
		chooser:  fc,
	}
	big := append([]byte{frDgram, 1, 53}, make([]byte, 1200)...)
	small := []byte{frDgram, 1, 53, 4, 'p', 'i', 'n', 'g'}
	s2.dq = [][]byte{big, small}
	s2.dqBytes = len(big) + len(small)

	clampedPlain := 640 - overhead
	got := s2.takeDgrams(nil, clampedPlain, clampedPlain, false)
	if !bytes.Equal(got, small) {
		t.Fatalf("takeDgrams = %x, want small frame %x after dropping oversize", got, small)
	}
	if s2.stats.DgramDropSize != 1 || len(s2.dq) != 0 {
		t.Fatalf("dropSize=%d dq=%d, want 1 / 0", s2.stats.DgramDropSize, len(s2.dq))
	}
}

func TestNextWakeAvoidsBusySpin(t *testing.T) {
	now := time.Now()
	s := &Session{
		cc:    newCC(10e6, 2e5, 64e6, 8*time.Millisecond),
		lanes: []int{0},
	}
	s.cc.srtt = 100 * time.Millisecond
	s.cc.tickAt = now
	s.sent = []*sentPkt{{pn: 1, at: now, size: 1200}}
	s.inflight = 1200

	// Packet in flight, no pending ACK, no queued work -> must sleep for ~50 ms (next cc.tick), NOT 1 ms.
	if d := s.nextWake(now, false); d < 40*time.Millisecond {
		t.Fatalf("in-flight idle nextWake = %v, want >= 40ms", d)
	}

	// Pending ACK -> must wake within 2 ms.
	s.ackPend = 1
	s.ackSince = now
	if d := s.nextWake(now, false); d > 2*time.Millisecond {
		t.Fatalf("ackPend nextWake = %v, want <= 2ms", d)
	}
}

func TestServerPreUnmaskedParity(t *testing.T) {
	key := []byte("pre-unmasked-server-test-key-32b")
	srvRaw, err := NewUDPServer("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvRaw.Close()
	srv := NewServer(Config{Key: key}, srvRaw)
	defer srv.Close()

	// Exercise both masked (default) and plain (NoMask) clients against the same Server.
	for _, noMask := range []bool{false, true} {
		cliIO, err := NewUDPClient(srvRaw.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		cli, err := NewSession(Config{Key: key, NoMask: noMask}, cliIO)
		if err != nil {
			cliIO.Close()
			t.Fatal(err)
		}
		st, err := cli.OpenStream()
		if err != nil {
			cli.Close()
			t.Fatal(err)
		}
		msg := []byte("hello-masked-parity")
		if _, err := st.Write(msg); err != nil {
			cli.Close()
			t.Fatal(err)
		}
		select {
		case ss := <-srv.New:
			sst, err := ss.Accept()
			if err != nil {
				cli.Close()
				t.Fatal(err)
			}
			buf := make([]byte, len(msg))
			if _, err := sst.Read(buf); err != nil || !bytes.Equal(buf, msg) {
				cli.Close()
				t.Fatalf("noMask=%v read=%q err=%v", noMask, buf, err)
			}
			if _, err := sst.Write(msg); err != nil {
				cli.Close()
				t.Fatal(err)
			}
			if _, err := st.Read(buf); err != nil || !bytes.Equal(buf, msg) {
				cli.Close()
				t.Fatalf("noMask=%v reply=%q err=%v", noMask, buf, err)
			}
		case <-time.After(3 * time.Second):
			cli.Close()
			t.Fatalf("noMask=%v timed out waiting for server session", noMask)
		}
		cli.Close()
	}
}

func TestBondStandbyProbeGapScalesWithTimings(t *testing.T) {
	prod := newPathSet([]string{"h2", "tls", "ws"}, true, PathTimings{Mode: "adaptive"}, false)
	if g := prod.standbyProbeGap(); g != 2*time.Second {
		t.Fatalf("prod adaptive standbyProbeGap = %v, want 2s", g)
	}
	ab := newPathSet([]string{"tcp", "tls"}, true, PathTimings{Mode: "active-backup"}, false)
	if g := ab.standbyProbeGap(); g != time.Second {
		t.Fatalf("prod active-backup standbyProbeGap = %v, want 1s", g)
	}
	fast := newPathSet([]string{"p0", "p1"}, true, PathTimings{Mode: "adaptive", SwitchAfter: 40 * time.Millisecond}, false)
	if g := fast.standbyProbeGap(); g != 50*time.Millisecond {
		t.Fatalf("fast adaptive standbyProbeGap = %v, want 50ms", g)
	}
	if d := bondTickInterval(prod.cfg); d != 250*time.Millisecond {
		t.Fatalf("prod bondTickInterval = %v, want 250ms", d)
	}
	if d := bondTickInterval(fastTimings.norm()); d > 50*time.Millisecond {
		t.Fatalf("fast bondTickInterval = %v, want <= 50ms", d)
	}
}

func TestAdaptiveAckDelayAndIdleNextWake(t *testing.T) {
	now := time.Now()
	s := &Session{
		cc:       newCC(10e6, 2e5, 64e6, 8*time.Millisecond),
		lanes:    []int{0},
		pingGap:  10 * time.Second,
		lastSend: now,
	}
	// Datagram / low-RTT keeps 2 ms ackDelay.
	s.cc.srtt = 90 * time.Millisecond
	if d := s.ackDelay(); d != 2*time.Millisecond {
		t.Fatalf("datagram ackDelay = %v, want 2ms", d)
	}
	// Reliable high-RTT scales to min(srtt/6, 15ms).
	s.cc.reliable = true
	if d := s.ackDelay(); d != 15*time.Millisecond {
		t.Fatalf("reliable 90ms ackDelay = %v, want 15ms", d)
	}
	s.cc.srtt = 48 * time.Millisecond
	if d := s.ackDelay(); d != 8*time.Millisecond {
		t.Fatalf("reliable 48ms ackDelay = %v, want 8ms", d)
	}
	s.cc.srtt = 10 * time.Millisecond
	if d := s.ackDelay(); d != 2*time.Millisecond {
		t.Fatalf("reliable 10ms ackDelay = %v, want 2ms", d)
	}
	// Truly idle session sleeps 1 s instead of 100 ms.
	if d := s.nextWakeWork(now, false); d != time.Second {
		t.Fatalf("idle nextWakeWork = %v, want 1s", d)
	}
}

func TestMicroCoalesceHighRTTMultiStream(t *testing.T) {
	s := &Session{
		cc:      newCC(10e6, 2e5, 64e6, 8*time.Millisecond),
		streams: map[uint64]*Stream{},
	}
	s.cc.reliable = true
	s.cc.srtt = 90 * time.Millisecond
	// < 4 streams -> coalescing off.
	for i := uint64(1); i <= 3; i++ {
		s.streams[i] = &Stream{id: i}
	}
	if w := s.coalesceWindow(); w != 0 {
		t.Fatalf("3-stream coalesceWindow = %v, want 0", w)
	}
	// 4+ streams at 90 ms -> 4 ms cap.
	s.streams[4] = &Stream{id: 4}
	if w := s.coalesceWindow(); w != 4*time.Millisecond {
		t.Fatalf("4-stream 90ms coalesceWindow = %v, want 4ms", w)
	}
	// Low-RTT -> off.
	s.cc.srtt = 10 * time.Millisecond
	if w := s.coalesceWindow(); w != 0 {
		t.Fatalf("low-RTT coalesceWindow = %v, want 0", w)
	}
	// Datagram -> off.
	s.cc.srtt = 90 * time.Millisecond
	s.cc.reliable = false
	if w := s.coalesceWindow(); w != 0 {
		t.Fatalf("datagram coalesceWindow = %v, want 0", w)
	}
}

func TestPoolExpressAffinityReducesScatter(t *testing.T) {
	mk := func() *poolConn { return &poolConn{q: make(chan []byte, poolQueue), done: make(chan struct{})} }
	conns := []*poolConn{mk(), mk(), mk(), mk()}
	conns[0].lastRx.Store(time.Now().UnixNano())
	// Pure interactive/ACK packets (ExpressLane) stay on live conns[0] while its queue is below expressAffinityBytes.
	for i := 0; i < 16; i++ {
		if got := pickConn(conns, ExpressLane, i); got != conns[0] {
			t.Fatalf("interactive start=%d picked conn %p, want express conns[0] %p", i, got, conns[0])
		}
	}
	// Once express conn holds >= expressAffinityBytes, interactive spills to an empty sibling.
	conns[0].enqueue(make([]byte, expressAffinityBytes))
	if got := pickConn(conns, ExpressLane, 1); got == conns[0] {
		t.Fatal("interactive stayed on busy express conn instead of spilling")
	}
	// A stale express conn (no rx in > 2 s, e.g. half-open after blackhole redial) must not trap ExpressLane.
	conns2 := []*poolConn{mk(), mk(), mk(), mk()}
	if got := pickConn(conns2, ExpressLane, 1); got == conns2[0] {
		t.Fatal("stale express conn trapped ExpressLane instead of rotating")
	}
}

func TestStreamGradualChunkPromotion(t *testing.T) {
	// rdQueue: two 400 B writes stay in 512 B + 4 KB instead of jumping to 64 KB.
	var rq rdQueue
	rq.write(bytes.Repeat([]byte("a"), 400))
	rq.write(bytes.Repeat([]byte("b"), 400))
	if len(rq.ch) != 2 || len(rq.ch[0]) != rdTinyChunk || len(rq.ch[1]) != rdSmallChunk {
		t.Fatalf("rdQueue chunks = %d (%d, %d), want 2 (%d, %d)", len(rq.ch), len(rq.ch[0]), len(rq.ch[1]), rdTinyChunk, rdSmallChunk)
	}
	rq.reset()

	// sndQueue: two 400 B writes promote ch[0] in-place from 512 B to 4 KB (1 chunk, 0 64 KB alloc).
	var sq sndQueue
	p1 := bytes.Repeat([]byte("x"), 400)
	p2 := bytes.Repeat([]byte("y"), 400)
	sq.write(p1)
	sq.write(p2)
	if len(sq.ch) != 1 || len(sq.ch[0]) != rdSmallChunk {
		t.Fatalf("sndQueue chunks = %d (len0=%d), want 1 (%d)", len(sq.ch), len(sq.ch[0]), rdSmallChunk)
	}
	got := sq.appendRange(nil, 0, 800)
	if !bytes.Equal(got[:400], p1) || !bytes.Equal(got[400:], p2) {
		t.Fatalf("sndQueue promoted bytes mismatch")
	}
	// Growing past 4 KB appends a 64 KB chunk and appendRange stays exact across the boundary.
	p3 := bytes.Repeat([]byte("z"), 4000)
	sq.write(p3)
	if len(sq.ch) != 2 || len(sq.ch[1]) != rdChunk {
		t.Fatalf("sndQueue bulk chunks = %d (len1=%d), want 2 (%d)", len(sq.ch), len(sq.ch[1]), rdChunk)
	}
	got2 := sq.appendRange(nil, 350, 4450)
	want2 := append(append(bytes.Repeat([]byte("x"), 50), p2...), p3...)
	if !bytes.Equal(got2, want2) {
		t.Fatalf("sndQueue cross-chunk appendRange mismatch")
	}
	sq.reset()
}
