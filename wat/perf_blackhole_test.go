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

	p1 := newPoolConn(c1a)
	p2 := newPoolConn(c2a)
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
