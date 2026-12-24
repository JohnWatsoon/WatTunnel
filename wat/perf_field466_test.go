package wat

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/net/bpf"
)

// TestPoolConnFillNoSpinOnSmallSlabTransition reproduces the 4.6.5 field bug where a 64 KB rxSlab
// flipped big=false after >=4 tiny reads and then rotated onto a 2 KB poolSmallSlab for a >2 KB frame,
// truncating buffered bytes and spinning pc.c.Read(cur.buf[2048:]) at 100% CPU forever.
func TestPoolConnFillNoSpinOnSmallSlabTransition(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	pc := newPoolConn(c2, nil)
	defer pc.fail()

	// Seed a 64 KB slab with big=false (exactly the state after 4 small reads on a promoted slab)
	// and position r/w near the end of the 64 KB slab so the next fill() is forced to rotate.
	slab := getRxSlab(true)
	defer func() { slab.put() }()
	big := false
	smallStreak := 0
	r := poolBufSize - 100
	w := poolBufSize - 90 // 10 bytes unread residue, < poolSlabMin remaining -> forces rotation

	wantPayload := bytes.Repeat([]byte{0x5a}, 5000)
	copy(slab.buf[r:w], wantPayload[:10])

	errCh := make(chan error, 1)
	go func() {
		_, err := c1.Write(wantPayload[10:])
		errCh <- err
	}()

	done := make(chan bool, 1)
	go func() {
		_, ok := pc.fill(&slab, &r, &w, len(wantPayload), &big, &smallStreak)
		done <- ok
	}()

	select {
	case ok := <-done:
		if !ok {
			t.Fatal("fill failed on 64KB->rotate with need > poolSmallSlab")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("fill deadlocked/spun on small-slab transition")
	}
	if err := <-errCh; err != nil {
		t.Fatalf("writer: %v", err)
	}
	if !big || len(slab.buf) != poolBufSize {
		t.Fatalf("expected 64 KB slab after need=%d, got big=%v len=%d", len(wantPayload), big, len(slab.buf))
	}
	if !bytes.Equal(slab.buf[r:r+len(wantPayload)], wantPayload) {
		t.Fatal("buffered residue or payload corrupted across slab rotation")
	}

	// Now drain the slab completely, mark quiet (!big), and confirm fill() steps back down to 2 KB.
	r = w
	big = false
	go func() { _, _ = c1.Write([]byte{0x01, 0x02}) }()
	if _, ok := pc.fill(&slab, &r, &w, 2, &big, &smallStreak); !ok {
		t.Fatal("fill failed on quiet shrink")
	}
	if len(slab.buf) != poolSmallSlab {
		t.Fatalf("expected quiet drained slab to shrink to %d, got %d", poolSmallSlab, len(slab.buf))
	}
}

// zeroReadConn simulates a broken net.Conn returning (0, nil) forever; fill() must abort instead of spinning.
type zeroReadConn struct{ net.Conn }

func (zeroReadConn) Read([]byte) (int, error) { return 0, nil }

func TestPoolConnFillGuardsZeroReadSpin(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	pc := newPoolConn(zeroReadConn{c2}, nil)
	defer pc.fail()

	slab := getRxSlab(false)
	defer func() { slab.put() }()
	r, w, big, streak := 0, 0, false, 0
	if _, ok := pc.fill(&slab, &r, &w, 2, &big, &streak); ok {
		t.Fatal("expected fill to fail after consecutive (0, nil) reads")
	}
}

// TestPoolConnWSFullRoundTripMixedSizes drives real wsConn framing across tiny (<512 B) and large (16 KB)
// packets to confirm poolConn.readLoop stays lossless and fast across slab promotions and shrinkbacks.
func TestPoolConnWSFullRoundTripMixedSizes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srv := newPoolServer(ln, nil)
	defer srv.Close()

	cli, err := NewTCPPoolClient(ln.Addr().String(), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	// Wait for the pool conn to establish.
	deadline := time.Now().Add(3 * time.Second)
	for cli.Conns() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	sizes := []int{
		16000, 16000, // promote to 64 KB
		48, 48, 48, 48, 48, 48, // >=4 tiny reads flip big=false
		4096, 8192, 16000, // rotate with need > 2 KB
		64, 64, 64, 64, 64,
		12000, 32, 32, 32, 32, 32, 14000,
	}
	for i, sz := range sizes {
		msg := make([]byte, sz)
		binary.BigEndian.PutUint32(msg, uint32(i))
		msg[sz-1] = byte(i ^ 0xaa)
		if err := cli.Send(msg, 0); err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
		got, _, _, err := srv.Recv()
		if err != nil {
			t.Fatalf("recv %d: %v", i, err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("pkt %d mismatch: got len %d want %d", i, len(got), len(msg))
		}
	}
}

// TestOutStackNotPoisonedBySmallSealWith reproduces the 1 GB / 12 min alloc leak where a tiny 65-byte
// sealWith buffer (e.g. frKex probe) got pushed onto outStack and caused every subsequent getOut to miss.
func TestOutStackNotPoisonedBySmallSealWith(t *testing.T) {
	s := &Session{
		copier:   true,
		maxPlain: directMTU - overhead,
		outCap:   directMTU,
	}
	// Seed full-size buffers and then attempt to push a tiny sealWith buffer.
	for i := 0; i < 8; i++ {
		s.putOut(make([]byte, hdrLen, directMTU))
	}
	s.putOut(make([]byte, hdrLen, 65))

	// Even if a smaller buffer somehow existed on outStack (e.g. before MTU growth), getOut must discard it.
	s.outStack = append(s.outStack, make([]byte, hdrLen, 4096))

	allocs := testing.AllocsPerRun(50, func() {
		b := s.getOut(directMTU)
		if cap(b) < directMTU {
			t.Fatalf("getOut returned cap %d < %d", cap(b), directMTU)
		}
		s.putOut(b)
	})
	if allocs > 0 {
		t.Fatalf("expected 0 allocs/op after discarding undersized buffer, got %.1f", allocs)
	}
}

func TestDesyncFilterSynOnly(t *testing.T) {
	a := func(s string) ipAddr { p, _ := ipAddrOf(net.ParseIP(s)); return p }
	raw, ok := desyncFilterMode([]ipAddr{a("85.133.233.178"), a("2001:db8::7")}, true)
	if !ok {
		t.Fatal("no synOnly filter")
	}
	ins, _ := bpf.Disassemble(raw)
	vm, err := bpf.NewVM(ins)
	if err != nil {
		t.Fatal(err)
	}
	v4 := func(ihlWords byte, proto byte, src, dst string, tcpFlags byte) []byte {
		ihl := int(ihlWords) * 4
		p := make([]byte, ihl+20)
		p[0], p[9] = 0x40|ihlWords, proto
		copy(p[12:], net.ParseIP(src).To4())
		copy(p[16:], net.ParseIP(dst).To4())
		p[ihl+13] = tcpFlags
		return p
	}
	v6 := func(next byte, src, dst string, tcpFlags byte) []byte {
		p := make([]byte, 60)
		p[0], p[6] = 0x60, next
		copy(p[8:], net.ParseIP(src).To16())
		copy(p[24:], net.ParseIP(dst).To16())
		p[40+13] = tcpFlags
		return p
	}
	for _, tc := range []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"v4 SYN to peer", v4(5, 6, "10.0.0.2", "85.133.233.178", 0x02), true},
		{"v4 SYN-ACK from peer", v4(5, 6, "85.133.233.178", "10.0.0.2", 0x12), true},
		{"v4 SYN with IP options", v4(6, 6, "10.0.0.2", "85.133.233.178", 0x02), true},
		{"v4 PSH-ACK bulk data to peer", v4(5, 6, "10.0.0.2", "85.133.233.178", 0x18), false},
		{"v4 pure ACK from peer", v4(5, 6, "85.133.233.178", "10.0.0.2", 0x10), false},
		{"v4 SYN to other host", v4(5, 6, "10.0.0.2", "1.1.1.1", 0x02), false},
		{"v4 UDP to peer", v4(5, 17, "10.0.0.2", "85.133.233.178", 0x02), false},
		{"v6 SYN to peer", v6(6, "2001:db8::1", "2001:db8::7", 0x02), true},
		{"v6 SYN-ACK from peer", v6(6, "2001:db8::7", "2001:db8::1", 0x12), true},
		{"v6 PSH-ACK bulk data", v6(6, "2001:db8::1", "2001:db8::7", 0x18), false},
		{"v6 SYN to other host", v6(6, "2001:db8::1", "2001:db8::8", 0x02), false},
	} {
		n, err := vm.Run(tc.pkt)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if (n > 0) != tc.want {
			t.Errorf("%s: accepted=%v, want %v", tc.name, n > 0, tc.want)
		}
	}
}

func TestCCSpreadAppLimitedDoesNotCut(t *testing.T) {
	c := newCC(8e6, 2e5, 1e9, 8*time.Millisecond)
	c.spread = true
	now := time.Now()
	c.tickAt = now
	c.sample(76*time.Millisecond, now)
	// App-limited ticks with 95 ms ECMP jitter must NOT cut rate down to the 200 KB/s floor.
	for i := 0; i < 40; i++ {
		c.sample(95*time.Millisecond, now)
		c.limited = false
		now = now.Add(60 * time.Millisecond)
		c.tick(now)
	}
	if c.diag.DelayCuts != 0 || c.rate < 8e6 {
		t.Fatalf("app-limited spread session cut on ECMP jitter: rate=%.0f cuts=%d", c.rate, c.diag.DelayCuts)
	}
	// Real queue growth (+40 ms > minRTT/4) while limited MUST still cut (delay-based CC preserved).
	for i := 0; i < 10; i++ {
		c.sample(120*time.Millisecond, now)
		c.limited = true
		now = now.Add(60 * time.Millisecond)
		c.tick(now)
	}
	if c.diag.DelayCuts == 0 || c.rate >= 8e6 {
		t.Fatalf("limited spread session failed to cut on real queue buildup: rate=%.0f cuts=%d", c.rate, c.diag.DelayCuts)
	}
}

// TestStreamWriteToMultiChunkWriter verifies Stream.WriteTo coalesces queued chunks through multiChunkWriter.
func TestStreamWriteToMultiChunkWriter(t *testing.T) {
	cli, srv := memPair(t, Config{})
	defer cli.Close()
	defer srv.Close()

	stC, err := cli.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("abcdefgh"), 8192) // 64 KB
	go func() {
		_, _ = stC.Write(payload)
		_ = stC.CloseWrite()
	}()
	stS, err := srv.Accept()
	if err != nil {
		t.Fatal(err)
	}
	var rec chunkRecorder
	n, err := stS.WriteTo(&rec)
	if err != nil && err != io.EOF {
		t.Fatalf("WriteTo: %v", err)
	}
	if n != int64(len(payload)) || !bytes.Equal(rec.buf.Bytes(), payload) {
		t.Fatalf("got %d bytes, want %d", n, len(payload))
	}
}

type chunkRecorder struct {
	buf bytes.Buffer
}

func (r *chunkRecorder) Write(p []byte) (int, error) { return r.buf.Write(p) }
func (r *chunkRecorder) WriteChunks(chunks [][]byte) (int, error) {
	total := 0
	for _, c := range chunks {
		n, err := r.buf.Write(c)
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}
