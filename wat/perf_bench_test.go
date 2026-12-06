package wat

import (
	"bytes"
	crand "crypto/rand"
	"io"
	"net"
	"runtime"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20"
)

func TestHdrKeystreamMatchesChaCha20(t *testing.T) {
	var key [32]byte
	var pkt [hdrLen + 32]byte
	for i := 0; i < 1000; i++ {
		if _, err := crand.Read(key[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := crand.Read(pkt[:]); err != nil {
			t.Fatal(err)
		}
		got, ok := hdrKeystream(key[:], pkt[:])
		if !ok {
			t.Fatalf("iter %d: hdrKeystream returned !ok", i)
		}
		c, err := chacha20.NewUnauthenticatedCipher(key[:], pkt[hdrLen:hdrLen+12])
		if err != nil {
			t.Fatal(err)
		}
		var want [hdrLen]byte
		c.XORKeyStream(want[:], want[:])
		if got != want {
			t.Fatalf("iter %d: got %x, want %x", i, got, want)
		}
	}
	if _, ok := hdrKeystream(key[:16], pkt[:]); ok {
		t.Fatal("short key should fail")
	}
	if _, ok := hdrKeystream(key[:], pkt[:hdrLen+11]); ok {
		t.Fatal("short pkt should fail")
	}
}

func TestReplayBitset(t *testing.T) {
	for _, win := range []uint64{replayWin, reliableReplayWin} {
		s := &Session{replayWin: win, rxBits: make([]uint64, win/64)}
		now := time.Now()
		if s.rxDup(0) {
			t.Fatal("empty set marked 0 as dup")
		}
		// Sequential + gaps
		for _, pn := range []uint64{0, 1, 2, 5, 10, 100} {
			if s.rxDup(pn) {
				t.Fatalf("win=%d pn=%d falsely marked dup", win, pn)
			}
			s.rxMark(pn, now)
			if !s.rxDup(pn) {
				t.Fatalf("win=%d pn=%d not marked seen", win, pn)
			}
		}
		// Unseen gaps inside window must not be dups; once marked, must be dups.
		for _, gap := range []uint64{3, 4, 6, 9, 99} {
			if s.rxDup(gap) {
				t.Fatalf("win=%d gap=%d falsely marked dup", win, gap)
			}
			s.rxMark(gap, now)
			if !s.rxDup(gap) {
				t.Fatalf("win=%d gap=%d not marked seen", win, gap)
			}
		}
		// Jump forward by more than replayWin clears stale bits.
		jump := 100 + win + 7
		if s.rxDup(jump) {
			t.Fatalf("win=%d jump=%d falsely marked dup", win, jump)
		}
		s.rxMark(jump, now)
		if !s.rxDup(100) {
			t.Fatalf("win=%d old pn 100 should be too old (dup)", win)
		}
		if s.rxDup(jump - 1) {
			t.Fatalf("win=%d unseen pn %d after jump falsely marked dup", win, jump-1)
		}
		// Advance by win/2 and check stale slot reuse doesn't collide.
		half := jump + win/2
		s.rxMark(half, now)
		if !s.rxDup(jump) {
			t.Fatalf("win=%d jump=%d lost after half-window advance", win, jump)
		}
		if s.rxDup(jump + 1) {
			t.Fatalf("win=%d unseen jump+1 falsely dup after half-window advance", win)
		}
	}
}

func TestTwoTierQueues(t *testing.T) {
	// Small interactive burst uses 4 KB chunk.
	var sq sndQueue
	var rq rdQueue
	h0 := sndHeld.Load()
	small := bytes.Repeat([]byte("a"), 512)
	sq.write(small)
	rq.write(small)
	if len(sq.ch) != 1 || len(sq.ch[0]) != rdSmallChunk {
		t.Fatalf("small sndQueue chunk len=%d, want %d", len(sq.ch[0]), rdSmallChunk)
	}
	if len(rq.ch) != 1 || len(rq.ch[0]) != rdSmallChunk {
		t.Fatalf("small rdQueue chunk len=%d, want %d", len(rq.ch[0]), rdSmallChunk)
	}
	// Overflow small chunk -> second chunk is full 64 KB.
	big := bytes.Repeat([]byte("b"), 8192)
	sq.write(big)
	rq.write(big)
	if len(sq.ch) != 2 || len(sq.ch[1]) != rdChunk {
		t.Fatalf("overflow sndQueue chunks=%d len[1]=%d", len(sq.ch), len(sq.ch[1]))
	}
	if len(rq.ch) != 2 || len(rq.ch[1]) != rdChunk {
		t.Fatalf("overflow rdQueue chunks=%d len[1]=%d", len(rq.ch), len(rq.ch[1]))
	}
	want := append(append([]byte(nil), small...), big...)
	if got := sq.appendRange(nil, 0, len(want)); !bytes.Equal(got, want) {
		t.Fatal("sndQueue appendRange mismatch across small+big chunks")
	}
	if got := sq.appendRange(nil, 200, len(want)-200); !bytes.Equal(got, want[200:]) {
		t.Fatal("sndQueue offset appendRange mismatch")
	}
	// Drop past the 4 KB chunk into the 64 KB chunk.
	sq.drop(rdSmallChunk + 100)
	if len(sq.ch) != 1 || len(sq.ch[0]) != rdChunk {
		t.Fatalf("after drop past small chunk: len=%d c0=%d", len(sq.ch), len(sq.ch[0]))
	}
	if got := sq.appendRange(nil, 0, sq.n); !bytes.Equal(got, want[rdSmallChunk+100:]) {
		t.Fatal("sndQueue mismatch after dropping small chunk")
	}
	sq.drop(sq.n)
	if len(sq.ch) != 0 || sndHeld.Load() != h0 {
		t.Fatalf("drained sndQueue ch=%d held=%d", len(sq.ch), sndHeld.Load()-h0)
	}
	// Verify rdQueue popChunk round-trip.
	var out bytes.Buffer
	for rq.n > 0 {
		ch, s, e := rq.popChunk()
		out.Write(ch[s:e])
		putChunk(ch)
	}
	if !bytes.Equal(out.Bytes(), want) {
		t.Fatal("rdQueue popChunk mismatch")
	}
}

func TestStreamWriteTo(t *testing.T) {
	cli, srv := memPair(t, Config{})
	const total = 2 << 20
	payload := make([]byte, total)
	for i := range payload {
		payload[i] = byte(i*13 + 7)
	}
	done := make(chan []byte, 1)
	go func() {
		st, err := srv.Accept()
		if err != nil {
			return
		}
		var buf bytes.Buffer
		n, err := st.WriteTo(&buf)
		if err != nil || n != total {
			t.Errorf("WriteTo: n=%d err=%v", n, err)
		}
		done <- buf.Bytes()
	}()
	st, err := cli.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	// Mix small interactive write then large bulk writes.
	if _, err := st.Write(payload[:300]); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write(payload[300:]); err != nil {
		t.Fatal(err)
	}
	st.CloseWrite()
	got := <-done
	if !bytes.Equal(got, payload) {
		t.Fatalf("WriteTo payload mismatch: got %d bytes", len(got))
	}
}

func TestCipherNegotiation(t *testing.T) {
	// 1. Both ends with hwAES enabled negotiate AES-128-GCM during frKex.
	orig := hwAES
	t.Cleanup(func() { hwAES = orig })
	hwAES = true
	cli, srv := memPair(t, Config{})
	transfer(t, cli, srv, 1<<20)
	transfer(t, cli, srv, 1<<20)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		srv.mu.Lock()
		done := srv.kexDone
		srv.mu.Unlock()
		if done {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cli.mu.Lock()
	cc, cd := cli.kexCipher, cli.kexDone
	cli.mu.Unlock()
	srv.mu.Lock()
	sc, sd := srv.kexCipher, srv.kexDone
	srv.mu.Unlock()
	if !cd || !sd || cc != cipherAES128GCM || sc != cipherAES128GCM {
		t.Fatalf("expected AES-128-GCM negotiated on both ends: cli=(done=%v cipher=%d) srv=(done=%v cipher=%d)", cd, cc, sd, sc)
	}

	// 2. Without hwAES (simulating no-AES CPU / pre-4.5.7 peer), both stay on ChaCha20-Poly1305.
	hwAES = false
	cli2, srv2 := memPair(t, Config{})
	transfer(t, cli2, srv2, 512<<10)
	transfer(t, cli2, srv2, 512<<10)
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		srv2.mu.Lock()
		done := srv2.kexDone
		srv2.mu.Unlock()
		if done {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cli2.mu.Lock()
	cc2, cd2 := cli2.kexCipher, cli2.kexDone
	cli2.mu.Unlock()
	srv2.mu.Lock()
	sc2, sd2 := srv2.kexCipher, srv2.kexDone
	srv2.mu.Unlock()
	if !cd2 || !sd2 || cc2 != 0 || sc2 != 0 {
		t.Fatalf("expected ChaCha20 fallback without hwAES: cli=(done=%v cipher=%d) srv=(done=%v cipher=%d)", cd2, cc2, sd2, sc2)
	}
}

func BenchmarkHdrMask(b *testing.B) {
	key := hdrMaskKey([]byte("bench-psk-key-0123456789"))
	pkt := make([]byte, 1400)
	for i := range pkt {
		pkt[i] = byte(i * 31)
	}
	b.SetBytes(int64(len(pkt)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		maskHdr(key, pkt)
	}
}

func BenchmarkWSConnWriteClient(b *testing.B) {
	benchWSWrite(b, true)
}

func BenchmarkWSConnWriteServer(b *testing.B) {
	benchWSWrite(b, false)
}

type discardConn struct{ net.Conn }

func (discardConn) Write(p []byte) (int, error) { return len(p), nil }
func (discardConn) Close() error                { return nil }

func benchWSWrite(b *testing.B, client bool) {
	w := newWSConn(discardConn{}, nil, client)
	payload := make([]byte, 16<<10)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := w.Write(payload); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkManyStreamsMem measures live heap retained when 500 concurrent interactive streams each hold a small
// burst in their send and receive queues (representative of a 500-1000 user VPN server).
func BenchmarkManyStreamsMem(b *testing.B) {
	const nStreams = 500
	msg := make([]byte, 512)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		s := &Session{streams: make(map[uint64]*Stream, nStreams), tomb: make(map[uint64]time.Time), winCap: streamWindow}
		runtime.GC()
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		sts := make([]*Stream, nStreams)
		for j := 0; j < nStreams; j++ {
			st := s.newStream(uint64(j + 1))
			st.snd.write(msg)
			st.ready.write(msg)
			sts[j] = st
		}
		runtime.ReadMemStats(&after)
		held := int64(after.HeapAlloc) - int64(before.HeapAlloc)
		if held < 0 {
			held = 0
		}
		b.ReportMetric(float64(held)/(1<<20), "MB_live")
		for _, st := range sts {
			st.snd.reset()
			st.ready.reset()
		}
	}
}

func BenchmarkCarrierBulk(b *testing.B) {
	for _, flavor := range []string{"tcp", "ws", "wss", "h2c", "h2", "grpc"} {
		b.Run(flavor, func(b *testing.B) {
			benchCarrierLoopback(b, flavor)
		})
	}
}

func benchCarrierLoopback(b *testing.B, flavor string) {
	key := []byte("bench-carrier-key-0123456789abcd")
	var ps *TCPPoolServer
	var err error
	so := HTTPServerOptions{Path: "/wat", Secure: flavor == "wss" || flavor == "h2" || flavor == "grpc"}
	switch flavor {
	case "tcp":
		ps, err = NewTCPPoolServer("127.0.0.1:0")
	case "ws", "wss":
		ps, err = NewWSPoolServer("127.0.0.1:0", so)
	case "h2", "h2c":
		ps, err = NewH2PoolServer("127.0.0.1:0", so)
	case "grpc":
		ps, err = NewGRPCPoolServer("127.0.0.1:0", so)
	}
	if err != nil {
		b.Fatal(err)
	}
	addr := ps.Addr().String()
	srv := NewServer(Config{Key: key, InitBps: 500e6, MaxBps: 500e6}, ps)
	srv.IdleTimeout = 10 * time.Second
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case s := <-srv.New:
				go func(s *Session) {
					for {
						st, err := s.Accept()
						if err != nil {
							return
						}
						go func() { io.Copy(io.Discard, st) }()
					}
				}(s)
			case <-stop:
				return
			}
		}
	}()
	b.Cleanup(func() {
		close(stop)
		srv.Close()
	})

	co := HTTPClientOptions{Path: "/wat", Host: "cdn.example.com", Secure: so.Secure}
	var pc *TCPPoolClient
	switch flavor {
	case "tcp":
		pc, err = NewTCPPoolClient(addr, 4)
	case "ws", "wss":
		pc, err = NewWSPoolClient(addr, 4, co)
	case "h2", "h2c":
		pc, err = NewH2PoolClient(addr, 4, co)
	case "grpc":
		pc, err = NewGRPCPoolClient(addr, 4, co)
	}
	if err != nil {
		b.Fatal(err)
	}
	cli, err := NewSession(Config{Key: key, Direct: flavor == "tcp", InitBps: 500e6, MaxBps: 500e6}, pc)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { cli.Close() })

	// Warm up until the pool is connected and session is alive.
	st, err := cli.OpenStream()
	if err != nil {
		b.Fatal(err)
	}
	chunk := make([]byte, 64<<10)
	if _, err := st.Write(chunk[:1024]); err != nil {
		b.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !cli.Alive() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	b.SetBytes(int64(len(chunk)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := st.Write(chunk); err != nil {
			b.Fatal(err)
		}
	}
	st.CloseWrite()
	for {
		cli.mu.Lock()
		done := st.finAcked
		cli.mu.Unlock()
		if done {
			break
		}
		time.Sleep(200 * time.Microsecond)
	}
	b.StopTimer()
}
