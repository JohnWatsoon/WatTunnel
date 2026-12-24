package wat

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// Wraith: every source port carries at most 1.5N packets, and replies to the newest port reach Recv.
// A client with little to send must not stay on a port the filter may have cut (5.0.0).
func TestUDPHopReplacesOldPort(t *testing.T) {
	u, err := NewUDPClient("127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if err := u.SetHop(100); err != nil {
		t.Fatal(err)
	}
	port := func() int { c, _, _ := u.hop.take(1); return c.LocalAddr().(*net.UDPAddr).Port }
	a := port()
	if b := port(); b != a {
		t.Fatalf("changed port after one packet: %d, %d", a, b)
	}
	u.hop.born = time.Now().Add(-2 * hopAge)
	if b := port(); b == a {
		t.Fatal("kept an old port")
	}
}

func TestUDPHopRotatesSourcePort(t *testing.T) {
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	u, err := NewUDPClient(srv.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	const n = 4
	if err := u.SetHop(n); err != nil {
		t.Fatal(err)
	}
	per := map[int]int{}
	buf := make([]byte, 2048)
	for i := 0; i < 60; i++ {
		if i%2 == 0 {
			if err := u.Send([]byte{byte(i)}, 0); err != nil {
				t.Fatal(err)
			}
		} else if err := u.SendBatch([][]byte{{byte(i)}}, nil); err != nil {
			t.Fatal(err)
		}
		srv.SetReadDeadline(time.Now().Add(2 * time.Second))
		k, src, err := srv.ReadFromUDP(buf)
		if err != nil || k != 1 || buf[0] != byte(i) {
			t.Fatalf("packet %d: k=%d err=%v", i, k, err)
		}
		per[src.Port]++
		if _, err := srv.WriteToUDP([]byte{byte(i), 0xee}, src); err != nil { // reply to the newest source, like Session.SetPeer
			t.Fatal(err)
		}
		p, _, _, err := u.Recv()
		if err != nil || len(p) != 2 || p[0] != byte(i) {
			t.Fatalf("reply %d: %v %v", i, p, err)
		}
	}
	if len(per) < 60/(n+n/2) {
		t.Errorf("only %d source ports for 60 packets", len(per))
	}
	for port, c := range per {
		if c > n+n/2 {
			t.Errorf("port %d carried %d packets, cap %d", port, c, n+n/2)
		}
	}
	u.Close()
	if _, _, _, err := u.Recv(); err == nil {
		t.Error("Recv after Close must fail")
	}
}

// A whole session over Wraith against a plain udp Server: 4 MB each way with the source port changing every 12-18
// packets (the field setting), so the server must keep following the newest port.
func TestUDPHopSessionBulk(t *testing.T) {
	r := newUDPRig(t, 0)
	uc, err := NewUDPClient(r.addr)
	if err != nil {
		t.Fatal(err)
	}
	uc.SetHop(12)
	cli, err := NewSession(Config{Key: r.key}, uc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cli.Close)
	const n = 4 << 20
	up := pattern(n, 3)
	st, err := cli.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	go func() { st.Write(append([]byte{'U'}, up...)); st.CloseWrite() }()
	sum, err := readAll(st)
	want := sha256.Sum256(up)
	if err != nil || !bytes.Equal(sum, want[:]) {
		t.Fatalf("upload digest mismatch: err=%v len=%d", err, len(sum))
	}
	st, err = cli.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	req := []byte{'D', 0, 0, 0, 0}
	binary.BigEndian.PutUint32(req[1:], n)
	go func() { st.Write(req); st.CloseWrite() }()
	got, err := readAll(st)
	if err != nil || !bytes.Equal(got, pattern(n, 7)) {
		t.Fatalf("download mismatch: err=%v got %d want %d", err, len(got), n)
	}
}

// A burst is split at the port's quota and every datagram arrives whole: a port never carries more than 1.5N packets
// however many the session hands over at once (5.0.0 sends each port's share in one write).
func TestUDPHopBurst(t *testing.T) {
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	srv.SetReadBuffer(4 << 20)
	u, err := NewUDPClient(srv.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	const n, bursts, per = 12, 20, 40
	if err := u.SetHop(n); err != nil {
		t.Fatal(err)
	}
	got, ports, buf := map[uint16]bool{}, map[int]int{}, make([]byte, 2048)
	for b := 0; b < bursts; b++ {
		var ps [][]byte
		for i := 0; i < per; i++ {
			p := make([]byte, 1400)
			if i%7 == 6 {
				p = p[:300]
			}
			binary.BigEndian.PutUint16(p, uint16(b*per+i))
			ps = append(ps, p)
		}
		if err := u.SendBatch(ps, nil); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < per; i++ {
			srv.SetReadDeadline(time.Now().Add(2 * time.Second))
			k, src, err := srv.ReadFromUDP(buf)
			if err != nil {
				t.Fatalf("burst %d: %d of %d datagrams: %v", b, i, per, err)
			}
			id := binary.BigEndian.Uint16(buf)
			if want := len(ps[int(id)%per]); k != want || got[id] {
				t.Fatalf("datagram %d: %d bytes, want %d (seen before: %v)", id, k, want, got[id])
			}
			got[id] = true
			ports[src.Port]++
		}
	}
	for port, c := range ports {
		if c > n+n/2 {
			t.Errorf("port %d carried %d packets, cap %d", port, c, n+n/2)
		}
	}
}

// cutRelay is the route udp-hop exists for, as captured between Iran and Kharej on 2026-12-24: a flow (one source port)
// is dead towards the server from its 31st packet on, packets of BOTH directions counted. Towards the client nothing is
// cut. The filter stands boxNear before the client, so it has seen a burst before the client has.
type cutRelay struct {
	in         *net.UDPConn
	up, upLost atomic.Int64
	ports      atomic.Int64
}

const boxNear = 3 * time.Millisecond

// delayLine runs what it is given after d, in order.
func delayLine(d time.Duration) func(func()) {
	type late struct {
		at time.Time
		do func()
	}
	q := make(chan late, 1<<16)
	go func() {
		for l := range q {
			time.Sleep(time.Until(l.at))
			l.do()
		}
	}()
	return func(do func()) { q <- late{time.Now().Add(d), do} }
}

func newCutRelay(t *testing.T, server string, oneWay time.Duration) *cutRelay {
	t.Helper()
	in, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	in.SetReadBuffer(4 << 20)
	ra, err := net.ResolveUDPAddr("udp", server)
	if err != nil {
		t.Fatal(err)
	}
	r := &cutRelay{in: in}
	upNear, upFar := delayLine(boxNear), delayLine(oneWay-boxNear)
	downFar, downNear := delayLine(oneWay-boxNear), delayLine(boxNear)
	type flow struct {
		out  *net.UDPConn
		seen atomic.Int64
	}
	flows := map[int]*flow{}
	t.Cleanup(func() { in.Close() })
	go func() {
		defer func() {
			for _, f := range flows {
				f.out.Close()
			}
		}()
		buf := make([]byte, 65536)
		for {
			n, src, err := in.ReadFromUDP(buf)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				continue // a client port that is already closed
			}
			f := flows[src.Port]
			if f == nil {
				out, err := net.DialUDP("udp", nil, ra)
				if err != nil {
					continue
				}
				out.SetReadBuffer(4 << 20)
				f = &flow{out: out}
				flows[src.Port] = f
				r.ports.Add(1)
				go func() {
					buf := make([]byte, 65536)
					for {
						n, err := out.Read(buf)
						if errors.Is(err, net.ErrClosed) {
							return
						}
						if err != nil {
							continue
						}
						p := append([]byte(nil), buf[:n]...)
						downFar(func() {
							f.seen.Add(1)
							downNear(func() { in.WriteToUDP(p, src) })
						})
					}
				}()
			}
			p := append([]byte(nil), buf[:n]...)
			upNear(func() {
				r.up.Add(1)
				if f.seen.Add(1) > 30 {
					r.upLost.Add(1)
					return
				}
				upFar(func() { f.out.Write(p) })
			})
		}
	}()
	return r
}

// Short downloads of many sizes over that route, as a browser makes them. The client changed its port by what it sent
// alone, so the answers used up the 30 packets, the acks behind them died, and the server sent data again that had arrived.
func TestUDPHopCutCountsBothWays(t *testing.T) {
	r := newUDPRig(t, 0)
	relay := newCutRelay(t, r.addr, 45*time.Millisecond)
	uc, err := NewUDPClient(relay.in.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	uc.SetHop(12)
	cli, err := NewSession(Config{Key: r.key}, uc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cli.Close)
	var took, slowest time.Duration
	for i := 0; i < 12; i++ {
		n := []int{3e3, 30e3, 60e3, 120e3, 250e3, 90e3}[i%6]
		st, err := cli.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		req := []byte{'D', 0, 0, 0, 0}
		binary.BigEndian.PutUint32(req[1:], uint32(n))
		t0 := time.Now()
		st.Write(req)
		st.CloseWrite()
		if got, err := readAll(st); err != nil || len(got) != n {
			t.Fatalf("download %d: %d of %d bytes, %v", i, len(got), n, err)
		}
		d := time.Since(t0)
		took, slowest = took+d, max(slowest, d)
		time.Sleep(150 * time.Millisecond)
	}
	s := r.srv.Stats()
	t.Logf("took %v, slowest %v; server resent %d of %d; client packets cut %d of %d on %d ports", took.Round(time.Millisecond),
		slowest.Round(time.Millisecond), s.Retrans, s.PktsOut, relay.upLost.Load(), relay.up.Load(), relay.ports.Load())
	if s.Retrans*50 > s.PktsOut {
		t.Errorf("the server resent %d of %d packets, and none was lost on the way to the client", s.Retrans, s.PktsOut)
	}
	if l, n := relay.upLost.Load(), relay.up.Load(); l*50 > n {
		t.Errorf("the route cut %d of the client's %d packets", l, n)
	}
}
