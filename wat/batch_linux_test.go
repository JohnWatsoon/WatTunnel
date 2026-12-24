//go:build linux

package wat

import (
	"bytes"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestUDPGSORoundTrip: a GSO batch (runs of equal sizes, a shorter tail, a lone odd size) arrives as the same
// datagrams, in order, through a GRO receiver.
func TestUDPGSORoundTrip(t *testing.T) {
	rc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	sc, err := net.DialUDP("udp", nil, rc.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	tx, rx := newUDPBatch(sc), newUDPBatch(rc)
	var ps [][]byte
	for i, n := range []int{1400, 1400, 1400, 1400, 900, 333, 1400, 1400, 70} {
		ps = append(ps, bytes.Repeat([]byte{byte(i + 1)}, n))
	}
	if err := tx.send(ps, nil); err != nil {
		t.Fatalf("send: %v (gso still on: %v)", err, tx.gso.on())
	}
	rc.SetReadDeadline(time.Now().Add(3 * time.Second))
	for i, want := range ps {
		got, _, err := rx.recv()
		if err != nil {
			t.Fatalf("datagram %d: %v", i, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("datagram %d: %d bytes of %d, want %d bytes of %d", i, len(got), got[0], len(want), want[0])
		}
	}
	if !tx.gso.on() || !rx.rx.gro {
		t.Errorf("gso on after the batch: %v, gro: %v (kernel 5.0+ has both)", tx.gso.on(), rx.rx.gro)
	}
}

func TestGSORun(t *testing.T) {
	for _, c := range []struct {
		sizes    []int
		n, total int
	}{
		{[]int{1400}, 1, 1400},
		{[]int{1400, 1400, 900, 1400}, 3, 3700},
		{[]int{900, 1400}, 1, 900},
		{[]int{1400, 100, 100}, 2, 1500},
		{slices.Repeat([]int{1400}, 80), 46, 64400}, // 65000 bytes
		{slices.Repeat([]int{100}, 80), 64, 6400},   // 64 segments
	} {
		var ps [][]byte
		for _, k := range c.sizes {
			ps = append(ps, make([]byte, k))
		}
		if n, total := gsoRun(ps); n != c.n || total != c.total {
			t.Errorf("%v: run of %d, %d bytes, want %d, %d", c.sizes, n, total, c.n, c.total)
		}
	}
}

// A path whose MTU is below the segment refuses UDP_SEGMENT (EMSGSIZE or EINVAL by kernel). The burst must still leave,
// fragmented like any datagram, and not be reported as sent.
func TestGSOFallsBackOnSmallMTU(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	ip := func(a ...string) error { return exec.Command("ip", a...).Run() }
	if ip("route", "add", "local", "127.77.0.1/32", "dev", "lo", "table", "local", "mtu", "1300") != nil {
		t.Skip("cannot set a route MTU here")
	}
	defer ip("route", "del", "local", "127.77.0.1/32", "dev", "lo", "table", "local")
	rc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 77, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	sc, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	tx, rx := newUDPBatch(sc), newUDPBatch(rc)
	ps := [][]byte{bytes.Repeat([]byte{1}, 1400), bytes.Repeat([]byte{2}, 1400), bytes.Repeat([]byte{3}, 1400)}
	if err := tx.send(ps, rc.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if tx.gso.on() {
		t.Error("the kernel took a segment larger than the path MTU: this test proves nothing here")
	}
	rc.SetReadDeadline(time.Now().Add(3 * time.Second))
	for i := range ps {
		if got, _, err := rx.recv(); err != nil || !bytes.Equal(got, ps[i]) {
			t.Fatalf("datagram %d: %d bytes, %v", i, len(got), err)
		}
	}
}

// An oversized datagram used to surface as an error, which put the receive loop to sleep: junk anybody can send.
func TestBatchSkipsOversizedDatagram(t *testing.T) {
	for _, network := range []string{"udp4", "udp"} { // AF_INET and dual-stack AF_INET6 sockets
		rc, err := net.ListenUDP(network, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer rc.Close()
		port := rc.LocalAddr().(*net.UDPAddr).Port
		sc, err := net.ListenUDP(network, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
		tx, rx := newUDPBatch(sc), newUDPBatch(rc)
		if err := tx.send([][]byte{make([]byte, 3000), []byte("a"), make([]byte, 3000), []byte("b")}, dst); err != nil {
			t.Fatal(err)
		}
		rc.SetReadDeadline(time.Now().Add(3 * time.Second))
		for _, want := range []string{"a", "b"} {
			got, src, err := rx.recv()
			for err == nil && len(got) == 3000 { // 64 KB buffers (UDP_GRO): it gets as far as the session, which refuses it
				got, src, err = rx.recv()
			}
			if err != nil || string(got) != want {
				t.Fatalf("%s: got %q err %v, want %q", network, got, err, want)
			}
			if ua := src.(*net.UDPAddr); !ua.IP.Equal(net.IPv4(127, 0, 0, 1)) || ua.Port != sc.LocalAddr().(*net.UDPAddr).Port {
				t.Fatalf("%s: source %v", network, ua)
			}
		}
	}
}

// Steady-state receive and send must not allocate: at 80k datagrams/s every allocation is GC work.
func TestBatchDoesNotAllocate(t *testing.T) {
	rc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	sc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	tx, rx := newUDPBatch(sc), newUDPBatch(rc)
	ps := [][]byte{make([]byte, 1400), make([]byte, 1400), make([]byte, 100)}
	dst := rc.LocalAddr()
	if n := testing.AllocsPerRun(200, func() {
		if err := tx.send(ps, dst); err != nil {
			t.Fatal(err)
		}
		for range ps {
			if _, _, err := rx.recv(); err != nil {
				t.Fatal(err)
			}
		}
	}); n > 0 {
		t.Errorf("%.1f allocations per burst, want 0", n)
	}
}

// Two sessions from one address (a handover, or -sessions 2) each get their own downlink. A table of the newest source
// per IP used to send one session's packets to the other one's port.
func TestSprayTwoClientsOneAddress(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("raw sockets need root")
	}
	srv, err := NewSprayServer("43300-43399")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	var cli [2]*SprayClient
	var at [2]net.Addr
	for i := range cli {
		if cli[i], err = NewSprayClient("127.0.0.1:43300-43399", "", 16); err != nil {
			t.Fatal(err)
		}
		defer cli[i].Close()
		if err := cli[i].Send([]byte{byte(i)}, 0); err != nil {
			t.Fatal(err)
		}
		if _, _, at[i], err = srv.Recv(); err != nil {
			t.Fatal(err)
		}
	}
	for i := range cli {
		if err := srv.SendTo([]byte{byte(10 + i)}, 0, at[i]); err != nil {
			t.Fatal(err)
		}
		cli[i].raw.c.SetReadDeadline(time.Now().Add(3 * time.Second))
		if p, _, _, err := cli[i].Recv(); err != nil || p[0] != byte(10+i) {
			t.Fatalf("client %d got %v, %v", i, p, err)
		}
	}
}

func TestPTCPServerForgetsDeadFlows(t *testing.T) {
	now := time.Now()
	s := &PTCPServer{flows: map[netip.AddrPort]*ptcpSess{}}
	add := func(port uint16, f ptcpSess, age time.Duration) netip.AddrPort {
		k := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), port)
		f.at = now.Add(-age)
		s.flows[k] = &f
		return k
	}
	add(1, ptcpSess{acked: true, fin: true}, 3*time.Second)
	add(2, ptcpSess{}, 11*time.Second) // a SYN nobody completed
	add(3, ptcpSess{acked: true}, 6*time.Minute)
	keep := []netip.AddrPort{add(4, ptcpSess{acked: true, fin: true}, time.Second), add(5, ptcpSess{}, time.Second), add(6, ptcpSess{acked: true}, 2*time.Minute)}
	s.sweep(now)
	if len(s.flows) != len(keep) {
		t.Errorf("%d flows left, want %d", len(s.flows), len(keep))
	}
	for _, k := range keep {
		if s.flows[k] == nil {
			t.Errorf("live flow %v was dropped", k)
		}
	}
}

// Hop sockets had the kernel's default receive buffer, which one burst of the server overflows: udp-hop downloads above
// 1 Gbit/s fell from 226 MB/s in 4.7.0 to 120 in 5.0.0.
func TestUDPHopSocketsHaveTheBigReceiveBuffer(t *testing.T) {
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
	size := func(c *net.UDPConn) (n int) {
		rc, err := c.SyscallConn()
		if err == nil {
			err = rc.Control(func(fd uintptr) { n, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF) })
		}
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	first := u.c
	want := size(first)
	if err := u.SetHop(12); err != nil {
		t.Fatal(err)
	}
	hop, _, err := u.hop.take(1)
	if err != nil {
		t.Fatal(err)
	}
	if hop == first {
		t.Fatal("the first packet did not move to a fresh socket")
	}
	if got := size(hop); got != want {
		t.Fatalf("receive buffer of a hop socket: %d, the main socket has %d", got, want)
	}
}
