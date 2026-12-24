//go:build linux

package wat

// Phantom (ptcp) tests: the segment codec (checksums, options, seq/ack) runs anywhere on Linux; the
// loopback session test needs root's raw socket and runs in CI's root job (it skips as non-root, the
// icmp/rawip tests' pattern).

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A built segment's checksum must verify: the ones-complement sum over pseudo-header + segment (checksum
// included) folds to 0xffff.
func verifySum(src, dst net.IP, seg []byte) bool {
	ph := append(append(append([]byte{}, src.To4()...), dst.To4()...), 0, 6, byte(len(seg)>>8), byte(len(seg)))
	var s uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			s += uint32(b[i])<<8 | uint32(b[i+1])
		}
		if len(b)%2 == 1 {
			s += uint32(b[len(b)-1]) << 8
		}
	}
	add(ph)
	add(seg)
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return s == 0xffff
}

func TestPTCPSegmentCodec(t *testing.T) {
	src, dst := net.IPv4(10, 0, 0, 1), net.IPv4(203, 0, 113, 9)
	syn := ptcpBuild(src, dst, 61000, 443, 1000, 0, ptcpSYN, 0, nil)
	if !verifySum(src, dst, syn) {
		t.Fatal("SYN checksum does not verify")
	}
	if syn[12]>>4 != 10 { // 20 + 20 B options
		t.Fatalf("SYN header length = %d words", syn[12]>>4)
	}
	// Linux's SYN order from byte 20: MSS 1460 (2,4), SACK-permitted (4,2), timestamps (8,10), NOP, wscale (3,3,7)
	if syn[20] != 2 || syn[21] != 4 || binary.BigEndian.Uint16(syn[22:]) != 1460 {
		t.Errorf("SYN MSS option malformed: % x", syn[20:40])
	}
	if syn[24] != 4 || syn[25] != 2 {
		t.Errorf("SYN SACK-permitted option missing")
	}
	if syn[26] != 8 || syn[27] != 10 {
		t.Errorf("SYN timestamp option missing")
	}
	if syn[36] != 1 || syn[37] != 3 || syn[38] != 3 || syn[39] != 7 {
		t.Errorf("SYN wscale option malformed")
	}
	sport, dport, seq, ack, flags, data, ok := ptcpParse(syn)
	if !ok || sport != 61000 || dport != 443 || seq != 1000 || flags != ptcpSYN || len(data) != 0 {
		t.Fatalf("SYN parse: %+v ok=%v", sport, ok)
	}

	dat := []byte("wat-test-payload")
	seg := ptcpBuild(src, dst, 61000, 443, 2000, 3001, ptcpPSH|ptcpACK, 77, dat)
	if !verifySum(src, dst, seg) {
		t.Fatal("data checksum does not verify")
	}
	sport, dport, seq, ack, flags, data, ok = ptcpParse(seg)
	if !ok || seq != 2000 || ack != 3001 || flags != ptcpPSH|ptcpACK || string(data) != string(dat) {
		t.Fatalf("data parse: %d/%d %d %d %x %q", sport, dport, seq, ack, flags, data)
	}
	if seg[12]>>4 != 8 { // 20 + 12 B timestamp options on every non-SYN segment
		t.Fatalf("data header length = %d words", seg[12]>>4)
	}
	if binary.BigEndian.Uint32(seg[28:]) != 77 { // NOP NOP TS: TSecr (echo of the peer's TSval) at 28
		t.Errorf("TSecr = %d, want 77", binary.BigEndian.Uint32(seg[28:]))
	}
}

type ptcpGot struct {
	b   byte
	src net.Addr
}

// drain reads a carrier the way a session does, always, and copies out the one-byte datagrams.
func drain(r interface {
	Recv() ([]byte, int, net.Addr, error)
}) chan ptcpGot {
	ch := make(chan ptcpGot, 1024)
	go func() {
		defer close(ch)
		for {
			p, _, src, err := r.Recv()
			if err != nil {
				return
			}
			if len(p) == 1 {
				ch <- ptcpGot{p[0], src}
			}
		}
	}()
	return ch
}

// sendAgain sends one datagram, and again when the kernel refuses it. With both ends on one host, the kernel's own RST
// makes conntrack forget a new flow, both ends create it again at the same moment and one packet gets EPERM. A session
// resends it like any lost packet.
func sendAgain(t *testing.T, send func() error) {
	t.Helper()
	err := send()
	for try := 0; try < 5 && errors.Is(err, unix.EPERM); try++ {
		err = send()
	}
	if err != nil {
		t.Fatal(err)
	}
}

// A full exchange on loopback with real raw sockets (root only): the handshake rides, datagrams flow both
// ways, and with hop=4 a hundred packets spread over many flows, every flow under the ~30-packet cut.
func TestPTCPLoopback(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("raw sockets need root")
	}
	srv, err := NewPTCPServer(40443)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	cli, err := NewPTCPClient("127.0.0.1:40443", "", "www.example.com", 4)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	up, down := drain(srv), drain(cli)

	const n = 100 // hop budget 4..6 per flow
	t0 := time.Now()
	for i := 0; i < n; i++ {
		sendAgain(t, func() error { return cli.Send([]byte{byte(i)}, 0) })
	}
	if d := time.Since(t0); d > 200*time.Millisecond {
		t.Errorf("%d packets took %v: hops wait for handshakes", n, d)
	}
	got := map[byte]bool{}
	ports := map[int]int{}
	var dst net.Addr
	timeout := time.After(5 * time.Second)
	for len(got) < n {
		select {
		case g := <-up:
			got[g.b], dst = true, g.src // the newest flow, as Session.SetPeer keeps it
			ports[g.src.(*net.TCPAddr).Port]++
		case <-timeout:
			t.Fatalf("server got %d/%d datagrams", len(got), n)
		}
	}
	for p, k := range ports {
		if k > 7 { // 4 + 4/2, and one over while no flow is ready
			t.Errorf("flow :%d carried %d packets with hop=4", p, k)
		}
	}
	if len(ports) < n/7 {
		t.Errorf("only %d flows for %d packets with hop=4", len(ports), n)
	}

	cli.mu.Lock()
	cli.flow.left = 50 // far from its own quota
	cli.mu.Unlock()
	for i := 0; i < 10; i++ {
		sendAgain(t, func() error { return srv.SendTo([]byte{byte(200 + i)}, 0, dst) })
	}
	timeout = time.After(5 * time.Second)
	for i := 0; i < 10; i++ {
		select {
		case g := <-down:
			if g.b < 200 {
				t.Fatalf("downlink datagram %d", g.b)
			}
		case <-timeout:
			t.Fatalf("client got %d/10 downlink datagrams", i)
		}
	}

	// the filter counts those answers too, so what the client sends next leaves on another flow (5.0.0)
	sendAgain(t, func() error { return cli.Send([]byte{150}, 0) })
	select {
	case g := <-up:
		if g.src.String() == dst.String() {
			t.Errorf("still on flow %v after 10 answers", dst)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the packet after the answers never arrived")
	}
}
