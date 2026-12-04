package wat

import (
	"net"
	"testing"

	"golang.org/x/net/bpf"
)

func TestDesyncFilter(t *testing.T) {
	a := func(s string) ipAddr { p, _ := ipAddrOf(net.ParseIP(s)); return p }
	raw, ok := desyncFilter([]ipAddr{a("85.133.233.178"), a("2001:db8::7")})
	if !ok {
		t.Fatal("no filter")
	}
	ins, _ := bpf.Disassemble(raw)
	vm, err := bpf.NewVM(ins)
	if err != nil {
		t.Fatal(err)
	}
	v4 := func(proto byte, src, dst string) []byte {
		p := make([]byte, 60)
		p[0], p[9] = 0x45, proto
		copy(p[12:], net.ParseIP(src).To4())
		copy(p[16:], net.ParseIP(dst).To4())
		return p
	}
	v6 := func(next byte, src, dst string) []byte {
		p := make([]byte, 80)
		p[0], p[6] = 0x60, next
		copy(p[8:], net.ParseIP(src).To16())
		copy(p[24:], net.ParseIP(dst).To16())
		return p
	}
	for _, c := range []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"v4 to peer", v4(6, "10.0.0.2", "85.133.233.178"), true},
		{"v4 from peer", v4(6, "85.133.233.178", "10.0.0.2"), true},
		{"v4 other host", v4(6, "10.0.0.2", "1.1.1.1"), false},
		{"v4 udp to peer", v4(17, "10.0.0.2", "85.133.233.178"), false},
		{"v6 to peer", v6(6, "2001:db8::1", "2001:db8::7"), true},
		{"v6 from peer", v6(6, "2001:db8::7", "2001:db8::1"), true},
		{"v6 near miss", v6(6, "2001:db8::1", "2001:db8::8"), false},
		{"v6 ext header", v6(0, "2001:db8::1", "2001:db8::7"), false},
		{"not ip", []byte{0x00, 1, 2, 3}, false},
	} {
		n, err := vm.Run(c.pkt)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if (n > 0) != c.want {
			t.Errorf("%s: accepted=%v, want %v", c.name, n > 0, c.want)
		}
	}
	if _, ok := desyncFilter(nil); ok {
		t.Error("no peer must mean no filter")
	}
	many := make([]ipAddr, 0, 40)
	for i := 0; i < 40; i++ {
		many = append(many, a(net.IP{0x20, 1, 0xd, 0xb8, 15: byte(i)}.String()))
	}
	if _, ok := desyncFilter(many); ok {
		t.Error("a list past 8-bit jumps must fall back to no filter")
	}
}

func TestPTCPFilter(t *testing.T) {
	seg := func(src, dst string, sport, dport uint16) []byte {
		p := make([]byte, 40)
		p[0], p[9] = 0x45, 6
		copy(p[12:], net.ParseIP(src).To4())
		copy(p[16:], net.ParseIP(dst).To4())
		p[20], p[21], p[22], p[23] = byte(sport>>8), byte(sport), byte(dport>>8), byte(dport)
		return p
	}
	run := func(raw []bpf.RawInstruction, pkt []byte) bool {
		ins, _ := bpf.Disassemble(raw)
		vm, err := bpf.NewVM(ins)
		if err != nil {
			t.Fatal(err)
		}
		n, err := vm.Run(pkt)
		if err != nil {
			t.Fatal(err)
		}
		return n > 0
	}
	srv, ok := ptcpFilter(nil, 10548, true)
	if !ok || !run(srv, seg("1.2.3.4", "5.6.7.8", 61234, 10548)) || run(srv, seg("1.2.3.4", "5.6.7.8", 61234, 443)) {
		t.Error("server filter must keep its listen port only")
	}
	cli, ok := ptcpFilter(net.ParseIP("5.6.7.8"), 443, false)
	if !ok || !run(cli, seg("5.6.7.8", "1.2.3.4", 443, 61234)) || run(cli, seg("9.9.9.9", "1.2.3.4", 443, 61234)) ||
		run(cli, seg("5.6.7.8", "1.2.3.4", 80, 61234)) {
		t.Error("client filter must keep peer:port only")
	}
}
