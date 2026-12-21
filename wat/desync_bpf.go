package wat

import (
	"encoding/binary"
	"net"

	"golang.org/x/net/bpf"
)

// desyncFilter is the kernel-side filter of the fake-SNI sniffer (4.1.2): accept only TCP packets to or from one
// of the peer IPs, drop the rest before they reach Go. Without it the sniffer copied every TCP packet of the host
// into user space with one poll and one read each: on an exit server that also runs other proxies, 97 % of a
// 40-66 % CPU tunnel (field profile, 2026-12-04). The tracker ignores every non-peer packet anyway
// (noteHandshake/handleIP key on isPeer), so the filter changes nothing it sees about the peer.
//
// The program runs on SOCK_DGRAM packet sockets, where offset 0 is the IP header on every link type. IPv6 with
// extension headers is dropped, as parseIPTCP drops it. ok is false when there is nothing to filter on (no peer)
// or the peer list is too long for 8-bit jump offsets; the caller then runs unfiltered, as before.
func desyncFilter(peers []ipAddr) ([]bpf.RawInstruction, bool) {
	return desyncFilterMode(peers, false)
}

// desyncFilterMode builds the AF_PACKET BPF filter for the fake-SNI sniffer. When synOnly is true (idle state:
// no Wrap() currently waiting on non-SYN segments or duplicate ACKs), the kernel drops every non-SYN TCP packet
// before it can wake desyncInjector.loop — eliminating 99.9%+ of packet copies and syscalls during bulk traffic
// while still capturing every SYN/SYN-ACK for peer TTL calibration and handshake fallback (field profile, 4.6.6).
func desyncFilterMode(peers []ipAddr, synOnly bool) ([]bpf.RawInstruction, bool) {
	var v4, v6 []ipAddr
	for _, p := range peers {
		if isV4Mapped(p) {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	if len(v4)+len(v6) == 0 {
		return nil, false
	}
	var prog []bpf.Instruction
	type fix struct {
		at          int
		yes, no     string // label of the true/false target ("" = next instruction)
		conditional bool
	}
	var fixes []fix
	labels := map[string]int{}
	label := func(n string) { labels[n] = len(prog) }
	jeq := func(v uint32, yes, no string) {
		fixes = append(fixes, fix{len(prog), yes, no, true})
		prog = append(prog, bpf.JumpIf{Cond: bpf.JumpEqual, Val: v})
	}
	jset := func(v uint32, yes, no string) {
		fixes = append(fixes, fix{len(prog), yes, no, true})
		prog = append(prog, bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: v})
	}
	ja := func(to string) {
		fixes = append(fixes, fix{at: len(prog), yes: to})
		prog = append(prog, bpf.Jump{})
	}
	prog = append(prog, bpf.LoadAbsolute{Off: 0, Size: 1}, bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: 0xf0})
	jeq(0x40, "v4", "")
	jeq(0x60, "v6", "drop")
	label("v4")
	prog = append(prog, bpf.LoadAbsolute{Off: 9, Size: 1})
	jeq(6, "", "drop")
	if synOnly {
		prog = append(prog, bpf.LoadMemShift{Off: 0}, bpf.LoadIndirect{Off: 13, Size: 1})
		jset(0x02, "", "drop")
	}
	for _, off := range []uint32{12, 16} { // source, destination
		prog = append(prog, bpf.LoadAbsolute{Off: off, Size: 4})
		for _, p := range v4 {
			jeq(binary.BigEndian.Uint32(p[12:]), "accept", "")
		}
	}
	ja("drop")
	label("v6")
	prog = append(prog, bpf.LoadAbsolute{Off: 6, Size: 1})
	jeq(6, "", "drop")
	if synOnly {
		prog = append(prog, bpf.LoadAbsolute{Off: 53, Size: 1}) // 40 B IPv6 header + 13 B TCP flags offset
		jset(0x02, "", "drop")
	}
	n := 0
	for _, off := range []uint32{8, 24} {
		for _, p := range v6 {
			next := "p" + string(rune('a'+n%26)) + string(rune('a'+n/26))
			n++
			for w := uint32(0); w < 4; w++ {
				prog = append(prog, bpf.LoadAbsolute{Off: off + 4*w, Size: 4})
				yes := ""
				if w == 3 {
					yes = "accept"
				}
				jeq(binary.BigEndian.Uint32(p[4*w:]), yes, next)
			}
			label(next)
		}
	}
	label("drop")
	prog = append(prog, bpf.RetConstant{Val: 0})
	label("accept")
	prog = append(prog, bpf.RetConstant{Val: 1 << 18}) // whole packet: GRO frames reach 64 KB
	for _, f := range fixes {
		skip := func(l string) (uint8, bool) {
			if l == "" {
				return 0, true
			}
			d := labels[l] - f.at - 1
			return uint8(d), d >= 0 && d <= 255
		}
		t, ok1 := skip(f.yes)
		if !f.conditional {
			prog[f.at] = bpf.Jump{Skip: uint32(labels[f.yes] - f.at - 1)}
			continue
		}
		e, ok2 := skip(f.no)
		if !ok1 || !ok2 {
			return nil, false
		}
		j := prog[f.at].(bpf.JumpIf)
		j.SkipTrue, j.SkipFalse = t, e
		prog[f.at] = j
	}
	raw, err := bpf.Assemble(prog)
	return raw, err == nil
}

func isV4Mapped(a ipAddr) bool {
	return a[10] == 0xff && a[11] == 0xff && a[0]|a[1]|a[2]|a[3]|a[4]|a[5]|a[6]|a[7]|a[8]|a[9] == 0
}

// ptcpFilter is the kernel filter of a ptcp raw TCP socket (4.1.2): an AF_INET raw socket gets a copy of every
// TCP packet of the host, and the read loop dropped all but its own port in Go, one syscall and two allocations
// per packet (a field exit server spent 6.7 % CPU there with no ptcp traffic at all, 2026-12-04). The server keeps
// segments to its listen port; the client keeps segments from peer:port. Offset 0 is the IPv4 header.
func ptcpFilter(peer net.IP, port uint16, server bool) ([]bpf.RawInstruction, bool) {
	prog := []bpf.Instruction{bpf.LoadMemShift{Off: 0}} // X = IP header length
	if server {
		prog = append(prog, bpf.LoadIndirect{Off: 2, Size: 2}, // destination port
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: uint32(port), SkipFalse: 1})
	} else {
		p4 := peer.To4()
		if p4 == nil {
			return nil, false
		}
		prog = append(prog, bpf.LoadAbsolute{Off: 12, Size: 4},
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: binary.BigEndian.Uint32(p4), SkipFalse: 3},
			bpf.LoadIndirect{Off: 0, Size: 2}, // source port
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: uint32(port), SkipFalse: 1})
	}
	prog = append(prog, bpf.RetConstant{Val: 1 << 18}, bpf.RetConstant{Val: 0})
	raw, err := bpf.Assemble(prog)
	return raw, err == nil
}
