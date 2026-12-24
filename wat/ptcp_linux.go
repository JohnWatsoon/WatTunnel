//go:build linux

package wat

// Phantom (ptcp, 3.4.3): the engine's sealed datagrams ride as the payload of fake TCP segments on a raw
// socket (IPPROTO_TCP), Linux + CAP_NET_RAW, IPv4 only (the field pair's IPv6 is dead — PLAN-carriers.md
// 2026-11-14). The shape is the one bench/fieldprobe proved on the live Iran->Kharej path (2026-11-14:
// ptcp passes a full flow but each 5-tuple is cut after ~29-34 packets, so the carrier is only useful with
// port hopping): every flow starts with a raw SYN (Linux-shaped options: MSS 1460, SACK-permitted,
// timestamps, wscale 7), the server answers a SYN-ACK, the client ACKs and sends the mimic ClientHello
// (tcp_mimic.go) as the first flight, and the session's datagrams follow as PSH|ACK data segments with
// moving seq/ack numbers and TCP timestamps. A new flow (fresh source port, ISN and handshake) opens every
// N..1.5N packets, or once answers arrive on it (hopGot) — the fieldprobe's spray numbers say <= 20 keeps a
// margin under the ~30 cut, which counts both directions — and the retired flow gets a FIN|ACK and stays
// readable hopGrace for segments already in flight.
//
// Not reverse mode, on purpose: the field run showed Kharej -> Iran cuts NOTHING, so the reverse direction
// has no reason to look like TCP (a plain tcp carrier already passes); -reverse is refused like gre/ipip.
//
// The kernel answers stray segments for ports no socket owns with RST, which a middlebox reads as the flow
// dying. Like the fieldprobe, both ends install iptables rules that drop their own outgoing RSTs for the
// carrier's ports (idempotent: a stale rule from a crashed run is deleted before the new one is inserted;
// a crash leaves the rule behind — harmless to other traffic, and the next start or the installer's cleanup
// removes it). Every rule carries the comment tag "wattun-ptcp" (P4, 2026-11-21) so an operator or
// wattun-manager doctor can spot a crashed run's orphans by tag; all invocations pass -w so a boot-time
// insert waits for the iptables lock instead of racing systemd/ufw. Without iptables the carrier still
// runs (a warning is logged; RSTs leak).
//
// Both ends need 3.4.3 and the same carrier name; this is a wattun-internal shape, not real TCP to a peer's
// kernel. Not in the auto-test set; not field-measured as a carrier yet (only the probe shapes are).

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	ptcpLo       = 61000 // client source ports, above the default ephemeral range so no kernel socket owns them
	ptcpHi       = 64999
	ptcpDefHop   = 12   // packets per flow before a hop: 12..18 keeps every tuple under the ~30 cut
	ptcpMTU      = 1340 // 1400 route MTU minus IP(20)+TCP(20+12 options)+slack; one datagram per segment
	ptcpAckEvery = 4    // pure ACKs per direction: enough to look alive, not one per segment
)

// Flows are opened ahead of need (5.0.0). Until then every hop sent its SYN and waited for the SYN-ACK with the
// session's pump asleep: one round trip per ~15 packets, 0.4 MB/s of upload at 40 ms and as slow for the ACKs of a
// download. Now a hop takes a flow whose handshake is already complete; how many are kept ready follows the hop rate.
const (
	ptcpMaxAhead = 512                    // flows opening or ready at once
	ptcpWait     = 250 * time.Millisecond // longest wait for a handshake when none is ready (a new tunnel, a sudden burst)
	ptcpReadyMax = 20 * time.Second       // a ready flow older than this may be forgotten by a middlebox: replace it
	ptcpSynLost  = time.Second            // no SYN-ACK by then: give the slot to another flow
)

// PTCPClient is the client PacketIO: raw SYNs to the server's port, data segments uplink, downlink segments
// delivered by Recv (any live flow's port: a retired flow keeps answering hopGrace).
type PTCPClient struct {
	raw   *rawConn
	peer  net.IP
	local net.IP
	dst   *net.IPAddr
	port  uint16 // the server's port
	sni   string
	hopN  int
	fw    *fwRules
	addr  *net.TCPAddr // the server, as every received datagram's source
	one   [1]rxItem    // Recv goroutine only
	est   chan struct{}
	done  chan struct{}
	once  sync.Once

	sendMu sync.Mutex // one burst at a time: flow choice and the bytes on the wire stay in sequence order

	mu      sync.Mutex // guards the flows below and every ptcpFlow field
	flow    *ptcpFlow
	flows   map[uint16]*ptcpFlow // live by sport (the current one, ready and opening ones, retired ones inside hopGrace)
	opening []*ptcpFlow          // SYN sent, oldest first
	ready   []*ptcpFlow          // handshake complete, oldest first
	retired []*ptcpFlow          // oldest first
	rtt     time.Duration        // newest handshake time
	hops    int                  // hops in the current window
	winAt   time.Time
	want    int // flows to keep opening or ready
}

// PTCPServer is the server RawIO: answers SYNs on the port with SYN-ACKs, swallows each flow's first data
// segment (the ClientHello flight), delivers the rest as datagrams, ACKs every ptcpAckEvery-th segment.
type PTCPServer struct {
	raw   *rawConn
	port  uint16
	fw    *fwRules
	one   [1]rxItem // Recv goroutine only
	done  chan struct{}
	once  sync.Once
	mu    sync.Mutex // guards flows and every ptcpSess field
	flows map[netip.AddrPort]*ptcpSess
	swept time.Time
}

// ptcpFlow is the client's end of one fake TCP connection.
type ptcpFlow struct {
	sport    uint16
	seq, ack uint32 // ack doubles as the receive watermark
	hello    bool   // the ClientHello first flight went out
	left     int    // packets it may still carry
	sent     int    // packets it carried (the tuple test reads it)
	got      int    // data segments that came back on it: the filter counts them too, see hopGot
	acksDue  int    // downlink bytes since our last pure ACK
	acks     int    // pure ACKs it may still send: they count against the cut like data
	at       time.Time
	est      bool
}

// ptcpSess is the server's end of one fake TCP connection.
type ptcpSess struct {
	addr  *net.TCPAddr
	local [4]byte // our address in the client's packets
	cseq  uint32  // the client's next expected-by-us byte
	sseq  uint32  // our next downlink seq
	segs  int
	acked bool // the client completed the handshake
	fin   bool
	hello bool // the ClientHello first flight was swallowed
	at    time.Time
}

// A server flow is forgotten once it is of no use; before 5.0.0 none ever was, and a client opens one every ~15
// packets.
const (
	ptcpFinKeep  = 2 * time.Second // after the client's FIN: replies in flight to the old port (hopGrace on its side)
	ptcpSynKeep  = 10 * time.Second
	ptcpIdleKeep = 5 * time.Minute
	ptcpMaxFlows = 1 << 16
)

func (p *PTCPClient) Profile() Profile {
	return Profile{MTU: ptcpMTU, InitBps: 8e6, Spread: true} // every flow takes its own port: delay spreads
}

func (p *PTCPServer) Profile() Profile { return Profile{MTU: ptcpMTU, InitBps: 8e6, Spread: true} }

// ptcpSum is the TCP checksum over the v4 pseudo-header (fieldprobe's tcpSum).
func ptcpSum(src, dst net.IP, seg []byte) uint16 {
	var ph [12]byte
	copy(ph[0:4], src.To4())
	copy(ph[4:8], dst.To4())
	ph[9] = 6
	binary.BigEndian.PutUint16(ph[10:], uint16(len(seg)))
	return csumFold(csumAdd(csumAdd(0, ph[:]), seg))
}

var ptcpT0 = time.Now()

func ptcpTsval() uint32 { return uint32(time.Since(ptcpT0).Milliseconds()) + 1 }

func ptcpBuild(src, dst net.IP, sport, dport uint16, seq, ack uint32, flags byte, tsecr uint32, data []byte) []byte {
	return ptcpAppend(nil, src, dst, sport, dport, seq, ack, flags, tsecr, data)
}

// ptcpAppend builds one Linux-shaped TCP segment (fieldprobe's write) into b, which is empty: SYN/SYN-ACK carry MSS,
// SACK-permitted, timestamps and wscale 7; every other segment carries timestamps. win 502 (a Linux socket mid-flow at
// wscale 7), 64240 on SYN. The payload is the concatenation of data.
func ptcpAppend(b []byte, src, dst net.IP, sport, dport uint16, seq, ack uint32, flags byte, tsecr uint32, data ...[]byte) []byte {
	hl, win := 32, uint16(502)
	if flags&ptcpSYN != 0 {
		hl, win = 40, 64240
	}
	b = binary.BigEndian.AppendUint16(b, sport)
	b = binary.BigEndian.AppendUint16(b, dport)
	b = binary.BigEndian.AppendUint32(b, seq)
	b = binary.BigEndian.AppendUint32(b, ack)
	b = append(b, byte(hl/4)<<4, flags)
	b = binary.BigEndian.AppendUint16(b, win)
	b = append(b, 0, 0, 0, 0) // checksum, urgent pointer
	if flags&ptcpSYN != 0 {
		b = append(b, 2, 4, 0x05, 0xb4, 4, 2, 8, 10)
	} else {
		b = append(b, 1, 1, 8, 10)
	}
	b = binary.BigEndian.AppendUint32(b, ptcpTsval())
	b = binary.BigEndian.AppendUint32(b, tsecr)
	if flags&ptcpSYN != 0 {
		b = append(b, 1, 3, 3, 7)
	}
	for _, d := range data {
		b = append(b, d...)
	}
	binary.BigEndian.PutUint16(b[16:], ptcpSum(src, dst, b))
	return b
}

// ptcpParse decodes one TCP segment from a buffer that starts at the TCP header; ok=false when it is not one.
func ptcpParse(b []byte) (sport, dport uint16, seq, ack uint32, flags byte, data []byte, ok bool) {
	if len(b) < 20 {
		return
	}
	off := int(b[12]>>4) * 4
	if off < 20 || off > len(b) {
		return
	}
	return binary.BigEndian.Uint16(b[0:]), binary.BigEndian.Uint16(b[2:]),
		binary.BigEndian.Uint32(b[4:]), binary.BigEndian.Uint32(b[8:]), b[13], b[off:], true
}

const (
	ptcpFIN = 1 << iota
	ptcpSYN
	ptcpRST
	ptcpPSH
	ptcpACK
)

// fwRules installs and removes iptables rules idempotently. Each rule is [args...] under -I/-D.
type fwRules struct {
	bin   string
	tag   string // the rules' comment
	rules [][]string
}

func (f *fwRules) add(rule ...string) bool {
	// every rule carries the comment tag (P4, 2026-11-21): doctor/orphan hunting by tag; -m comment is
	// standard on every distro's iptables. -w waits for the xtables lock so a boot-time insert cannot race
	// another iptables user (systemd, ufw); the -D carries the identical spec or it would not match.
	rule = append(rule, "-m", "comment", "--comment", f.tag)
	_ = exec.Command(f.bin, append([]string{"-w", "-D"}, rule...)...).Run() // stale copy from a crashed run
	if out, err := exec.Command(f.bin, append([]string{"-w", "-I"}, rule...)...).CombinedOutput(); err != nil {
		log.Printf("%s: %s -I %s: %v %s (install iptables, or ignore this on a server without a firewall)",
			f.tag, f.bin, strings.Join(rule, " "), err, strings.TrimSpace(string(out)))
		return false
	}
	f.rules = append(f.rules, rule)
	return true
}

func (f *fwRules) clear() {
	for _, r := range f.rules {
		_ = exec.Command(f.bin, append([]string{"-w", "-D"}, r...)...).Run()
	}
	f.rules = nil
}

// sweep removes every rule with the tag, whoever added it: a crashed run may have used other ports.
func (f *fwRules) sweep() {
	f.rules = nil
	out, _ := exec.Command(f.bin, "-w", "-S").Output()
	for _, l := range strings.Split(string(out), "\n") {
		if a := strings.Fields(l); len(a) > 2 && a[0] == "-A" && slices.Contains(a, f.tag) {
			a[0] = "-D"
			_ = exec.Command(f.bin, append([]string{"-w"}, a...)...).Run()
		}
	}
}

func localAddrFor(peer net.IP) (net.IP, error) {
	c, err := net.Dial("udp", net.JoinHostPort(peer.String(), "9"))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).IP, nil
}

// NewPTCPClient opens the client carrier. peer is the server's "host" or "host:port" (default port 443, a
// fake-TLS-looking destination); hop is packets per flow (0 = ptcpDefHop); sni shapes the first flight.
func NewPTCPClient(peer, srcIP, sni string, hop int) (*PTCPClient, error) {
	host, portStr, err := net.SplitHostPort(peer)
	if err != nil {
		host, portStr = peer, "443"
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 || ips[0].To4() == nil {
		return nil, errors.New("wat: ptcp requires an IPv4 peer")
	}
	port, err := net.LookupPort("tcp", portStr)
	if err != nil || port < 1 {
		return nil, errors.New("wat: ptcp peer port is invalid")
	}
	local := net.IPv4zero
	if srcIP != "" {
		if ip := net.ParseIP(srcIP); ip != nil && ip.To4() != nil {
			local = ip.To4()
		} else {
			return nil, errors.New("wat: ptcp requires an IPv4 source ip")
		}
	} else if ip, err := localAddrFor(ips[0].To4()); err == nil {
		local = ip
	} else {
		return nil, err
	}
	if hop <= 0 {
		hop = ptcpDefHop
	}
	pip := ips[0].To4()
	r, err := openRaw("ip4:tcp", nil, ptcpFilter(pip, uint16(port), false))
	if err != nil {
		return nil, err
	}
	p := &PTCPClient{raw: r, peer: pip, local: local.To4(), dst: &net.IPAddr{IP: pip}, port: uint16(port), sni: sni, hopN: hop,
		addr: &net.TCPAddr{IP: pip, Port: port}, est: make(chan struct{}, 1), done: make(chan struct{}),
		flows: map[uint16]*ptcpFlow{}, want: 2}
	p.fw = &fwRules{bin: "iptables", tag: "wattun-ptcp"}
	// both rules are pinned to the peer and our source-port range: a bare "--sport 443 -j ACCEPT" would let any
	// host in by sending from port 443
	rng, peer := fmt.Sprintf("%d:%d", ptcpLo, ptcpHi), p.peer.String()
	p.fw.add("OUTPUT", "-p", "tcp", "-d", peer, "--sport", rng, "--tcp-flags", "RST", "RST", "-j", "DROP")
	p.fw.add("INPUT", "-p", "tcp", "-s", peer, "--sport", fmt.Sprint(port), "--dport", rng, "-j", "ACCEPT")
	return p, nil
}

func (p *PTCPClient) Recv() ([]byte, int, net.Addr, error) {
	_, err := p.recvBatch(p.one[:])
	return p.one[0].p, 0, p.one[0].src, err
}

func (p *PTCPClient) recvBatch(dst []rxItem) (int, error) { return p.raw.rx.each(dst, p.unwrap) }

func (p *PTCPClient) unwrap(b []byte, _ net.Addr) ([]byte, int, net.Addr) {
	sport, dport, seq, _, flags, data, ok := ptcpParse(ipPayload(b))
	if !ok || sport != p.port || flags&ptcpRST != 0 || !net.IP(b[12:16]).Equal(p.peer) {
		return nil, 0, nil
	}
	var ackSeq, ack uint32
	reply := false
	p.mu.Lock()
	f := p.flows[dport]
	switch {
	case f == nil:
	case flags&(ptcpSYN|ptcpACK) == ptcpSYN|ptcpACK:
		if !f.est {
			f.est, f.ack = true, seq+1
			p.rtt = time.Since(f.at)
			f.at = time.Now()
			if i := slices.Index(p.opening, f); i >= 0 {
				p.opening = slices.Delete(p.opening, i, i+1)
			}
			p.ready = append(p.ready, f)
			ackSeq, ack, reply = f.seq, f.ack, true // completes the handshake
			select {
			case p.est <- struct{}{}:
			default:
			}
		}
		f = nil
	case len(data) > 0:
		f.got++
		if e := seq + uint32(len(data)); int32(e-f.ack) > 0 {
			f.ack = e
		}
		if f.acksDue += len(data); f.acksDue >= ptcpAckEvery*ptcpMTU && f.acks > 0 && f.left > 0 {
			f.acksDue = 0
			f.acks--
			f.left--
			ackSeq, ack, reply = f.seq, f.ack, true
		}
	}
	p.mu.Unlock()
	if reply {
		p.ctl(dport, ackSeq, ack, ptcpACK)
	}
	if f == nil || len(data) == 0 {
		return nil, 0, nil
	}
	return data, 0, p.addr
}

// ctl sends one segment without data.
func (p *PTCPClient) ctl(sport uint16, seq, ack uint32, flags byte) {
	fs := getFrames(1)
	fs.set(0, ptcpAppend(fs.buf(0), p.local, p.peer, sport, p.port, seq, ack, flags, 0))
	_ = p.raw.tx.write(fs.ps, p.dst)
	fs.put()
}

// newFlow registers a flow on an unused source port and appends its SYN to out; false when every port is taken.
func (p *PTCPClient) newFlow(now time.Time, out *frames) bool {
	for range 32 {
		sport := uint16(rand.IntN(ptcpHi-ptcpLo+1) + ptcpLo)
		if p.flows[sport] != nil {
			continue
		}
		f := &ptcpFlow{sport: sport, seq: rand.Uint32(), left: p.hopN + rand.IntN(p.hopN/2+1), acks: p.hopN / 4, at: now}
		out.add(ptcpAppend(out.next(), p.local, p.peer, sport, p.port, f.seq, 0, ptcpSYN, 0))
		f.seq++
		p.flows[sport] = f
		p.opening = append(p.opening, f)
		return true
	}
	return false
}

// tend drops flows past their use and opens new ones ahead of need (p.mu held).
func (p *PTCPClient) tend(now time.Time, out *frames) {
	for len(p.retired) > 0 && now.Sub(p.retired[0].at) > hopGrace {
		delete(p.flows, p.retired[0].sport)
		p.retired = p.retired[1:]
	}
	for len(p.opening) > 0 && now.Sub(p.opening[0].at) > ptcpSynLost {
		delete(p.flows, p.opening[0].sport)
		p.opening = p.opening[1:]
	}
	for len(p.ready) > 0 && now.Sub(p.ready[0].at) > ptcpReadyMax {
		f := p.ready[0]
		p.ready = p.ready[1:]
		p.retire(f, now, out)
	}
	if d := now.Sub(p.winAt); d >= 100*time.Millisecond {
		// enough for one and a half handshakes of the last window's hop rate; shrink gently
		need := 2 + int(1.5*float64(p.hops)*float64(p.rtt)/float64(d))
		p.want = min(max(need, p.want*3/4, 2), ptcpMaxAhead)
		p.hops, p.winAt = 0, now
	}
	// a flow that is nearly spent is what makes a next one necessary: an idle tunnel opens nothing
	if p.flow != nil && p.flow.left > p.hopN/2 && p.flow.got < hopGot && p.hops == 0 {
		return
	}
	for len(p.opening)+len(p.ready) < p.want && p.newFlow(now, out) {
	}
}

// retire ends a flow with a FIN; its port stays readable hopGrace for data in flight.
func (p *PTCPClient) retire(f *ptcpFlow, now time.Time, out *frames) {
	out.add(ptcpAppend(out.next(), p.local, p.peer, f.sport, p.port, f.seq, f.ack, ptcpFIN|ptcpACK, 0))
	f.at, f.left = now, 0
	p.retired = append(p.retired, f)
}

// hop returns the flow for the next packet (p.mu held), nil when no handshake has completed yet.
func (p *PTCPClient) hop(now time.Time, out *frames) *ptcpFlow {
	f := p.flow
	if f != nil && f.left > 0 && f.got < hopGot {
		return f
	}
	if len(p.ready) > 0 {
		if f != nil {
			p.retire(f, now, out)
		}
		p.flow, p.ready = p.ready[0], p.ready[1:]
		p.hops++
		p.tend(now, out)
		return p.flow
	}
	if f != nil && f.left > -max(p.hopN/4, 1) { // a few packets over the quota (still far below the cut) beat a stall
		return f
	}
	return nil
}

func (p *PTCPClient) Send(dat []byte, _ int) error { return p.SendBatch([][]byte{dat}, nil) }

// SendBatch writes the burst as data segments, hopping flows whenever a quota is spent.
func (p *PTCPClient) SendBatch(ps [][]byte, _ []int) error {
	for _, d := range ps {
		if len(d) > ptcpMTU {
			return errors.New("wat: ptcp datagram exceeds the segment size")
		}
	}
	p.sendMu.Lock()
	defer p.sendMu.Unlock()
	out := getFrames(0)
	defer out.put()
	var first error
	flush := func() {
		if err := p.raw.tx.write(out.ps, p.dst); err != nil && first == nil {
			first = err
		}
		out.ps = out.ps[:0]
	}
	var give time.Time // when to stop waiting for a handshake
	p.mu.Lock()
	now := time.Now()
	p.tend(now, out)
	for i := 0; i < len(ps); {
		f := p.hop(now, out)
		if f == nil {
			if give.IsZero() {
				give = now.Add(ptcpWait)
				p.want = min(p.want*2, ptcpMaxAhead)
			}
			p.tend(now, out)
			if wait := give.Sub(now); wait > 0 {
				p.mu.Unlock()
				flush()
				t := time.NewTimer(wait)
				select {
				case <-p.est:
				case <-t.C:
				case <-p.done:
					t.Stop()
					return net.ErrClosed
				}
				t.Stop()
				p.mu.Lock()
				now = time.Now()
				continue
			}
			// no answer at all: send on a half-open flow with ack 0 rather than nothing, as the fieldprobe does
			if len(p.opening) == 0 {
				break
			}
			if p.flow != nil {
				p.retire(p.flow, now, out)
			}
			f, p.opening = p.opening[0], p.opening[1:]
			p.flow = f
		}
		give = time.Time{}
		d := ps[i]
		i++
		var hello []byte
		if !f.hello { // the mimic ClientHello is the flow's first flight, in one segment with the datagram if both fit
			f.hello = true
			hello = FakeClientHello(p.sniOrDefault())
			if len(hello)+len(d) > ptcpMTU {
				p.data(f, out, hello, nil)
				hello = nil
			}
		}
		p.data(f, out, hello, d)
		f.left--
		f.sent++
	}
	p.mu.Unlock()
	flush()
	return first
}

// data appends one data segment of f to out (p.mu held).
func (p *PTCPClient) data(f *ptcpFlow, out *frames, a, b []byte) {
	out.add(ptcpAppend(out.next(), p.local, p.peer, f.sport, p.port, f.seq, f.ack, ptcpPSH|ptcpACK, 0, a, b))
	f.seq += uint32(len(a) + len(b))
}

func (p *PTCPClient) CopiesOnSend() bool { return true }

func (p *PTCPClient) sniOrDefault() string {
	if p.sni != "" {
		return p.sni
	}
	return "www.google.com"
}

func (p *PTCPClient) SetPeer(net.Addr) {}

func (p *PTCPClient) Close() error {
	p.once.Do(func() { close(p.done) })
	if p.fw != nil {
		p.fw.clear()
	}
	return p.raw.c.Close()
}

// NewPTCPServer opens the server carrier on the port (the -listen value; a fake TLS port like 443 is the
// natural choice). It answers SYNs from any source.
func NewPTCPServer(port int) (*PTCPServer, error) {
	if port < 1 || port > 65535 {
		return nil, errors.New("wat: ptcp listen port is invalid")
	}
	r, err := openRaw("ip4:tcp", nil, ptcpFilter(nil, uint16(port), true))
	if err != nil {
		return nil, err
	}
	s := &PTCPServer{raw: r, port: uint16(port), flows: map[netip.AddrPort]*ptcpSess{}, done: make(chan struct{})}
	s.fw = &fwRules{bin: "iptables", tag: "wattun-ptcp"}
	s.fw.add("OUTPUT", "-p", "tcp", "--sport", fmt.Sprint(port), "--tcp-flags", "RST", "RST", "-j", "DROP")
	s.fw.add("INPUT", "-p", "tcp", "--dport", fmt.Sprint(port), "-j", "ACCEPT")
	return s, nil
}

func (s *PTCPServer) Recv() ([]byte, int, net.Addr, error) {
	_, err := s.raw.rx.each(s.one[:], s.unwrap)
	return s.one[0].p, 0, s.one[0].src, err
}

func (s *PTCPServer) unwrap(b []byte, _ net.Addr) ([]byte, int, net.Addr) {
	sport, dport, seq, _, flags, data, ok := ptcpParse(ipPayload(b))
	if !ok || dport != s.port || flags&ptcpRST != 0 {
		return nil, 0, nil
	}
	key := netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[12:16])), sport)
	now := time.Now()
	s.mu.Lock()
	f := s.flows[key]
	if flags&ptcpSYN != 0 {
		s.sweep(now)
		if f == nil && len(s.flows) >= ptcpMaxFlows {
			s.mu.Unlock()
			return nil, 0, nil
		}
		isn := rand.Uint32()
		f = &ptcpSess{addr: &net.TCPAddr{IP: key.Addr().AsSlice(), Port: int(sport)}, local: [4]byte(b[16:20]), cseq: seq + 1, sseq: isn + 1, at: now}
		s.flows[key] = f
		s.mu.Unlock()
		s.ctl(f.addr, f.local, isn, seq+1, ptcpSYN|ptcpACK)
		return nil, 0, nil
	}
	if f == nil {
		s.mu.Unlock()
		return nil, 0, nil
	}
	f.at, f.acked = now, true
	f.fin = f.fin || flags&ptcpFIN != 0
	if e := seq + uint32(len(data)); int32(e-f.cseq) > 0 {
		f.cseq = e
	}
	if !f.hello && len(data) > 0 {
		// the ClientHello first flight is camouflage; the client may put the flow's first datagram right after it in the
		// same segment, so strip exactly the TLS record and keep the rest
		f.hello = true
		if len(data) >= 5 && data[0] == 0x16 {
			if n := 5 + int(binary.BigEndian.Uint16(data[3:5])); n <= len(data) {
				data = data[n:]
			}
		}
	}
	reply := false
	if len(data) > 0 {
		f.segs++
		reply = f.segs%ptcpAckEvery == 0
	}
	addr, local, sseq, cseq := f.addr, f.local, f.sseq, f.cseq
	s.mu.Unlock()
	if reply {
		s.ctl(addr, local, sseq, cseq, ptcpACK)
	}
	if len(data) == 0 {
		return nil, 0, nil
	}
	return data, 0, addr
}

// sweep forgets dead flows, at most once a second (s.mu held). Only a SYN adds a flow, so only a SYN needs it.
func (s *PTCPServer) sweep(now time.Time) {
	if now.Sub(s.swept) < time.Second {
		return
	}
	s.swept = now
	for k, f := range s.flows {
		keep := ptcpIdleKeep
		switch {
		case f.fin:
			keep = ptcpFinKeep
		case !f.acked:
			keep = ptcpSynKeep
		}
		if now.Sub(f.at) > keep {
			delete(s.flows, k)
		}
	}
}

func (s *PTCPServer) ctl(to *net.TCPAddr, local [4]byte, seq, ack uint32, flags byte) {
	fs := getFrames(1)
	fs.set(0, ptcpAppend(fs.buf(0), local[:], to.IP, s.port, uint16(to.Port), seq, ack, flags, 0))
	_ = s.raw.tx.write(fs.ps, to)
	fs.put()
}

func (s *PTCPServer) SendTo(dat []byte, _ int, dst net.Addr) error {
	return s.SendBatchTo([][]byte{dat}, nil, dst)
}

// SendBatchTo writes the burst as data segments down the flow the address names.
func (s *PTCPServer) SendBatchTo(ps [][]byte, _ []int, dst net.Addr) error {
	ta, ok := dst.(*net.TCPAddr)
	if !ok || ta.IP.To4() == nil {
		return errors.New("wat: ptcp peer address is not an IPv4 TCP addr")
	}
	total := 0
	for _, d := range ps {
		if len(d) > ptcpMTU {
			return errors.New("wat: ptcp datagram exceeds the segment size")
		}
		total += len(d)
	}
	s.mu.Lock()
	f := s.flows[netip.AddrPortFrom(netip.AddrFrom4([4]byte(ta.IP.To4())), uint16(ta.Port))]
	if f == nil {
		s.mu.Unlock()
		return errors.New("wat: ptcp flow is gone")
	}
	local, seq, ack := f.local, f.sseq, f.cseq
	f.sseq += uint32(total)
	s.mu.Unlock()
	fs := getFrames(len(ps))
	for i, d := range ps {
		fs.set(i, ptcpAppend(fs.buf(i), local[:], ta.IP, s.port, uint16(ta.Port), seq, ack, ptcpPSH|ptcpACK, 0, d))
		seq += uint32(len(d))
	}
	err := s.raw.tx.write(fs.ps, dst)
	fs.put()
	return err
}

func (s *PTCPServer) CopiesOnSend() bool { return true }

func (s *PTCPServer) Close() error {
	s.once.Do(func() { close(s.done) })
	if s.fw != nil {
		s.fw.clear()
	}
	return s.raw.c.Close()
}
