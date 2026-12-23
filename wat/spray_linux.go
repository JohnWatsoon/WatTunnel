//go:build linux

package wat

// spray (3.4.3): raw-UDP 5-tuple rotation. One SOCK_RAW/IPPROTO_UDP socket per end (the kernel builds the
// IPv4 header, we write the 8-byte UDP header with a real checksum — the field probe sent checksum 0, legal
// on IPv4, but a verifying middlebox drops a wrong one and ours costs one pass over ~1400 B). The client
// rotates BOTH ports: a fresh (sport, dport) tuple every N..1.5N packets (-spray-hop, default 16), sports picked by the
// kernel (5.0.0; 61000-64999, above the ephemeral range, when it sends hand-made packets), dports inside the server's range. The rotation itself
// is field-proven (2026-11-20, PLAN-carriers.md: 98.7-98.8% delivery at 5-100 MB/s targets, no tuple over
// 20 packets, no block over 15k tuples); the carrier around it is not field-measured yet.
//
// The server is one raw socket with a BPF filter on the dport range (the probe's corrected IHL==5 equality
// form, review F7 2026-11-20); it delivers the payload after the IP+UDP headers, and the session answers the
// NEWEST authenticated (ip, sport), so downlink tuples rotate because the client's source ports do. The server's own
// downlink source port is fixed at the range's low end — the client's BPF filter matches it — and UDP needs
// no iptables (no RST problem). No handshake, no wire change: the payload is the session's sealed datagram,
// exactly what a udp carrier carries; both ends need 3.4.3 and the same range. Not reverse: downlink rotation
// rides the client's hops, and the field run measured no cut on Kharej->Iran.

import (
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

const (
	sprayCLo    = 61000 // client source ports, above the default ephemeral range so no kernel socket owns them
	sprayCHi    = 64999
	sprayDefHop = 16        // packets per tuple: 16..24 keeps every tuple under the ~30-packet cut (field 2026-11-20)
	sprayMTU    = 1400 - 28 // one datagram per UDP packet; 28 = IP+UDP headers
)

// sprayProfile: like udp-hop, each tuple may take its own path, so delay spreads and the session judges
// delay by the fastest sample (Profile.Spread, the Wraith reasoning in carrier_udp.go).
var sprayProfile = Profile{MTU: sprayMTU, InitBps: 8e6, Spread: true}

// spraySum is the UDP checksum over the v4 pseudo-header (proto 17), the ptcpSum shape.
func spraySum(src, dst net.IP, pkt []byte) uint16 {
	var ph [12]byte
	copy(ph[0:4], src.To4())
	copy(ph[4:8], dst.To4())
	ph[9] = 17
	binary.BigEndian.PutUint16(ph[10:12], uint16(len(pkt)))
	if c := csumFold(csumAdd(csumAdd(0, ph[:]), pkt)); c != 0 {
		return c
	}
	return 0xffff // 0 on the wire means "no checksum" (RFC 768)
}

// sprayPacket appends the UDP header + payload to b (the raw UDP socket gets no IP header from us).
func sprayPacket(b []byte, src, dst net.IP, sport, dport uint16, p []byte) []byte {
	b = binary.BigEndian.AppendUint16(b, sport)
	b = binary.BigEndian.AppendUint16(b, dport)
	b = binary.BigEndian.AppendUint16(b, uint16(8+len(p)))
	b = append(b, 0, 0) // checksum, filled once the whole packet is summed
	b = append(b, p...)
	binary.BigEndian.PutUint16(b[6:], spraySum(src, dst, b))
	return b
}

// sprayRot is the rotation state machine: a fresh (sport, dport) every n..1.5n packets, both ports random
// inside their ranges (the probe's 12-20 jitter generalized, sprayraw_sched.go). cur/max feed the tuple
// ceiling the loopback test asserts against.
type sprayRot struct {
	dLo, dHi uint16
	n        int
	sport    uint16
	dport    uint16
	left     int
	tuples   int
	cur, max int
}

// next returns the tuple for the next packet and whether it opened a fresh tuple.
func (r *sprayRot) next() (sport, dport uint16, fresh bool) {
	if r.left <= 0 {
		if r.cur > r.max {
			r.max = r.cur
		}
		r.cur = 0
		r.sport = uint16(sprayCLo + rand.IntN(sprayCHi-sprayCLo+1))
		r.dport = uint16(int(r.dLo) + rand.IntN(int(r.dHi)-int(r.dLo)+1))
		r.left = r.n + rand.IntN(r.n/2+1)
		r.tuples++
		fresh = true
	}
	r.left--
	r.cur++
	return r.sport, r.dport, fresh
}

// rawConn is a raw IPv4 socket on Go's poller with the batched receive and send of batch_linux.go. The raw fds spray and
// ptcp used before 5.0.0 woke twice a second when idle, lost a burst's tail to per-packet reads, and were closed while
// another goroutine could still be reading them (with several tunnels in one process the number may be another
// tunnel's socket by then).
type rawConn struct {
	c  *net.IPConn
	rx *mmsgRx
	tx *mmsgTx
}

// openRaw opens the socket for one IP protocol ("ip4:udp"), bound to local unless it is nil, with filter attached.
func openRaw(proto string, local net.IP, filter []bpf.Instruction) (*rawConn, error) {
	c, err := net.ListenIP(proto, &net.IPAddr{IP: local})
	if err != nil {
		return nil, err
	}
	c.SetReadBuffer(8 << 20) // absorb bursts like the other raw carriers
	c.SetWriteBuffer(8 << 20)
	if err := attachFilter(c, filter); err != nil {
		c.Close()
		return nil, err
	}
	r := &rawConn{c: c, rx: newMmsgRx(c, true, nil), tx: newMmsgTx(c, true)}
	if r.rx == nil || r.tx == nil {
		c.Close()
		return nil, net.ErrClosed
	}
	return r, nil
}

// spraySrvFilter keeps IPv4, IHL 5, UDP, dport in [lo,hi] — the receiving end of the client's spray.
func spraySrvFilter(lo, hi uint16) []bpf.Instruction {
	return []bpf.Instruction{
		bpf.LoadAbsolute{Off: 0, Size: 1}, // version+IHL
		bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: 0x0f},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 5, SkipFalse: 6}, // pc 9: drop
		bpf.LoadAbsolute{Off: 9, Size: 1},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 17, SkipFalse: 4},                  // pc 9
		bpf.LoadAbsolute{Off: 22, Size: 2},                                      // dport (IP 20 + UDP 2)
		bpf.JumpIf{Cond: bpf.JumpGreaterOrEqual, Val: uint32(lo), SkipFalse: 2}, // pc 9
		bpf.JumpIf{Cond: bpf.JumpGreaterThan, Val: uint32(hi), SkipTrue: 1},     // pc 9
		bpf.RetConstant{Val: 0xffff},
		bpf.RetConstant{Val: 0},
	}
}

// sprayCliFilter keeps UDP from the peer with the server's fixed downlink source port; the software
// filter below still checks the live sports, the BPF only sheds the host's other UDP traffic.
func sprayCliFilter(peer net.IP, srvPort uint16) []bpf.Instruction {
	return []bpf.Instruction{
		bpf.LoadAbsolute{Off: 0, Size: 1},
		bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: 0x0f},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 5, SkipFalse: 7}, // pc 10: drop
		bpf.LoadAbsolute{Off: 9, Size: 1},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 17, SkipFalse: 5},                                  // pc 10
		bpf.LoadAbsolute{Off: 12, Size: 4},                                                      // source address
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: binary.BigEndian.Uint32(peer.To4()), SkipFalse: 3}, // pc 10
		bpf.LoadAbsolute{Off: 20, Size: 2},                                                      // UDP sport
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: uint32(srvPort), SkipFalse: 1},                     // pc 10
		bpf.RetConstant{Val: 0xffff},
		bpf.RetConstant{Val: 0},
	}
}

// SprayClient is the client PacketIO: one raw UDP socket, sport+dport rotating every -spray-hop..1.5x
// packets. An old sport stays eligible for downlink datagrams hopGrace (replies already in flight).
type SprayClient struct {
	raw     *rawConn
	peer    net.IP
	local   net.IP
	dst     *net.IPAddr
	srvPort uint16 // the server's fixed downlink source port (the range's low end)
	mu      sync.Mutex
	rot     *sprayRot
	live    [1 << 16]atomic.Int64 // per sport: unix ns of its last packet, either way
	one     [1]rxItem             // Recv goroutine only

	// Bursts (5.0.0): each tuple is a short-lived kernel UDP socket, so its share of a burst leaves in one UDP_SEGMENT
	// write instead of one hand-made packet per datagram (bench 2026-12-23, sender only: 522 -> 1792 MB/s per core).
	// Replies still arrive on the raw socket. All under mu.
	gso    gsoTx
	flow   int // the tuple's socket, -1 = none
	fport  uint16
	closed bool
	// noBurst: with -src-ip only bind() picks a source address before the port is known, and that takes 10+ ms per socket;
	// and a peer on this machine gets the burst unsplit on its raw socket.
	// shortcut: two VMs on one host whose virtio cards pass UDP bursts through unsplit have the same problem, WAT_GSO=0 there
	noBurst bool
}

// NewSprayClient opens the client carrier. peer is "host", "host:port" or "host:lo-hi" (default port
// 41000, spanning 41000-41999 — it must derive the same range the server's -listen does); hop is packets
// per tuple (0 = sprayDefHop).
func NewSprayClient(peer, srcIP string, hop int) (*SprayClient, error) {
	host, portSpec, err := net.SplitHostPort(peer)
	if err != nil {
		host, portSpec = peer, "41000"
	}
	lo, hi, err := ParseSprayPorts(portSpec)
	if err != nil {
		return nil, err
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 || ips[0].To4() == nil {
		return nil, errors.New("wat: spray requires an IPv4 peer")
	}
	pip := ips[0].To4()
	local := net.IPv4zero
	if srcIP != "" {
		if ip := net.ParseIP(srcIP); ip != nil && ip.To4() != nil {
			local = ip.To4()
		} else {
			return nil, errors.New("wat: spray requires an IPv4 source ip")
		}
	} else if ip, err := localAddrFor(pip); err == nil {
		local = ip.To4()
	} else {
		return nil, err
	}
	srv := uint16(lo)
	// bound to the source address, so the IP header the kernel builds matches the one our checksum summed
	raw, err := openRaw("ip4:udp", local, sprayCliFilter(pip, srv))
	if err != nil {
		return nil, err
	}
	if hop <= 0 {
		hop = sprayDefHop
	}
	return &SprayClient{raw: raw, peer: pip, local: local, dst: &net.IPAddr{IP: pip}, srvPort: srv,
		rot: &sprayRot{dLo: uint16(lo), dHi: uint16(hi), n: hop}, flow: -1, noBurst: srcIP != "" || pip.Equal(local)}, nil
}

func (c *SprayClient) Profile() Profile { return sprayProfile }

func (c *SprayClient) Recv() ([]byte, int, net.Addr, error) {
	_, err := c.recvBatch(c.one[:])
	return c.one[0].p, 0, c.one[0].src, err
}

func (c *SprayClient) recvBatch(dst []rxItem) (int, error) { return c.raw.rx.each(dst, c.unwrap) }

// unwrap accepts the peer's datagrams for a source port of ours that is still in use.
func (c *SprayClient) unwrap(b []byte, src net.Addr) ([]byte, int, net.Addr) {
	p, sport, dport, ok := sprayUnwrap(b)
	if !ok || sport != c.srvPort || !net.IP(b[12:16]).Equal(c.peer) {
		return nil, 0, nil
	}
	last, now := &c.live[dport], time.Now().UnixNano()
	if at := last.Load(); at == 0 || now-at > int64(hopGrace) {
		return nil, 0, nil
	}
	last.Store(now)
	return p, 0, src
}

// sprayUnwrap returns the payload after the IP+UDP headers of a raw-socket read.
func sprayUnwrap(b []byte) (p []byte, sport, dport uint16, ok bool) {
	if len(b) < 28 {
		return nil, 0, 0, false
	}
	ihl := int(b[0]&0xf) * 4
	if b[9] != unix.IPPROTO_UDP || ihl+8 > len(b) {
		return nil, 0, 0, false
	}
	return b[ihl+8:], binary.BigEndian.Uint16(b[ihl:]), binary.BigEndian.Uint16(b[ihl+2:]), true
}

// Send writes one datagram on whatever tuple the rotation hands it.
func (c *SprayClient) Send(dat []byte, _ int) error { return c.SendBatch([][]byte{dat}, nil) }

func (c *SprayClient) SendBatch(ps [][]byte, _ []int) error {
	for _, p := range ps {
		if len(p) > sprayMTU {
			return errors.New("wat: spray datagram exceeds the packet size")
		}
	}
	now := time.Now().UnixNano()
	c.mu.Lock()
	defer c.mu.Unlock()
	var first error
	for len(ps) > 0 && !c.closed && !c.noBurst && !batchDisabled() && c.gso.on() {
		n, err := c.sendFlow(ps, now)
		if n == 0 {
			break // no socket or no UDP_SEGMENT: hand-made packets below
		}
		if err != nil && first == nil {
			first = err
		}
		ps = ps[n:]
	}
	if len(ps) == 0 {
		return first
	}
	fs := getFrames(len(ps))
	for i, p := range ps {
		sport, dport, _ := c.rot.next()
		c.live[sport].Store(now)
		fs.set(i, sprayPacket(fs.buf(i), c.local, c.peer, sport, dport, p))
	}
	err := c.raw.tx.write(fs.ps, c.dst)
	fs.put()
	if first == nil {
		first = err
	}
	return first
}

// sendFlow sends as much of ps as the current tuple still takes, as one write, and returns how much that was. 0 = the
// caller has to send ps itself.
func (c *SprayClient) sendFlow(ps [][]byte, now int64) (int, error) {
	if c.flow < 0 || c.rot.left <= 0 {
		c.closeFlow()
		if err := c.openFlow(); err != nil {
			return 0, err
		}
	}
	n, _ := gsoRun(ps[:min(len(ps), c.rot.left)])
	c.live[c.fport].Store(now) // before the write: on a short path the reply can be back first
	send := func() (err error) {
		if n == 1 {
			_, err = unix.Write(c.flow, ps[0])
			return err
		}
		buf, oob := c.gso.pack(ps[:n], nil)
		_, err = unix.SendmsgN(c.flow, buf, oob, nil, 0)
		return err
	}
	err := send()
	if errors.Is(err, unix.ECONNREFUSED) { // an ICMP error for an earlier datagram, reported here: send again
		err = send()
	}
	if err != nil && n > 1 && c.gso.refused(err) {
		c.closeFlow()
		return 0, err
	}
	c.rot.left -= n
	c.rot.cur += n
	return n, err
}

// openFlow starts a fresh tuple: connect() picks a free source port in microseconds, bind() waits for an RCU grace period.
func (c *SprayClient) openFlow() error {
	c.rot.left = 0
	_, dport, _ := c.rot.next()
	c.rot.left, c.rot.cur = c.rot.left+1, 0 // next counted a packet that sendFlow counts itself
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return err
	}
	unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 0) // replies are read from the raw socket
	if err = unix.Connect(fd, &unix.SockaddrInet4{Port: int(dport), Addr: [4]byte(c.peer)}); err == nil {
		var sa unix.Sockaddr
		if sa, err = unix.Getsockname(fd); err == nil {
			c.fport = uint16(sa.(*unix.SockaddrInet4).Port)
			c.flow = fd
			return nil
		}
	}
	unix.Close(fd)
	return err
}

func (c *SprayClient) closeFlow() {
	if c.flow >= 0 {
		unix.Close(c.flow)
		c.flow = -1
	}
}

func (c *SprayClient) CopiesOnSend() bool { return true }
func (c *SprayClient) SetPeer(net.Addr)   {}
func (c *SprayClient) Close() error {
	c.mu.Lock()
	c.closed = true
	c.closeFlow()
	c.mu.Unlock()
	return c.raw.c.Close()
}

// SprayServer is the server RawIO: one raw socket, BPF-filtered to the dport range, payload delivered after the headers.
// Replies go to the address SendTo names, which the session keeps at its newest authenticated source port. (A table of
// the newest source per client IP overrode it until 5.0.0: it grew with every spoofed source, and two sessions from one
// IP received each other's packets.)
type SprayServer struct {
	raw      *rawConn
	dLo, dHi uint16
	addrs    addrCache // Recv goroutine only
	one      [1]rxItem // Recv goroutine only
	locals   localAddrs

	down   *net.UDPConn // owns the downlink source port (dLo) and sends bursts from it; nil = hand-made packets only
	downMu sync.Mutex
	gso    gsoTx
}

// localAddrs remembers which address of ours each client talks to: the checksum of a reply covers it.
type localAddrs struct {
	mu   sync.Mutex
	m    map[[4]byte][4]byte
	last [2][4]byte // the newest pair noted, so a steady client costs no lock (receiving goroutine only)
}

func (l *localAddrs) note(peer, local [4]byte) {
	if l.last == [2][4]byte{peer, local} {
		return
	}
	l.last = [2][4]byte{peer, local}
	l.mu.Lock()
	if l.m == nil || len(l.m) >= 4096 { // unauthenticated sources: bounded; get asks the kernel for a missing one
		l.m = map[[4]byte][4]byte{}
	}
	l.m[peer] = local
	l.mu.Unlock()
}

func (l *localAddrs) get(peer net.IP) net.IP {
	k := [4]byte(peer)
	l.mu.Lock()
	a, ok := l.m[k]
	l.mu.Unlock()
	if !ok {
		ip, err := localAddrFor(peer)
		if err != nil || ip.To4() == nil {
			return net.IPv4zero
		}
		a = [4]byte(ip.To4())
	}
	return a[:]
}

// NewSprayServer opens the server carrier on a dport range spec: "41000-41999", or a base port
// ("41000" spans 41000-41999). The range's low end doubles as the downlink source port.
func NewSprayServer(spec string) (*SprayServer, error) {
	if _, portSpec, err := net.SplitHostPort(spec); err == nil {
		spec = portSpec
	}
	lo, hi, err := ParseSprayPorts(spec)
	if err != nil {
		return nil, err
	}
	raw, err := openRaw("ip4:udp", nil, spraySrvFilter(uint16(lo), uint16(hi)))
	if err != nil {
		return nil, err
	}
	s := &SprayServer{raw: raw, dLo: uint16(lo), dHi: uint16(hi)}
	if gsoWanted && !batchDisabled() {
		if c, err := net.ListenUDP("udp4", &net.UDPAddr{Port: lo}); err == nil { // taken by another program: raw packets
			c.SetWriteBuffer(8 << 20)
			if attachFilter(c, []bpf.Instruction{bpf.RetConstant{Val: 0}}) != nil { // the raw socket receives
				c.Close()
			} else {
				s.down = c
			}
		}
	}
	return s, nil
}

func (s *SprayServer) Profile() Profile { return sprayProfile }

func (s *SprayServer) Recv() ([]byte, int, net.Addr, error) {
	_, err := s.raw.rx.each(s.one[:], s.unwrap)
	return s.one[0].p, 0, s.one[0].src, err
}

func (s *SprayServer) unwrap(b []byte, _ net.Addr) ([]byte, int, net.Addr) {
	p, sport, dport, ok := sprayUnwrap(b)
	if !ok || dport < s.dLo || dport > s.dHi {
		return nil, 0, nil
	}
	src := [4]byte(b[12:16])
	s.locals.note(src, [4]byte(b[16:20]))
	return p, 0, s.addrs.get(netip.AddrPortFrom(netip.AddrFrom4(src), sport), false)
}

func (s *SprayServer) SendTo(dat []byte, _ int, dst net.Addr) error {
	return s.SendBatchTo([][]byte{dat}, nil, dst)
}

// SendBatchTo writes the burst to dst from the range's fixed low port.
func (s *SprayServer) SendBatchTo(ps [][]byte, _ []int, dst net.Addr) error {
	ua, ok := dst.(*net.UDPAddr)
	if !ok || ua.IP.To4() == nil {
		return errors.New("wat: spray peer address is not an IPv4 UDP addr")
	}
	for _, p := range ps {
		if len(p) > sprayMTU {
			return errors.New("wat: spray datagram exceeds the packet size")
		}
	}
	peer := ua.IP.To4()
	local := s.locals.get(peer)
	var first error
	for s.down != nil && len(ps) > 1 && s.gso.on() && !local.Equal(peer) { // see SprayClient.noBurst
		n, _ := gsoRun(ps)
		if n < 2 {
			break
		}
		s.downMu.Lock()
		sent, err := s.gso.write(s.down, ps[:n], netip.AddrPortFrom(netip.AddrFrom4([4]byte(peer)), uint16(ua.Port)), local)
		s.downMu.Unlock()
		if !sent {
			break
		}
		if err != nil && first == nil {
			first = err
		}
		ps = ps[n:]
	}
	if len(ps) == 0 {
		return first
	}
	fs := getFrames(len(ps))
	for i, p := range ps {
		fs.set(i, sprayPacket(fs.buf(i), local, peer, s.dLo, uint16(ua.Port), p))
	}
	err := s.raw.tx.write(fs.ps, dst)
	fs.put()
	if first == nil {
		first = err
	}
	return first
}

func (s *SprayServer) CopiesOnSend() bool { return true }
func (s *SprayServer) Close() error {
	if s.down != nil {
		s.down.Close()
	}
	return s.raw.c.Close()
}
