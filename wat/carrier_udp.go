package wat

import (
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// The udp carrier: one UDP datagram = one session packet. No crypto, framing or retransmit here; the session
// already encrypts, authenticates and repairs loss. Pair it with Config.MaxPayload up to 1400.

const udpSockBuf = 4 << 20 // absorb bursts: a kernel-dropped datagram is loss the session must repair

// udpProfile: a UDP datagram can carry 1400 B without fragmenting on a 1500 MTU path, and an 8 MB/s start (the pacer
// still backs off on delay) avoids spending a third of a short transfer ramping up from 1.5 MB/s (bench link, 2026-10-09).
var udpProfile = Profile{MTU: 1400, InitBps: 8e6}

// UDPClient is the client PacketIO over a connected UDP socket. The lane is ignored.
type UDPClient struct {
	c       *net.UDPConn
	rbuf    []byte
	bx      *udpBatch // recvmmsg / sendmmsg (Linux), nil elsewhere
	dns     bool      // DNS-shaped datagrams (dnsshape.go)
	dnsEdns bool      // 3.3.8 opt-in: structurally complete DNS (EDNS0 OPT on the queries)
	hop     *udpHop   // Wraith (3.3.9): source-port rotation, nil = one socket
	laddr   *net.UDPAddr
}

// udpHop is Wraith: the client sends from a fresh UDP socket (a new source port) every N..1.5N packets, so no 5-tuple
// carries more than ~1.5N packets uplink, and sooner once answers arrive on it (hopGot). Built for an Iran -> Kharej
// path that cuts each flow after ~30 packets, both directions counted, and only towards Kharej (field 2026-11-14:
// rotating only the source port passed 99.7 %). The server is a plain udp server: it already keys
// sessions by session id and replies to the newest authenticated source (Session.SetPeer), so no wire or server
// change and any udp server works. An old socket stays open hopGrace to catch replies already in flight.
// Each source port can take its own path, so delay spreads and packets reorder with no queue of ours: Profile.Spread
// makes the session judge delay by the fastest sample and loss by age; a 3.3.9 server sets the same on its side once
// it sees the port keep changing (Session.noteSrcPort), an older server keeps cutting its downlink rate on the spread.
type hopRxItem struct {
	buf *[4096]byte
	n   int
}

type hopRetire struct {
	c  *net.UDPConn
	at time.Time
}

type udpHop struct {
	n      int
	peer   *net.UDPAddr
	laddr  *net.UDPAddr
	mu     sync.Mutex // guards c, left, born, got
	c      *net.UDPConn
	left   int
	born   time.Time
	got    *atomic.Int32 // what c has received; every socket has its own counter
	rx     chan hopRxItem
	retire chan hopRetire
	done   chan struct{}
	once   sync.Once
	prev   *[4096]byte
	pool   sync.Pool
	tx     hopTx
}

const hopGrace = 500 * time.Millisecond // > the path RTT (~40-100 ms): replies to the old port still land

// hopAge (5.0.0): a port is also replaced once it is this old. The server answers the newest port and the filter counts its
// packets too: a client that had little to send stayed on a cut port, and the server could not reach it any more.
const hopAge = 250 * time.Millisecond

// hopGot (5.0.0): a port is also replaced once this many packets came back to it. The filter counts both directions and
// sees a burst before we do: on the live pair 101 packets of a download had passed it when the 16th reached us, and every
// ack that port still sent was cut, so the server sent 22.7 % of its packets again while 0.7 % were lost (2026-12-24).
// Fewer than ackEvery, so that the first ack of a burst already leaves on a new port. A port receives nothing before its
// first packet made the round trip, so this costs about one more port per round trip at most.
const hopGot = 4

// SetHop turns Wraith on: rotate the source socket every n..1.5n packets (n >= 2; 0 = off). Call before the first Send.
func (u *UDPClient) SetHop(n int) error {
	if n <= 0 {
		return nil
	}
	n = max(n, 2)
	ra, _ := u.c.RemoteAddr().(*net.UDPAddr)
	// Bind only for -src-ip. A dialed socket always reports a concrete local address, and binding every hop socket to it
	// cost 10 ms per hop (bind to an address waits for an RCU grace period on current kernels, connect alone takes
	// 5 us): the session's pump slept there, and upload stood at 2 MB/s on a gigabit link (5.0.0).
	// shortcut: with -src-ip every hop still pays that bind, use IP_PKTINFO on an unbound socket if it matters
	var la *net.UDPAddr
	if u.laddr != nil && u.laddr.IP != nil && !u.laddr.IP.IsUnspecified() {
		la = &net.UDPAddr{IP: u.laddr.IP} // never the port
	}
	h := &udpHop{
		n: n, peer: ra, laddr: la,
		rx:     make(chan hopRxItem, 256),
		retire: make(chan hopRetire, 128),
		done:   make(chan struct{}),
	}
	h.pool.New = func() any { return new([4096]byte) } // > udpProfile MTU plus DNS framing; pointer avoids interface boxing
	// recvmmsg state is per socket; a hop socket lives for a few packets. Each one sends its share of a burst in one
	// UDP_SEGMENT write (5.0.0): 12 packets, 12 system calls before.
	u.bx = nil
	h.got = new(atomic.Int32)
	h.c = u.c // left 0: the first Send moves to a fresh plain socket (u.c carries UDP_GRO, which h.read does not split) and retires this one
	u.hop = h
	go h.reapLoop()
	return nil
}

func (h *udpHop) quota() int { return h.n + rand.IntN(h.n/2+1) }

// reapLoop closes retired hop sockets after hopGrace using a single timer instead of spawning a
// time.AfterFunc goroutine every 12 packets (4.6.6).
func (h *udpHop) reapLoop() {
	var pending []hopRetire
	var timer *time.Timer
	var timerC <-chan time.Time
	defer func() {
		if timer != nil {
			timer.Stop()
		}
		for _, r := range pending {
			_ = r.c.Close()
		}
		for {
			select {
			case r := <-h.retire:
				_ = r.c.Close()
			default:
				return
			}
		}
	}()
	arm := func() {
		if len(pending) == 0 {
			timerC = nil
			return
		}
		d := time.Until(pending[0].at)
		if d < 0 {
			d = 0
		}
		if timer == nil {
			timer = time.NewTimer(d)
		} else {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(d)
		}
		timerC = timer.C
	}
	for {
		select {
		case <-h.done:
			return
		case r := <-h.retire:
			pending = append(pending, r)
			if len(pending) == 1 {
				arm()
			}
		case <-timerC:
			now := time.Now()
			cut := 0
			for cut < len(pending) && !pending[cut].at.After(now) {
				_ = pending[cut].c.Close()
				pending[cut].c = nil
				cut++
			}
			if cut > 0 {
				n := copy(pending, pending[cut:])
				clear(pending[n:])
				pending = pending[:n]
			}
			arm()
		}
	}
}

// read feeds one socket's datagrams to rx until the socket closes, and counts them in got.
func (h *udpHop) read(c *net.UDPConn, got *atomic.Int32) {
	for {
		bp := h.pool.Get().(*[4096]byte)
		n, err := c.Read(bp[:])
		if err != nil {
			h.pool.Put(bp)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(time.Millisecond) // ICMP port unreachable and similar: keep reading, but never spin on it
			continue
		}
		got.Add(1)
		select {
		case h.rx <- hopRxItem{buf: bp, n: n}:
		case <-h.done:
			h.pool.Put(bp)
			return
		}
	}
}

// take returns the socket for up to want packets, rotating to a fresh one when the current one used its quota.
func (h *udpHop) take(want int) (*net.UDPConn, int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if now := time.Now(); h.left <= 0 || h.got.Load() >= hopGot || now.Sub(h.born) > hopAge {
		c, err := net.DialUDP("udp", h.laddr, h.peer)
		if err != nil {
			return h.c, 1, err // fd exhaustion and the like: keep sending on the old socket rather than drop
		}
		_ = c.SetReadBuffer(udpSockBuf) // the server answers in bursts, the default buffer holds a part of one (5.0.1)
		old := h.c
		h.c, h.left, h.born, h.got = c, h.quota(), now, new(atomic.Int32)
		go h.read(c, h.got)
		select {
		case h.retire <- hopRetire{c: old, at: now.Add(hopGrace)}:
		default:
			_ = old.Close()
		}
	}
	take := min(want, h.left)
	h.left -= take
	return h.c, take, nil
}

func (h *udpHop) write(p []byte) error {
	c, _, _ := h.take(1)
	_, err := c.Write(p)
	return err
}

func (h *udpHop) writeBatch(ps [][]byte) error {
	var first error
	for len(ps) > 0 {
		c, n, _ := h.take(len(ps))
		if err := h.tx.write(c, ps[:n]); err != nil && first == nil {
			first = err
		}
		ps = ps[n:]
	}
	return first
}

func (h *udpHop) recv() ([]byte, error) {
	if h.prev != nil {
		h.pool.Put(h.prev)
		h.prev = nil
	}
	select {
	case item := <-h.rx:
		h.prev = item.buf
		return item.buf[:item.n], nil
	case <-h.done:
		return nil, net.ErrClosed
	}
}

func (h *udpHop) close() error {
	h.once.Do(func() { close(h.done) })
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.c.Close()
}

// SetDNS turns the DNS framing on or off; call it before the first Send. Both ends must agree.
func (u *UDPClient) SetDNS(on bool) { u.dns = on }

// SetDNSEdns turns the 3.3.8 EDNS0 framing on or off; call it before the first Send. Both ends must agree; a
// legacy server cannot parse the OPT (dnsParse skips it only on ends that know the upgrade).
func (u *UDPClient) SetDNSEdns(on bool) { u.dnsEdns = on }

// NewUDPClient dials host:port. Dialing UDP sends nothing, so it succeeds before the server is reachable.
func NewUDPClient(peer string) (*UDPClient, error) {
	return NewUDPClientAddr(peer, nil)
}

// NewUDPClientAddr dials host:port binding to an optional local source UDP address.
func NewUDPClientAddr(peer string, laddr *net.UDPAddr) (*UDPClient, error) {
	ra, err := net.ResolveUDPAddr("udp", peer)
	if err != nil {
		return nil, err
	}
	c, err := net.DialUDP("udp", laddr, ra)
	if err != nil {
		return nil, err
	}
	c.SetReadBuffer(udpSockBuf)
	c.SetWriteBuffer(udpSockBuf)
	u := &UDPClient{c: c, laddr: laddr, bx: newUDPBatch(c)}
	if u.bx == nil {
		u.rbuf = make([]byte, 65536)
	}
	return u, nil
}

func (u *UDPClient) Send(p []byte, path int) error {
	if u.dns {
		fs, done := dnsFramesOpt([][]byte{p}, false, nil, u.dnsEdns)
		defer done()
		p = fs[0]
	}
	if u.hop != nil {
		return u.hop.write(p)
	}
	_, err := u.c.Write(p)
	return err
}

// recvBatch hands the session every datagram one recvmmsg brought, so it decrypts and applies them under one lock.
func (u *UDPClient) recvBatch(dst []rxItem) (int, error) {
	if u.bx == nil || u.hop != nil {
		p, _, src, err := u.Recv()
		if err != nil {
			return 0, err
		}
		dst[0] = rxItem{p: p, src: src}
		return 1, nil
	}
	return u.bx.recvBatch(dst, u.unwrap)
}

func (u *UDPClient) unwrap(b []byte, src net.Addr) ([]byte, int, net.Addr) {
	if u.dns {
		b = dnsStrip(b)
	}
	return b, 0, src
}

func (u *UDPClient) Recv() ([]byte, int, net.Addr, error) {
	for {
		var p []byte
		if u.hop != nil {
			var err error
			if p, err = u.hop.recv(); err != nil {
				return nil, 0, nil, err
			}
		} else if u.bx != nil {
			var err error
			if p, _, err = u.bx.recv(); err != nil {
				return nil, 0, nil, err
			}
		} else {
			n, err := u.c.Read(u.rbuf)
			if err != nil {
				return nil, 0, nil, err
			}
			p = u.rbuf[:n]
		}
		if u.dns {
			if p = dnsStrip(p); p == nil {
				continue
			}
		}
		return p, 0, u.c.RemoteAddr(), nil
	}
}

func (u *UDPClient) CopiesOnSend() bool { return true }

// SendBatch sends a burst in one system call where the platform has sendmmsg, else one write each.
func (u *UDPClient) SendBatch(ps [][]byte, lanes []int) error {
	if u.dns {
		fs, done := dnsFramesOpt(ps, false, nil, u.dnsEdns)
		defer done()
		ps = fs
	}
	if u.bx != nil {
		return u.bx.send(ps, nil)
	}
	if u.hop != nil {
		return u.hop.writeBatch(ps)
	}
	var first error
	for _, p := range ps {
		if _, err := u.c.Write(p); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func (u *UDPClient) SetPeer(net.Addr) {}
func (u *UDPClient) Profile() Profile {
	p := udpProfile
	p.Spread = u.hop != nil // each source port may take its own path through the filter's network
	return p
}
func (u *UDPClient) Close() error {
	if u.hop != nil {
		return u.hop.close()
	}
	return u.c.Close()
}

// PathLocalPort reports the local UDP port the socket sends from and receives on (Bifrost frEndpoint, 3.3.9):
// the client announces a ":down" leg's port so the server knows where to push downlink — the leg's socket never
// sends, so the server cannot learn the address from traffic. 0 when the socket has no port yet.
func (u *UDPClient) PathLocalPort() int {
	c := u.c
	if u.hop != nil {
		u.hop.mu.Lock()
		c = u.hop.c
		u.hop.mu.Unlock()
	}
	if la, ok := c.LocalAddr().(*net.UDPAddr); ok {
		return la.Port
	}
	return 0
}

// UDPServer is the server RawIO: every client shares one listening socket.
type UDPServer struct {
	c    *net.UDPConn
	rbuf []byte
	bx   *udpBatch
	dns  atomic.Bool // DNS-shaped datagrams (dnsshape.go); atomic because the reverse server's punch goroutine reads it

	dnsEdns bool // 3.3.8 opt-in: structurally complete DNS (EDNS0 OPT echoed, TXT answer RDATA)
	dnsQmu  sync.Mutex
	dnsQ    map[netip.AddrPort]*dnsQueryEcho // last query per client address: the echo source for the 3.3.8 replies

	addrs addrCache // Recv goroutine only

	watch atomic.Pointer[net.UDPAddr] // reverse server: the punched client, whose datagrams (by IP) set rxAt
	rxAt  atomic.Int64                // unix ns of the last datagram from watch
}

// addrCache turns the source of a received datagram into a net.Addr without allocating one per datagram (was 94% of
// the UDP server's allocations, 4.6.5). Owned by the receiving goroutine.
type addrCache struct {
	last netip.AddrPort
	addr net.Addr
	m    map[netip.AddrPort]net.Addr
}

func (c *addrCache) get(ap netip.AddrPort, rawIP bool) net.Addr {
	if c.addr != nil && ap == c.last {
		return c.addr
	}
	a := c.m[ap]
	if a == nil {
		if rawIP {
			a = &net.IPAddr{IP: ap.Addr().AsSlice(), Zone: ap.Addr().Zone()}
		} else {
			a = net.UDPAddrFromAddrPort(ap)
		}
		if c.m == nil || len(c.m) >= 256 {
			c.m = make(map[netip.AddrPort]net.Addr, 16)
		}
		c.m[ap] = a
	}
	c.last, c.addr = ap, a
	return a
}

// SetDNS turns the DNS framing on or off; call it before the first Recv. Both ends must agree.
func (u *UDPServer) SetDNS(on bool) { u.dns.Store(on) }

// SetDNSEdns turns the 3.3.8 EDNS0 framing on or off; call it before the first Recv. A legacy query still gets
// the legacy reply, so the server can enable this while clients upgrade.
func (u *UDPServer) SetDNSEdns(on bool) { u.dnsEdns = on }

// dnsQRemember/lookup keep the last query per client address for the 3.3.8 reply echo (bounded; a full map is
// simply dropped - the next query from any client repopulates it).
func (u *UDPServer) dnsQRemember(ua *net.UDPAddr, q *dnsQueryEcho) {
	ap := ua.AddrPort()
	u.dnsQmu.Lock()
	if u.dnsQ == nil {
		u.dnsQ = make(map[netip.AddrPort]*dnsQueryEcho)
	}
	if len(u.dnsQ) >= dnsQMax {
		u.dnsQ = make(map[netip.AddrPort]*dnsQueryEcho)
	}
	u.dnsQ[ap] = q
	u.dnsQmu.Unlock()
}

func (u *UDPServer) dnsQLookup(ua *net.UDPAddr) *dnsQueryEcho {
	ap := ua.AddrPort()
	u.dnsQmu.Lock()
	q := u.dnsQ[ap]
	u.dnsQmu.Unlock()
	return q
}

// NewUDPServer listens on addr (":4443", "0.0.0.0:4443").
func NewUDPServer(addr string) (*UDPServer, error) {
	la, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	c, err := net.ListenUDP("udp", la)
	if err != nil {
		return nil, err
	}
	c.SetReadBuffer(udpSockBuf)
	c.SetWriteBuffer(udpSockBuf)
	u := &UDPServer{c: c, bx: newUDPBatch(c)}
	if u.bx == nil {
		u.rbuf = make([]byte, 65536)
	}
	return u, nil
}

func (u *UDPServer) CopiesOnSend() bool { return true }

func (u *UDPServer) Profile() Profile { return udpProfile }

// Addr is the bound address (useful with port 0).
func (u *UDPServer) Addr() net.Addr { return u.c.LocalAddr() }

func (u *UDPServer) Recv() ([]byte, int, net.Addr, error) {
	for {
		var p []byte
		var src net.Addr
		if u.bx != nil {
			var err error
			if p, src, err = u.bx.recv(); err != nil {
				return nil, 0, nil, err
			}
		} else {
			n, a, err := u.c.ReadFromUDPAddrPort(u.rbuf)
			if err != nil {
				return nil, 0, nil, err
			}
			p, src = u.rbuf[:n], u.addrs.get(a, false)
		}
		if u.dns.Load() {
			var q *dnsQueryEcho
			if p, q = dnsParse(p); p == nil {
				continue
			}
			if u.dnsEdns && q != nil {
				if ua, ok := src.(*net.UDPAddr); ok {
					u.dnsQRemember(ua, q) // echo source for the 3.3.8 reply
				}
			}
		}
		if w := u.watch.Load(); w != nil {
			if ua, ok := src.(*net.UDPAddr); ok && ua.IP.Equal(w.IP) { // IP only: a NAT may move the port
				u.rxAt.Store(time.Now().UnixNano())
			}
		}
		return p, 0, src, nil
	}
}

func (u *UDPServer) SendTo(p []byte, lane int, dst net.Addr) error {
	ua, ok := dst.(*net.UDPAddr)
	if !ok {
		return net.ErrClosed
	}
	if u.dns.Load() {
		var q *dnsQueryEcho
		if u.dnsEdns {
			q = u.dnsQLookup(ua) // nil (or a legacy query): the legacy reply, so mixed versions interoperate
		}
		fs, done := dnsFramesOpt([][]byte{p}, true, q, u.dnsEdns)
		defer done()
		p = fs[0]
	}
	_, err := u.c.WriteToUDPAddrPort(p, ua.AddrPort())
	return err
}

// SendBatchTo sends a burst to one client in one system call where the platform has sendmmsg.
func (u *UDPServer) SendBatchTo(ps [][]byte, lanes []int, dst net.Addr) error {
	ua, ok := dst.(*net.UDPAddr)
	if !ok {
		return net.ErrClosed
	}
	if u.dns.Load() {
		var q *dnsQueryEcho
		if u.dnsEdns {
			q = u.dnsQLookup(ua)
		}
		fs, done := dnsFramesOpt(ps, true, q, u.dnsEdns)
		defer done()
		ps = fs
	}
	if u.bx != nil {
		return u.bx.send(ps, ua)
	}
	ap := ua.AddrPort()
	var first error
	for _, p := range ps {
		if _, err := u.c.WriteToUDPAddrPort(p, ap); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func (u *UDPServer) Close() error { return u.c.Close() }
