package wat

// The carrier side of the F19 phase-2 UDP shapes (udpshape.go): thin wrappers around UDPClient/UDPServer that add the
// shape header to every datagram before handing it to the udp carrier and strip/validate it on the way in. Both ends
// must run 3.3.0 with the same carrier name and PSK; these are wattun-internal shapes, not real implementations of the
// protocols they imitate.

import (
	"net"
	"net/netip"
	"sync"
)

var shapedUDPBufs = sync.Pool{New: func() any { b := make([]byte, 0, 2048); return &b }}

// ShapedUDPClient is the client PacketIO of one phase-2 UDP-shaped carrier.
type ShapedUDPClient struct {
	u     *UDPClient
	sh    *udpShaper
	isNTP bool
}

// NewShapedUDPClient dials host:port (usually the shape's conventional port) as the given shaped carrier.
func NewShapedUDPClient(name, peer string, key []byte) (*ShapedUDPClient, error) {
	return NewShapedUDPClientAddr(name, peer, nil, key)
}

// NewShapedUDPClientAddr is NewShapedUDPClient with an optional local source address.
func NewShapedUDPClientAddr(name, peer string, laddr *net.UDPAddr, key []byte) (*ShapedUDPClient, error) {
	sh, ok := newUDPShaper(name, key, false)
	if !ok {
		return nil, errShapedName(name)
	}
	u, err := NewUDPClientAddr(peer, laddr)
	if err != nil {
		return nil, err
	}
	return &ShapedUDPClient{u: u, sh: sh, isNTP: name == "ntp-direct"}, nil
}

func (c *ShapedUDPClient) Send(p []byte, lane int) error {
	bp := shapedUDPBufs.Get().(*[]byte)
	defer shapedUDPBufs.Put(bp)
	var orig [8]byte
	if c.isNTP {
		orig = c.sh.lastPeerTs()
	}
	*bp = c.sh.frame((*bp)[:0], p, orig)
	return c.u.Send(*bp, lane)
}

func (c *ShapedUDPClient) SendBatch(ps [][]byte, lanes []int) error {
	var bufArr [160]*[]byte
	var frameArr [160][]byte
	bufs := bufArr[:0]
	framed := frameArr[:0]
	if len(ps) > len(bufArr) {
		bufs = make([]*[]byte, 0, len(ps))
		framed = make([][]byte, 0, len(ps))
	}
	var orig [8]byte
	if c.isNTP {
		orig = c.sh.lastPeerTs()
	}
	for i := range ps {
		bp := shapedUDPBufs.Get().(*[]byte)
		*bp = c.sh.frame((*bp)[:0], ps[i], orig)
		bufs = append(bufs, bp)
		framed = append(framed, *bp)
	}
	err := c.u.SendBatch(framed, lanes)
	for _, bp := range bufs {
		shapedUDPBufs.Put(bp)
	}
	return err
}

func (c *ShapedUDPClient) Recv() ([]byte, int, net.Addr, error) {
	for {
		p, lane, src, err := c.u.Recv()
		if err != nil {
			return nil, 0, nil, err
		}
		if q := c.sh.strip(p); q != nil {
			if c.isNTP && len(p) >= 48 {
				var ts [8]byte
				copy(ts[:], p[40:48]) // the peer's transmit timestamp, echoed back as originate
				c.sh.notePeerTs(ts)
			}
			return q, lane, src, nil
		}
	}
}

// recvBatch is Recv for a whole burst (UDPClient.recvBatch); it returns 0 datagrams when none carried the shape.
func (c *ShapedUDPClient) recvBatch(dst []rxItem) (int, error) {
	n, err := c.u.recvBatch(dst)
	k := 0
	for _, it := range dst[:n] {
		q := c.sh.strip(it.p)
		if q == nil {
			continue
		}
		if c.isNTP && len(it.p) >= 48 {
			c.sh.notePeerTs([8]byte(it.p[40:48]))
		}
		it.p = q
		dst[k] = it
		k++
	}
	return k, err
}

func (c *ShapedUDPClient) CopiesOnSend() bool { return true }
func (c *ShapedUDPClient) SetPeer(net.Addr)   {}

func (c *ShapedUDPClient) Profile() Profile {
	return Profile{MTU: c.sh.shape.mtu(), InitBps: udpProfile.InitBps}
}

func (c *ShapedUDPClient) Close() error { return c.u.Close() }

// ShapedUDPServer is the server RawIO of one phase-2 UDP-shaped carrier: one listening socket for every client, the
// same udp carrier with the shape header added/stripped per datagram.
type ShapedUDPServer struct {
	u     *UDPServer
	sh    *udpShaper
	isNTP bool
	ntpMu sync.Mutex
	ntpTs map[netip.AddrPort][8]byte // ntp-direct: the last client transmit timestamp per address, echoed as originate
}

// NewShapedUDPServer listens on addr (usually the shape's conventional port) as the given shaped carrier.
func NewShapedUDPServer(name, addr string, key []byte) (*ShapedUDPServer, error) {
	sh, ok := newUDPShaper(name, key, true)
	if !ok {
		return nil, errShapedName(name)
	}
	u, err := NewUDPServer(addr)
	if err != nil {
		return nil, err
	}
	return &ShapedUDPServer{u: u, sh: sh, isNTP: name == "ntp-direct"}, nil
}

// ntpOriginate returns the timestamp to echo to dst (zeros until a datagram arrived from it).
func (s *ShapedUDPServer) ntpOriginate(dst net.Addr) [8]byte {
	if !s.isNTP {
		return [8]byte{}
	}
	ua, ok := dst.(*net.UDPAddr)
	if !ok {
		return [8]byte{}
	}
	ap := ua.AddrPort()
	s.ntpMu.Lock()
	ts := s.ntpTs[ap]
	s.ntpMu.Unlock()
	return ts
}

// Addr is the bound address (useful with port 0).
func (s *ShapedUDPServer) Addr() net.Addr { return s.u.Addr() }

func (s *ShapedUDPServer) Recv() ([]byte, int, net.Addr, error) {
	for {
		p, lane, src, err := s.u.Recv()
		if err != nil {
			return nil, 0, nil, err
		}
		if q := s.sh.strip(p); q != nil {
			if s.isNTP && len(p) >= 48 {
				if ua, ok := src.(*net.UDPAddr); ok {
					var ts [8]byte
					copy(ts[:], p[40:48]) // the client's transmit timestamp, echoed back as originate
					ap := ua.AddrPort()
					s.ntpMu.Lock()
					if s.ntpTs == nil || len(s.ntpTs) >= dnsQMax { // unauthenticated sources: bounded like the dns echo table
						s.ntpTs = make(map[netip.AddrPort][8]byte)
					}
					s.ntpTs[ap] = ts
					s.ntpMu.Unlock()
				}
			}
			return q, lane, src, nil
		}
	}
}

func (s *ShapedUDPServer) SendTo(p []byte, lane int, dst net.Addr) error {
	bp := shapedUDPBufs.Get().(*[]byte)
	defer shapedUDPBufs.Put(bp)
	*bp = s.sh.frame((*bp)[:0], p, s.ntpOriginate(dst))
	return s.u.SendTo(*bp, lane, dst)
}

func (s *ShapedUDPServer) SendBatchTo(ps [][]byte, lanes []int, dst net.Addr) error {
	var bufArr [160]*[]byte
	var frameArr [160][]byte
	bufs := bufArr[:0]
	framed := frameArr[:0]
	if len(ps) > len(bufArr) {
		bufs = make([]*[]byte, 0, len(ps))
		framed = make([][]byte, 0, len(ps))
	}
	orig := s.ntpOriginate(dst)
	for i := range ps {
		bp := shapedUDPBufs.Get().(*[]byte)
		*bp = s.sh.frame((*bp)[:0], ps[i], orig)
		bufs = append(bufs, bp)
		framed = append(framed, *bp)
	}
	err := s.u.SendBatchTo(framed, lanes, dst)
	for _, bp := range bufs {
		shapedUDPBufs.Put(bp)
	}
	return err
}

func (s *ShapedUDPServer) CopiesOnSend() bool { return true }

func (s *ShapedUDPServer) Profile() Profile {
	return Profile{MTU: s.sh.shape.mtu(), InitBps: udpProfile.InitBps}
}

func (s *ShapedUDPServer) Close() error { return s.u.Close() }

// errShapedName reports an unknown phase-2 shaped carrier name.
func errShapedName(name string) error { return &shapeNameError{name: name} }

type shapeNameError struct{ name string }

func (e *shapeNameError) Error() string {
	return "wat: unknown shaped udp carrier " + e.name + " (want fou-gre|gue-ipip|vxlan|geneve|dnscrypt-udp|ntp-direct|openvpn-dco|srtp-direct)"
}
