//go:build linux

package wat

import (
	"errors"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
)

// ShapedRawIO is the RawIO of an F19 raw-tier shaped carrier (3.3.0): sit, 6to4, xfrm-ipsec, etherip or l2tpv3. One
// raw socket per IP protocol (root, CAP_NET_RAW, Linux only), each datagram gets the shape's fixed keyed outer header
// (rawshape.go) and the sealed session datagram after it. Both ends must run 3.3.0 and use the same carrier name; the
// shapes are wattun-internal, not real 6in4/IPsec/EtherIP/L2TPv3.
type ShapedRawIO struct {
	c      *net.IPConn
	shape  rawShape
	server bool
	k      rawShapeKey
	dst    net.Addr
	rbuf   []byte
	seq    atomic.Uint32 // ESP sequence counter (the other shapes ignore it)
	rx     *mmsgRx
	tx     *mmsgTx
	one    [1]rxItem // Recv goroutine only
}

var shapedRawBufs = sync.Pool{New: func() any { b := make([]byte, 0, 2048); return &b }}

// NewShapedRaw opens one raw-tier shaped carrier. peerIP is the fixed peer of a client (a bare IP, like icmp/gre); a
// server answers the source address a session authenticated from. srcIP optionally pins the local address.
func NewShapedRaw(name string, server bool, peerIP, srcIP string, key []byte) (*ShapedRawIO, error) {
	s, ok := rawShapeByName(name)
	if !ok {
		return nil, errors.New("wat: unknown raw shape " + name)
	}
	bindIP := net.IPv4zero
	if srcIP != "" {
		ip := net.ParseIP(srcIP)
		if ip == nil || ip.To4() == nil {
			return nil, errors.New("wat: raw shape requires an IPv4 source ip")
		}
		bindIP = ip.To4()
	}
	var dstIP net.IP
	if !server {
		ip := net.ParseIP(peerIP)
		if ip == nil || ip.To4() == nil {
			return nil, errors.New("wat: raw shape requires an IPv4 peer ip")
		}
		dstIP = ip.To4()
	}
	proto := rawShapeSpecs[s].proto
	c, err := net.ListenIP("ip4:"+strconv.Itoa(proto), &net.IPAddr{IP: bindIP})
	if err != nil {
		return nil, err
	}
	r := &ShapedRawIO{c: c, shape: s, server: server, rbuf: make([]byte, 2048), k: newRawShapeKey(s, key)}
	if !server {
		r.dst = &net.IPAddr{IP: dstIP}
	}
	c.SetReadBuffer(8 << 20)
	c.SetWriteBuffer(8 << 20)
	// M15: drop every packet of this protocol that is not addressed to this receiver in the kernel, before the Go loop.
	// H9: the strip repeats the direction check, so filter and userspace agree.
	if err := attachFilter(c, rawShapeFilter(s, r.k, server)); err != nil {
		c.Close()
		return nil, err
	}
	if !batchDisabled() {
		r.rx, r.tx = newMmsgRx(c, true, nil), newMmsgTx(c, true)
	}
	return r, nil
}

// Profile: like the other raw-IP carriers, 1400 B on the wire minus this shape's header (M1/M15: NewSession also
// clamps an explicit -mtu to this ceiling).
func (r *ShapedRawIO) Profile() Profile {
	return Profile{MTU: rawShapeMTU(r.shape), InitBps: 8e6}
}

func (r *ShapedRawIO) frame(b, p []byte) []byte {
	return rawShapeFrame(r.shape, r.k, r.server, r.seq.Add(1), b, p)
}

func (r *ShapedRawIO) Send(p []byte, lane int) error {
	if r.dst == nil {
		return errors.New("wat: no peer")
	}
	return r.SendTo(p, lane, r.dst)
}

func (r *ShapedRawIO) SendTo(p []byte, _ int, dst net.Addr) error {
	bp := shapedRawBufs.Get().(*[]byte)
	defer shapedRawBufs.Put(bp)
	*bp = r.frame((*bp)[:0], p)
	_, err := r.c.WriteTo(*bp, dst)
	return err
}

func (r *ShapedRawIO) SendBatch(ps [][]byte, lanes []int) error {
	if r.dst == nil {
		return errors.New("wat: no peer")
	}
	return r.SendBatchTo(ps, lanes, r.dst)
}

func (r *ShapedRawIO) SendBatchTo(ps [][]byte, lanes []int, dst net.Addr) error {
	if r.tx == nil {
		var first error
		for k, p := range ps {
			if err := r.SendTo(p, lanes[k], dst); err != nil && first == nil {
				first = err
			}
		}
		return first
	}
	fs := getFrames(len(ps))
	for k, p := range ps {
		fs.set(k, r.frame(fs.buf(k), p))
	}
	err := r.tx.write(fs.ps, dst)
	fs.put()
	return err
}

func (r *ShapedRawIO) Recv() ([]byte, int, net.Addr, error) {
	if r.rx != nil {
		_, err := r.recvBatch(r.one[:])
		return r.one[0].p, 0, r.one[0].src, err
	}
	for {
		n, src, err := r.c.ReadFrom(r.rbuf) // strips the outer IP header
		if err != nil {
			return nil, 0, nil, err
		}
		if n == len(r.rbuf) { // cut to the buffer: junk (mmsgRx.next)
			noteTrunc()
			continue
		}
		if p := r.strip(r.rbuf[:n]); p != nil {
			return p, 0, src, nil
		}
	}
}

// recvBatch hands the session every datagram one recvmmsg brought (ICMPIO.recvBatch).
func (r *ShapedRawIO) recvBatch(dst []rxItem) (int, error) {
	if r.rx == nil {
		p, _, src, err := r.Recv()
		if err != nil {
			return 0, err
		}
		dst[0] = rxItem{p: p, src: src}
		return 1, nil
	}
	return r.rx.each(dst, r.unwrap)
}

func (r *ShapedRawIO) unwrap(b []byte, src net.Addr) ([]byte, int, net.Addr) {
	return r.strip(ipPayload(b)), 0, src
}

func (r *ShapedRawIO) strip(b []byte) []byte { return rawShapeStrip(r.shape, r.k, r.server, b) }

func (r *ShapedRawIO) CopiesOnSend() bool { return true }
func (r *ShapedRawIO) SetPeer(net.Addr)   {}
func (r *ShapedRawIO) Close() error       { return r.c.Close() }
