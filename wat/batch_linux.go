//go:build linux

package wat

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// recvmmsg / sendmmsg for the UDP and raw-socket carriers, on Go's netpoller (syscall.RawConn). x/net's ReadBatch
// allocated an address per datagram and locked pooled headers per call; this keeps one set of headers per socket and
// caches the source addresses, so a received or sent burst allocates nothing.

const (
	rxBatch = 32   // datagrams per recvmmsg
	rxBufSz = 2048 // fits the largest datagram of the raw-socket and UDP carriers (1400 + headers)
)

// WAT_BATCH=0 turns the multi-datagram system calls off everywhere. On by default for icmp since v1.8.0 (real path,
// 2026-10-10: one flow 15 -> 25 MB/s, CPU per MB 0.043 -> 0.026) and for every datagram carrier since 4.7.1.
func batchDisabled() bool { return os.Getenv("WAT_BATCH") == "0" }

// mmsghdr is struct mmsghdr on 64-bit Linux (amd64/arm64, the release targets).
type mmsghdr struct {
	hdr unix.Msghdr
	n   uint32
	_   [4]byte
}

// mmsgRx reads up to rxBatch datagrams per system call and hands them out one by one.
type mmsgRx struct {
	rc    syscall.RawConn
	raw   bool     // raw IP socket: sources are *net.IPAddr
	peer  net.Addr // connected socket: the only source there is
	bufs  [][]byte
	oob   [][]byte // UDP_GRO only
	hdrs  []mmsghdr
	iovs  []unix.Iovec
	names []unix.RawSockaddrInet6
	addrs addrCache
	n, i  int

	readFn func(fd uintptr) bool // built once: a closure per call would allocate
	got    int
	errno  syscall.Errno

	gro  bool     // UDP_GRO on: a message may hold several datagrams of seg bytes each (the last may be shorter)
	rest []byte   // the coalesced datagrams of the current message not handed out yet
	seg  int      // their size
	from net.Addr // and their source
}

func newMmsgRx(c syscall.Conn, raw bool, peer net.Addr) *mmsgRx {
	rc, err := c.SyscallConn()
	if err != nil {
		return nil
	}
	r := &mmsgRx{rc: rc, raw: raw, peer: peer, bufs: make([][]byte, rxBatch), hdrs: make([]mmsghdr, rxBatch),
		iovs: make([]unix.Iovec, rxBatch), names: make([]unix.RawSockaddrInet6, rxBatch)}
	all := make([]byte, rxBatch*rxBufSz)
	for i := range r.bufs {
		r.setBuf(i, all[i*rxBufSz:(i+1)*rxBufSz:(i+1)*rxBufSz])
		h := &r.hdrs[i].hdr
		h.Iov = &r.iovs[i]
		h.SetIovlen(1)
		if peer == nil {
			h.Name = (*byte)(unsafe.Pointer(&r.names[i]))
		}
		r.reset(i)
	}
	r.readFn = r.read
	return r
}

func (r *mmsgRx) setBuf(i int, b []byte) {
	r.bufs[i] = b
	r.iovs[i].Base = &b[0]
	r.iovs[i].SetLen(len(b))
}

func (r *mmsgRx) read(fd uintptr) bool {
	for i := range r.hdrs[:max(r.got, 1)] { // the kernel overwrote these lengths on the previous call
		r.reset(i)
	}
	for {
		n, _, e := unix.Syscall6(unix.SYS_RECVMMSG, fd, uintptr(unsafe.Pointer(&r.hdrs[0])), uintptr(len(r.hdrs)), unix.MSG_DONTWAIT, 0, 0)
		switch e {
		case unix.EINTR:
			continue
		case unix.EAGAIN:
			return false
		}
		r.got, r.errno = int(n), e
		if e != 0 {
			r.got = 0
		}
		return true
	}
}

func (r *mmsgRx) reset(i int) {
	h := &r.hdrs[i].hdr
	if h.Name != nil {
		h.Namelen = unix.SizeofSockaddrInet6
	}
	if r.oob != nil {
		h.SetControllen(len(r.oob[i]))
	}
}

// pending: the next call to next returns without a system call, so datagrams already handed out stay valid.
func (r *mmsgRx) pending() bool { return len(r.rest) > 0 || r.i < r.n }

// next returns the next datagram; it is valid until the next call that refills the batch.
// A datagram larger than its buffer is skipped like any junk packet: returning an error put the receive loop to sleep,
// so anybody could stall a tunnel with oversized pings (4.7.1).
func (r *mmsgRx) next() ([]byte, net.Addr, error) {
	if len(r.rest) > 0 { // GRO: the next datagram of a coalesced message
		k := min(r.seg, len(r.rest))
		p := r.rest[:k]
		r.rest = r.rest[k:]
		return p, r.from, nil
	}
	for {
		for r.i >= r.n {
			r.n, r.i = 0, 0
			if err := r.rc.Read(r.readFn); err != nil {
				return nil, nil, err
			}
			if r.errno != 0 {
				return nil, nil, os.NewSyscallError("recvmmsg", r.errno)
			}
			r.n = r.got
		}
		i := r.i
		r.i++
		h := &r.hdrs[i]
		if h.hdr.Flags&unix.MSG_TRUNC != 0 {
			noteTrunc()
			continue
		}
		p, src := r.bufs[i][:h.n], r.peer
		if src == nil {
			src = r.addrs.get(sockAddrPort(&r.names[i]), r.raw)
		}
		if r.gro {
			if seg := groSegment(r.oob[i][:h.hdr.Controllen]); seg > 0 && seg < len(p) {
				r.rest, r.seg, r.from = p[seg:], seg, src
				p = p[:seg]
			}
		}
		return p, src, nil
	}
}

// each fills dst with the datagrams unwrap accepts: it waits for the first, then takes what the same system call
// already brought, so every returned slice stays valid until the next call.
func (r *mmsgRx) each(dst []rxItem, unwrap func(b []byte, src net.Addr) (p []byte, lane int, from net.Addr)) (int, error) {
	n := 0
	for n < len(dst) && (n == 0 || r.pending()) {
		b, src, err := r.next()
		if err != nil {
			return n, err
		}
		if p, lane, from := unwrap(b, src); p != nil {
			dst[n] = rxItem{p: p, lane: lane, src: from}
			n++
		}
	}
	return n, nil
}

func sockAddrPort(sa *unix.RawSockaddrInet6) netip.AddrPort {
	if sa.Family == unix.AF_INET {
		s4 := (*unix.RawSockaddrInet4)(unsafe.Pointer(sa))
		return netip.AddrPortFrom(netip.AddrFrom4(s4.Addr), htons(s4.Port))
	}
	a := netip.AddrFrom16(sa.Addr)
	if sa.Scope_id != 0 {
		a = a.WithZone(strconv.Itoa(int(sa.Scope_id)))
	}
	return netip.AddrPortFrom(a, htons(sa.Port))
}

// groSegment reads the UDP_GRO control message (the size of each coalesced datagram); 0 = none.
func groSegment(oob []byte) int {
	cms, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return 0
	}
	for _, c := range cms {
		if c.Header.Level == unix.SOL_UDP && c.Header.Type == unix.UDP_GRO && len(c.Data) >= 4 {
			return int(binary.NativeEndian.Uint32(c.Data))
		}
	}
	return 0
}

// frames is a burst of datagrams wrapped in a carrier's own headers, assembled in recycled buffers.
type frames struct {
	ps   [][]byte
	bufs [][]byte
}

var framePool = sync.Pool{New: func() any { return new(frames) }}

func getFrames(n int) *frames {
	f := framePool.Get().(*frames)
	f.ps = f.ps[:0]
	f.grow(n)
	return f
}

func (f *frames) grow(n int) {
	for len(f.bufs) < n {
		f.bufs = append(f.bufs, make([]byte, 0, rxBufSz))
	}
	for len(f.ps) < n {
		f.ps = append(f.ps, nil)
	}
}

// buf is the empty buffer of datagram i; set stores what was built in it.
func (f *frames) buf(i int) []byte    { return f.bufs[i][:0] }
func (f *frames) set(i int, b []byte) { f.bufs[i], f.ps[i] = b, b }

// add appends one more datagram built by the caller in next().
func (f *frames) next() []byte { f.grow(len(f.ps) + 1); return f.buf(len(f.ps) - 1) }
func (f *frames) add(b []byte) { f.set(len(f.ps)-1, b) }
func (f *frames) put()         { framePool.Put(f) }

var truncOnce sync.Once

// noteTrunc keeps a -mtu misconfiguration diagnosable: the datagram was larger than the receive buffer.
func noteTrunc() {
	truncOnce.Do(func() {
		note("wat: dropped a datagram larger than the receive buffer (junk traffic, or -mtu too high on the other end)")
	})
}

// mmsgTx sends a burst with sendmmsg. Shared by every session of a server, hence the lock.
type mmsgTx struct {
	rc   syscall.RawConn
	raw  bool // raw IP socket: the destination carries no port
	v6   bool // AF_INET6 socket: IPv4 destinations go out mapped
	mu   sync.Mutex
	hdrs []mmsghdr
	iovs []unix.Iovec
	name unix.RawSockaddrInet6

	writeFn func(fd uintptr) bool
	at, cnt int
	retried bool
	err     error
}

func newMmsgTx(c syscall.Conn, raw bool) *mmsgTx {
	rc, err := c.SyscallConn()
	if err != nil {
		return nil
	}
	t := &mmsgTx{rc: rc, raw: raw}
	rc.Control(func(fd uintptr) {
		if sa, err := unix.Getsockname(int(fd)); err == nil {
			_, t.v6 = sa.(*unix.SockaddrInet6)
		}
	})
	t.writeFn = t.send
	return t
}

func (t *mmsgTx) send(fd uintptr) bool {
	for t.at < t.cnt {
		n, _, e := unix.Syscall6(unix.SYS_SENDMMSG, fd, uintptr(unsafe.Pointer(&t.hdrs[t.at])), uintptr(t.cnt-t.at), unix.MSG_DONTWAIT, 0, 0)
		switch {
		case e == unix.EINTR:
		case e == unix.EAGAIN:
			return false
		case e == unix.ECONNREFUSED && !t.retried:
			t.retried = true // the error of an earlier datagram, reported here: nothing of this burst was refused
		case e != 0 || n == 0: // drop the datagram the kernel refuses, as a single write would, and go on with the rest
			if t.err == nil {
				t.err = os.NewSyscallError("sendmmsg", e)
			}
			t.at++
		default:
			t.at += int(n)
		}
	}
	return true
}

// write sends ps to dst (nil on a connected socket) and returns the first error.
func (t *mmsgTx) write(ps [][]byte, dst net.Addr) error {
	if len(ps) == 0 {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	var name *byte
	var nlen uint32
	if dst != nil {
		if nlen = t.setName(dst); nlen == 0 {
			return errors.New("wat: bad destination address")
		}
		name = (*byte)(unsafe.Pointer(&t.name))
	}
	if len(t.hdrs) < len(ps) {
		t.hdrs, t.iovs = make([]mmsghdr, len(ps)), make([]unix.Iovec, len(ps))
		for i := range t.hdrs {
			t.hdrs[i].hdr.Iov = &t.iovs[i]
			t.hdrs[i].hdr.SetIovlen(1)
		}
	}
	for i, p := range ps {
		t.iovs[i].Base = unsafe.SliceData(p)
		t.iovs[i].SetLen(len(p))
		t.hdrs[i].hdr.Name, t.hdrs[i].hdr.Namelen = name, nlen
	}
	t.at, t.cnt, t.retried, t.err = 0, len(ps), false, nil
	err := t.rc.Write(t.writeFn)
	for i := range ps {
		t.iovs[i].Base = nil
	}
	if err == nil {
		err = t.err
	}
	return err
}

// setName encodes dst for the socket's address family and returns its length (0: not an address it can reach).
func (t *mmsgTx) setName(dst net.Addr) uint32 {
	var ip net.IP
	var port uint16
	var zone string
	switch a := dst.(type) {
	case *net.UDPAddr:
		ip, port, zone = a.IP, uint16(a.Port), a.Zone
	case *net.TCPAddr:
		ip, port, zone = a.IP, uint16(a.Port), a.Zone
	case *net.IPAddr:
		ip, zone = a.IP, a.Zone
	}
	if t.raw {
		port = 0
	}
	if !t.v6 {
		ip4 := ip.To4()
		if ip4 == nil {
			return 0
		}
		s4 := (*unix.RawSockaddrInet4)(unsafe.Pointer(&t.name))
		*s4 = unix.RawSockaddrInet4{Family: unix.AF_INET, Port: htons(port), Addr: [4]byte(ip4)}
		return unix.SizeofSockaddrInet4
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return 0
	}
	t.name = unix.RawSockaddrInet6{Family: unix.AF_INET6, Port: htons(port), Addr: [16]byte(ip16)}
	if zone != "" {
		if id, err := strconv.Atoi(zone); err == nil {
			t.name.Scope_id = uint32(id)
		} else if ifi, err := net.InterfaceByName(zone); err == nil {
			t.name.Scope_id = uint32(ifi.Index)
		}
	}
	return unix.SizeofSockaddrInet6
}

// ---- UDP

type udpBatch struct {
	rx *mmsgRx
	tx *mmsgTx

	c    *net.UDPConn
	gso  atomic.Bool // UDP_SEGMENT sends (WAT_GSO=1) until the kernel refuses one
	gbuf []byte      // GSO assembly buffer, under tx.mu
	oob  []byte      // the UDP_SEGMENT control message, under tx.mu
}

// WAT_GSO=1 (3.0.0, opt-in, needs batching on): UDP generic segmentation and receive offload. A run of equal-size
// datagrams to one peer leaves in one sendmsg with UDP_SEGMENT, and the kernel splits it (in the NIC when it can);
// with UDP_GRO the kernel hands several received datagrams over in one buffer. Fewer system calls than
// sendmmsg/recvmmsg for the same burst. Datagrams of mixed sizes (the DNS shape's random names) fall back to sendmmsg
// run by run. A kernel or NIC that refuses UDP_SEGMENT turns it off for the socket, logged once.
var gsoWanted = os.Getenv("WAT_GSO") == "1"

const (
	gsoMaxSegs  = 64    // the kernel's UDP_MAX_SEGMENTS
	gsoMaxBytes = 65000 // one UDP datagram (65507) with room for the headers
	groBufSz    = 65536
)

func newUDPBatch(c *net.UDPConn) *udpBatch {
	if batchDisabled() {
		return nil
	}
	b := &udpBatch{rx: newMmsgRx(c, false, c.RemoteAddr()), tx: newMmsgTx(c, false), c: c}
	if b.rx == nil || b.tx == nil {
		return nil
	}
	if gsoWanted {
		b.gso.Store(true)
		if setUDPOpt(c, unix.UDP_GRO, 1) == nil {
			b.rx.gro = true
			b.rx.oob = make([][]byte, rxBatch)
			for i := range b.rx.hdrs {
				b.rx.setBuf(i, make([]byte, groBufSz))
				b.rx.oob[i] = make([]byte, unix.CmsgSpace(4))
				b.rx.hdrs[i].hdr.Control = &b.rx.oob[i][0]
				b.rx.reset(i)
			}
		}
	}
	return b
}

func setUDPOpt(c *net.UDPConn, opt, v int) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := raw.Control(func(fd uintptr) { serr = unix.SetsockoptInt(int(fd), unix.SOL_UDP, opt, v) }); err != nil {
		return err
	}
	return serr
}

func (b *udpBatch) recv() ([]byte, net.Addr, error) { return b.rx.next() }

func (b *udpBatch) recvBatch(dst []rxItem, unwrap func([]byte, net.Addr) ([]byte, int, net.Addr)) (int, error) {
	return b.rx.each(dst, unwrap)
}

// send writes the datagrams; dst is nil on a connected socket.
func (b *udpBatch) send(ps [][]byte, dst net.Addr) error {
	if b.gso.Load() && len(ps) > 1 {
		return b.sendGSO(ps, dst)
	}
	return b.sendMMsg(ps, dst)
}

func (b *udpBatch) sendMMsg(ps [][]byte, dst net.Addr) error { return b.tx.write(ps, dst) }

// sendGSO sends every run of 2+ equal-size datagrams (plus one shorter tail) as one UDP_SEGMENT write and the
// datagrams in between with sendmmsg, in order.
func (b *udpBatch) sendGSO(ps [][]byte, dst net.Addr) error {
	var first error
	keep := func(err error) {
		if err != nil && first == nil {
			first = err
		}
	}
	single := 0 // ps[single:i] are waiting for sendmmsg
	for i := 0; i < len(ps); {
		seg, total, j := len(ps[i]), len(ps[i]), i+1
		for j < len(ps) && j-i < gsoMaxSegs && len(ps[j]) == seg && total+seg <= gsoMaxBytes {
			total += seg
			j++
		}
		if j < len(ps) && j-i < gsoMaxSegs && len(ps[j]) < seg && total+len(ps[j]) <= gsoMaxBytes {
			total += len(ps[j])
			j++
		}
		if j-i < 2 || !b.gso.Load() {
			i = j
			continue
		}
		keep(b.sendMMsg(ps[single:i], dst))
		if err := b.writeGSO(ps[i:j], seg, total, dst); err != nil {
			if !b.gso.Load() { // refused: this run goes the old way
				keep(b.sendMMsg(ps[i:j], dst))
			} else {
				keep(err)
			}
		}
		i, single = j, j
	}
	keep(b.sendMMsg(ps[single:], dst))
	return first
}

func (b *udpBatch) writeGSO(ps [][]byte, seg, total int, dst net.Addr) error {
	b.tx.mu.Lock()
	defer b.tx.mu.Unlock()
	if cap(b.gbuf) < total {
		b.gbuf = make([]byte, 0, gsoMaxBytes)
	}
	buf := b.gbuf[:0]
	for _, p := range ps {
		buf = append(buf, p...)
	}
	if b.oob == nil {
		b.oob = make([]byte, unix.CmsgSpace(2))
		h := (*unix.Cmsghdr)(unsafe.Pointer(&b.oob[0]))
		h.Level, h.Type = unix.SOL_UDP, unix.UDP_SEGMENT
		h.SetLen(unix.CmsgLen(2))
	}
	binary.NativeEndian.PutUint16(b.oob[unix.CmsgLen(0):], uint16(seg))
	ua, _ := dst.(*net.UDPAddr)
	_, _, err := b.c.WriteMsgUDP(buf, b.oob, ua)
	if err != nil && (errors.Is(err, unix.EIO) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOPROTOOPT) || errors.Is(err, unix.EOPNOTSUPP)) {
		if b.gso.Swap(false) {
			note("wat: udp GSO refused by the kernel or NIC (%v); this socket falls back to sendmmsg", err)
		}
	}
	return err
}
