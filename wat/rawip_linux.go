//go:build linux

package wat

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"syscall"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// RawIPIO carries datagrams as GRE (IP protocol 47) or IP-in-IP (protocol 4) packets (3.2.0). Each one looks like a
// tunnelled IPv4/UDP packet: [GRE header with key, for gre] inner IPv4 header, UDP header, then the sealed datagram.
// The inner addresses, ports and the GRE key come from the PSK, so both ends build the same ones, and a BPF filter
// hands this process only packets addressed to its own end of the tunnel. A user's route test showed every UDP
// method dead while gre/ipip passed at ~1.1 Gbit/s. Needs root and Linux, like icmp; both ends must be 3.2.0+.
type RawIPIO struct {
	c        *net.IPConn
	gre      bool
	noKey    bool
	server   bool
	key      uint32    // GRE key (unused when noKey is true)
	in       [2]uint32 // inner IPv4 addresses: [0] the client's, [1] the server's
	sport    [2]uint16 // inner UDP source port per side
	dst      net.Addr
	rbuf     []byte
	ipid     atomic.Uint32
	rx       *mmsgRx
	tx       *mmsgTx
	one      [1]rxItem // Recv goroutine only
	hdrBytes int
}

// rawIPProfile: 1400 on the wire like udp, minus the GRE/inner headers this carrier adds (outer IP and the inner
// IPv4+UDP are 28 bytes, GRE with a key 8 more, unkeyed GRE 4 more).
func rawIPProfile(gre, noKey bool) Profile {
	if gre {
		if noKey {
			return Profile{MTU: 1400 - 32, InitBps: 8e6}
		}
		return Profile{MTU: 1400 - 36, InitBps: 8e6}
	}
	return Profile{MTU: 1400 - 28, InitBps: 8e6}
}

func (r *RawIPIO) Profile() Profile { return rawIPProfile(r.gre, r.noKey) }

var rawIPBufs = sync.Pool{New: func() any { b := make([]byte, 0, 2048); return &b }}

// rawIPIdent derives the GRE key, the inner addresses (100.64.0.0/10, the shared address space) and ports.
func rawIPIdent(key []byte) (gk uint32, in [2]uint32, sport [2]uint16) {
	h := sha256.Sum256(append([]byte("github.com/JohnWatsoon/WatTunnel/rawip:"), key...))
	gk = binary.BigEndian.Uint32(h[0:])
	base := uint32(100)<<24 | uint32(64)<<16
	in[0] = base | binary.BigEndian.Uint32(h[4:])&0x3fffff
	in[1] = base | binary.BigEndian.Uint32(h[8:])&0x3fffff
	if in[1] == in[0] {
		in[1] ^= 1
	}
	sport[0] = 32768 + binary.BigEndian.Uint16(h[12:])%28000
	sport[1] = 32768 + binary.BigEndian.Uint16(h[14:])%28000
	return
}

// NewRawIPIO opens the gre (gre=true) or ipip carrier. peerIP is the fixed peer of a client; a server answers
// whatever address a session authenticates from.
func NewRawIPIO(gre, server bool, peerIP, srcIP string, key []byte) (*RawIPIO, error) {
	return newRawIPIO(gre, false, server, peerIP, srcIP, key)
}

// NewRawIPIOUnkeyed opens an unkeyed GRE (4-byte header 0x0000 0800, no K bit or key field) carrier for routes
// whose intermediate firewalls/NATs drop keyed GRE while passing standard unkeyed GRE.
func NewRawIPIOUnkeyed(server bool, peerIP, srcIP string, key []byte) (*RawIPIO, error) {
	return newRawIPIO(true, true, server, peerIP, srcIP, key)
}

func newRawIPIO(gre, noKey, server bool, peerIP, srcIP string, key []byte) (*RawIPIO, error) {
	proto := "ip4:4"
	if gre {
		proto = "ip4:47"
	}
	bindIP := net.IPv4zero
	if srcIP != "" {
		ip := net.ParseIP(srcIP)
		if ip == nil || ip.To4() == nil {
			return nil, errors.New("wat: rawip requires an IPv4 source ip")
		}
		bindIP = ip.To4()
	}
	var dstIP net.IP
	if !server {
		ip := net.ParseIP(peerIP)
		if ip == nil || ip.To4() == nil {
			return nil, errors.New("wat: rawip requires an IPv4 peer ip")
		}
		dstIP = ip.To4()
	}
	c, err := net.ListenIP(proto, &net.IPAddr{IP: bindIP})
	if err != nil {
		return nil, err
	}
	r := &RawIPIO{c: c, gre: gre, noKey: noKey, server: server, rbuf: make([]byte, 2048), hdrBytes: 28}
	if gre {
		if noKey {
			r.hdrBytes = 32
		} else {
			r.hdrBytes = 36
		}
	}
	r.key, r.in, r.sport = rawIPIdent(key)
	if !server {
		r.dst = &net.IPAddr{IP: dstIP}
	}
	c.SetReadBuffer(8 << 20)
	c.SetWriteBuffer(8 << 20)
	if err := attachFilter(c, rawIPFilter(gre, noKey, r.key, r.in[r.me()])); err != nil {
		c.Close()
		return nil, err
	}
	if !batchDisabled() {
		r.rx, r.tx = newMmsgRx(c, true, nil), newMmsgTx(c, true)
	}
	return r, nil
}

func (r *RawIPIO) me() int {
	if r.server {
		return 1
	}
	return 0
}

func attachFilter(c syscall.Conn, ins []bpf.Instruction) error {
	prog, err := bpf.Assemble(ins)
	if err != nil {
		return err
	}
	fl := make([]unix.SockFilter, len(prog))
	for i, p := range prog {
		fl[i] = unix.SockFilter{Code: p.Op, Jt: p.Jt, Jf: p.Jf, K: p.K}
	}
	sc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := sc.Control(func(fd uintptr) {
		serr = unix.SetsockoptSockFprog(int(fd), unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(fl)), Filter: &fl[0]})
	}); err != nil {
		return err
	}
	return serr
}

// rawIPFilter accepts gre packets with our key and flags (or unkeyed 0x00000800 when noKey), or ipip packets,
// whose inner destination is this end.
func rawIPFilter(gre, noKey bool, key, myInner uint32) []bpf.Instruction {
	if gre && noKey {
		return []bpf.Instruction{
			bpf.LoadMemShift{Off: 0},
			bpf.LoadIndirect{Off: 0, Size: 4}, // flags (0x0000) + protocol (0x0800)
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x00000800, SkipFalse: 2},
			bpf.LoadIndirect{Off: 4 + 16, Size: 4}, // inner IPv4 destination
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: myInner, SkipTrue: 1},
			bpf.RetConstant{Val: 0},
			bpf.RetConstant{Val: 0xffff},
		}
	}
	if gre {
		return []bpf.Instruction{
			bpf.LoadMemShift{Off: 0},
			bpf.LoadIndirect{Off: 0, Size: 4}, // flags (K bit) + protocol
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x20000800, SkipFalse: 4},
			bpf.LoadIndirect{Off: 4, Size: 4},
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: key, SkipFalse: 2},
			bpf.LoadIndirect{Off: 8 + 16, Size: 4}, // inner IPv4 destination
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: myInner, SkipTrue: 1},
			bpf.RetConstant{Val: 0},
			bpf.RetConstant{Val: 0xffff},
		}
	}
	return []bpf.Instruction{
		bpf.LoadMemShift{Off: 0},
		bpf.LoadIndirect{Off: 16, Size: 4},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: myInner, SkipTrue: 1},
		bpf.RetConstant{Val: 0},
		bpf.RetConstant{Val: 0xffff},
	}
}

// frame builds [gre] + inner IPv4 + UDP + p into b.
func (r *RawIPIO) frame(b, p []byte) []byte {
	me, peer := r.me(), 1-r.me()
	if r.gre {
		if r.noKey {
			b = binary.BigEndian.AppendUint32(b, 0x00000800)
		} else {
			b = binary.BigEndian.AppendUint32(b, 0x20000800)
			b = binary.BigEndian.AppendUint32(b, r.key)
		}
	}
	ih := len(b)
	tot := 28 + len(p)
	b = append(b, 0x45, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(tot))
	b = binary.BigEndian.AppendUint16(b, uint16(r.ipid.Add(1)))
	b = append(b, 0x40, 0, 64, 17, 0, 0) // DF, ttl 64, udp, checksum below
	b = binary.BigEndian.AppendUint32(b, r.in[me])
	b = binary.BigEndian.AppendUint32(b, r.in[peer])
	binary.BigEndian.PutUint16(b[ih+10:], csum(b[ih:ih+20]))
	b = binary.BigEndian.AppendUint16(b, r.sport[me])
	b = binary.BigEndian.AppendUint16(b, 443)
	b = binary.BigEndian.AppendUint16(b, uint16(8+len(p)))
	b = append(b, 0, 0) // no UDP checksum (legal on IPv4)
	return append(b, p...)
}

// unframe returns the datagram inside a packet that starts after the outer IP header.
func (r *RawIPIO) unframe(b []byte) []byte {
	if len(b) < r.hdrBytes+1 {
		return nil
	}
	return b[r.hdrBytes:]
}

func (r *RawIPIO) Send(p []byte, lane int) error {
	if r.dst == nil {
		return errors.New("wat: no peer")
	}
	return r.SendTo(p, lane, r.dst)
}

func (r *RawIPIO) SendTo(p []byte, _ int, dst net.Addr) error {
	bp := rawIPBufs.Get().(*[]byte)
	defer rawIPBufs.Put(bp)
	*bp = r.frame((*bp)[:0], p)
	_, err := r.c.WriteTo(*bp, dst)
	return err
}

func (r *RawIPIO) SendBatch(ps [][]byte, lanes []int) error {
	if r.dst == nil {
		return errors.New("wat: no peer")
	}
	return r.SendBatchTo(ps, lanes, r.dst)
}

func (r *RawIPIO) SendBatchTo(ps [][]byte, lanes []int, dst net.Addr) error {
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

func (r *RawIPIO) Recv() ([]byte, int, net.Addr, error) {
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
		if p := r.unframe(r.rbuf[:n]); p != nil {
			return p, 0, src, nil
		}
	}
}

// recvBatch hands the session every datagram one recvmmsg brought (ICMPIO.recvBatch).
func (r *RawIPIO) recvBatch(dst []rxItem) (int, error) {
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

func (r *RawIPIO) unwrap(b []byte, src net.Addr) ([]byte, int, net.Addr) {
	return r.unframe(ipPayload(b)), 0, src
}

// CopiesOnSend: WriteTo hands the datagram to the kernel, which copies it.
func (r *RawIPIO) CopiesOnSend() bool { return true }
func (r *RawIPIO) SetPeer(net.Addr)   {}
func (r *RawIPIO) Close() error       { return r.c.Close() }
