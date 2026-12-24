package wat

import (
	"context"
	crand "crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"io"
	mrand "math/rand/v2"
	"net"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20"
)

// The tcp pool carrier: N TCP connections between one client and the server, each datagram framed as
// uint16 length + bytes. No crypto and no retransmit here: the session authenticates every datagram and repairs
// loss, so every queue is bounded and a full queue DROPS (blocking would stall every stream). A dead connection is
// closed, its queued packets are lost (loss, repaired by the session) and the client redials it with backoff.
// The tls carrier (carrier_tls.go) is this same pool with a different dial func / listener.
//
// Server side a client is identified by a random 8-byte pool id it sends first on every connection, since the
// connections of one pool come from different source ports. The hello is unauthenticated on purpose: the Server only
// admits sids whose packets authenticate, so all a stranger can do here is occupy capped slots for a few seconds.

const (
	poolQueue     = 128      // packets queued per connection (8x poolBacklog; keeps burst drops zero while halving idle chan RAM)
	poolMaxFrame  = 32 << 10 // receive bound; datagrams are at most poolMaxMTU
	poolSmallSlab = 2 << 10  // idle / low-rate conn read slab (promotes to poolBufSize on bulk)
	poolBufSize   = 64 << 10
	poolSlabMin   = 16 << 10 // a 64 KB slab with less room than this left is replaced before the next read
	poolHelloWait = 5 * time.Second
	poolMaxPools  = 4096
	poolMaxConns  = 64 // per pool
	poolRxQueue   = 1024
	// DefaultPoolConns is the default connection count of a client pool.
	DefaultPoolConns = 8
)

// poolProfile: TCP carries every datagram, in order per connection, so the session relaxes its loss detection and
// delay judgement (see Profile.Reliable).
const poolMaxMTU = 16 << 10

// MTU 4096 and an 8 MB/s start are measured defaults (2026-10-09, bench link 40 ms / 0.2 % / 100 Mbit): 640 B datagrams
// cost 4x the CPU per MB and a 1.5 MB/s start spends a quarter of a 32 MB transfer ramping up.
var poolProfile = Profile{Reliable: true, MTU: 4096, MaxMTU: poolMaxMTU, InitBps: 8e6}

// poolAddr identifies a client pool on the server: it is the net.Addr handed to Server and back to SendTo.
type poolAddr struct {
	key string
	ip  string // remote IP of the connection the packet came in on (informational: Server.Clients)
}

func (poolAddr) Network() string  { return "pool" }
func (a poolAddr) String() string { return hex.EncodeToString([]byte(a.key)) }

// Send-side datagram buffers of the pool carriers are recycled (v2.3.0): enqueueFramed copies the 2-byte length
// prefix + payload straight into a pooled buffer so writeLoop writes directly or via writev without a second copy.
// Two size classes cover the default 4096 MTU (+2 B framing) and -mtu 16384 (+2 B framing).
const (
	pktSmall = 4096 + 2
	pktBig   = poolMaxMTU + 2
)

var (
	pktPoolSmall = sync.Pool{New: func() any { return new([pktSmall]byte) }}
	pktPoolBig   = sync.Pool{New: func() any { return new([pktBig]byte) }}
)

// getPkt returns a buffer of length n, recycled when one of the size classes fits.
func getPkt(n int) []byte {
	switch {
	case n <= pktSmall:
		return pktPoolSmall.Get().(*[pktSmall]byte)[:n]
	case n <= pktBig:
		return pktPoolBig.Get().(*[pktBig]byte)[:n]
	}
	return make([]byte, n)
}

// putPkt hands a buffer from getPkt back; the caller must not touch it afterwards.
func putPkt(b []byte) {
	switch cap(b) {
	case pktSmall:
		pktPoolSmall.Put((*[pktSmall]byte)(b[:pktSmall]))
	case pktBig:
		pktPoolBig.Put((*[pktBig]byte)(b[:pktBig]))
	}
}

// rxSlab is a reference-counted receive slab (4 KB when idle/interactive, 64 KB under bulk) recycled via sync.Pool.
// readLoop holds one reference while slicing datagrams out of it and increments refs for each datagram handed to a
// consumer; the last consumer to move past its datagram returns the slab to its size-class pool.
type rxSlab struct {
	buf  []byte
	refs atomic.Int32
}

var (
	rxSmallSlabPool = sync.Pool{New: func() any { return &rxSlab{buf: make([]byte, poolSmallSlab)} }}
	rxSlabPool      = sync.Pool{New: func() any { return &rxSlab{buf: make([]byte, poolBufSize)} }}
)

func getRxSlab(big bool) *rxSlab {
	var s *rxSlab
	if big {
		s = rxSlabPool.Get().(*rxSlab)
	} else {
		s = rxSmallSlabPool.Get().(*rxSlab)
	}
	s.refs.Store(1)
	return s
}

func (s *rxSlab) put() {
	if s != nil && s.refs.Add(-1) == 0 {
		switch cap(s.buf) {
		case poolSmallSlab:
			rxSmallSlabPool.Put(s)
		case poolBufSize:
			rxSlabPool.Put(s)
		}
	}
}

type poolRx struct {
	p    []byte
	slab *rxSlab
}

// poolConn is one framed connection with its own bounded send queue.
type poolConn struct {
	m       *PoolMeter // the pool it belongs to, nil in tests
	c       net.Conn
	tc      *net.TCPConn // cached rawTCP(c) for TCP_INFO blackhole probing (nil on server h2 streams / mock conns)
	q       chan []byte
	qb      atomic.Int64 // bytes in q (3.0.0: the backlog and the least-queued choice count bytes)
	done    chan struct{}
	once    sync.Once
	wbusy   atomic.Int64  // unix ns when the writer entered a socket write that has not returned yet, 0 when idle
	suspect atomic.Bool   // TCP_INFO saw consecutive unacked RTOs: skip in leastQueued/pinned while siblings live (4.6.4)
	rx      atomic.Uint64 // datagrams received
	tx      atomic.Uint64 // datagrams handed to the socket
	lastRx  atomic.Int64  // unix ns of the newest received datagram (idle reaper; 0 = none yet)
	lastTx  atomic.Int64  // unix ns of the newest socket write (idle reaper; 0 = none yet)
	txSize  atomic.Uint64 // bytes handed to the socket (churn byte axis)
	born    time.Time

	rxMark  uint64 // owned by the pool's health check (judgeSlow)
	lowWins int

	rot atomic.Pointer[rotateBudget] // churn budget (client SetRotate); nil on the server side

	ip string // remote IP of the accepted connection (reverse-pool trust)

	txm, rxm *chacha20.Cipher // hello v2 (tcp_mimic.go): length masks of what this end writes and reads; nil = plain lengths
}

// DefaultTCPCC is `tcp-cc` when nothing is set (2.4.18). The kernel default (cubic) halves a connection's window on every
// loss, and on the Iran path random loss is not congestion. Field 2026-10-16 (reverse tcp, 8 conns, 40 ms): ~20 MB/s per
// tunnel, far below what one session moves on one core. BBR paces by measured bandwidth and RTT and does not back off on
// random loss. Local to each end: the sender of a direction decides, so set it on both.
const DefaultTCPCC = "bbr"

// TCPCC is one tunnel's `tcp-cc`: the TCP congestion control its pool sockets get, and what the newest one ended up with.
// Every pool of the tunnel gets the same one before it opens its first connection. Until 5.0.0 it was one value per process,
// so in the daemon the tunnel started last decided for all. A nil *TCPCC means DefaultTCPCC.
type TCPCC struct {
	name  string // "" keeps the kernel default
	inUse atomic.Pointer[string]
}

// NewTCPCC takes the setting's value; "" and "system" keep the kernel default.
func NewTCPCC(name string) *TCPCC {
	if name == "system" {
		name = ""
	}
	return &TCPCC{name: name}
}

// InUse is the congestion control of the newest pool socket ("" = no pool socket yet, or not Linux).
func (t *TCPCC) InUse() string {
	if p := t.inUse.Load(); p != nil {
		return *p
	}
	return ""
}

func (t *TCPCC) set(tc *net.TCPConn) {
	name := DefaultTCPCC
	if t != nil {
		name = t.name
	}
	if cc := setCongestion(tc, name); cc != "" && t != nil {
		t.inUse.Store(&cc)
	}
}

// A pool connection whose socket write has been blocked this long is stalled: through a CDN, one edge connection can
// sit in TCP retransmit backoff for tens of seconds with megabytes queued while the others flow (field 2026-10-12:
// backoff 8, 5 MB Send-Q). Its own queue looks empty because the kernel holds the data, so leastQueued kept picking
// it and every packet sent there was lost for 400+ ms. Stalled conns are skipped while a healthy one exists, and
// closed (the client redials) once stuck for poolStallKill.
const (
	poolStall     = 300 * time.Millisecond
	poolStallKill = 5 * time.Second

	// TCP_INFO silent-blackhole thresholds (4.6.4 / tuned 4.6.5): when a DPI flow-cutter drops packets without RST,
	// small writes still succeed into TCP_NOTSENT_LOWAT so wbusy stays 0 while kernel TCP RTOs accumulate. Marking
	// suspect at 4 consecutive unacked RTOs (~3.0 s) avoids false positives on congested Iran<->Kharej links while
	// still routing interactive traffic onto healthy siblings; killing at 6 (~12.6 s, or 7 solo) recycles dead
	// 5-tuples well before TCP_USER_TIMEOUT (30 s).
	poolRTOSuspect  = 4
	poolRTOKill     = 6
	poolRTOKillSolo = 7
)

var (
	tcpRTOProbe        = tcpRTOState // test seam for deterministic blackhole tests on all platforms
	poolBlackholeKills atomic.Int64
)

// PoolBlackholeKills is how many pool connections this process closed after TCP_INFO showed consecutive unacked RTOs.
func PoolBlackholeKills() int64 { return poolBlackholeKills.Load() }

// Anti-DoS bounds on the pool listener (audit 2026-11-03). A stranger can open a connection and send only the
// 8-byte pool id: before these bounds, 4096 such conns held every pool slot forever (a 64 KB read slab and a
// goroutine each means real memory), and every later conn from the real client failed add(). poolMaxPerIP bounds
// one source address; poolIdleNever closes a conn the server never wrote a byte on (no session ever answered it);
// poolIdleHard closes a conn silent in both directions long enough that a live session's keepalives must have
// reached it. Vars, not consts, so the tests can shrink them.
var (
	poolMaxPerIP  = 128
	poolIdleNever = 5 * time.Minute
	poolIdleHard  = 30 * time.Minute
)

// poolLowat caps the unsent data the kernel queues per pool socket (TCP_NOTSENT_LOWAT). WAT_POOL_LOWAT (bytes, 3.0.0)
// overrides the 128 KB default for an A/B: less is less queueing delay under load, if BBR still keeps the pipe full.
// poolUserTimeout is TCP_USER_TIMEOUT on every pool socket: data unacknowledged this long closes the connection, so a
// path that cuts established flows (an Iran ISP resetting nothing, just dropping) fails the pool over in ~30 s whatever
// the traffic. WAT_POOL_USER_TIMEOUT (seconds, 3.0.1; 0 turns it off).
var poolUserTimeout = func() time.Duration {
	if n, err := strconv.Atoi(os.Getenv("WAT_POOL_USER_TIMEOUT")); err == nil && n >= 0 {
		return time.Duration(n) * time.Second
	}
	return 30 * time.Second
}()

var poolLowat = func() int {
	if n, err := strconv.Atoi(os.Getenv("WAT_POOL_LOWAT")); err == nil && n >= 16<<10 {
		return n
	}
	return HostProfile().PoolLowat
}()

// tunePoolSocket applies the pool's TCP options (nodelay, lowat, user timeout, cc) to the underlying TCP socket.
// Called by newPoolConn and directly by HTTP/2 listeners/dialers (where rawTCP(h2Conn) cannot reach the TCP socket).
func tunePoolSocket(c net.Conn, cc *TCPCC) {
	if tc := rawTCP(c); tc != nil {
		tc.SetNoDelay(true)
		setNotsentLowat(tc, poolLowat) // a stalled conn must block its writer, not swallow megabytes
		if poolUserTimeout > 0 {
			setUserTimeout(tc, poolUserTimeout) // a blackholed conn dies in seconds, not after ~15 min of kernel retries
		}
		cc.set(tc)
	}
}

func newPoolConn(c net.Conn, cc *TCPCC) *poolConn {
	tunePoolSocket(c, cc)
	return &poolConn{c: c, tc: rawTCP(c), q: make(chan []byte, poolQueue), done: make(chan struct{}), born: time.Now()}
}

// sweepBlackholes inspects TCP_INFO on each live pool connection: marks sockets with >= poolRTOSuspect consecutive
// unacked RTOs as suspect (so Send skips them while a healthy sibling exists), and closes sockets stuck at
// >= poolRTOKill RTOs when a healthy sibling exists (or >= poolRTOKillSolo when all sockets are stuck).
func sweepBlackholes(conns []*poolConn) {
	type probeRes struct {
		pc      *poolConn
		unacked uint32
		retrans uint8
	}
	var stuck []probeRes
	healthy := 0
	for _, pc := range conns {
		if pc == nil {
			continue
		}
		select {
		case <-pc.done:
			continue
		default:
		}
		unacked, retrans, ok := tcpRTOProbe(pc.tc)
		if !ok {
			if pc.suspect.Load() {
				pc.suspect.Store(false)
			}
			healthy++
			continue
		}
		if unacked > 0 && retrans >= poolRTOSuspect {
			pc.suspect.Store(true)
			stuck = append(stuck, probeRes{pc, unacked, retrans})
		} else {
			if pc.suspect.Load() {
				pc.suspect.Store(false)
			}
			healthy++
		}
	}
	for _, s := range stuck {
		if (healthy > 0 && s.retrans >= poolRTOKill) || s.retrans >= poolRTOKillSolo {
			poolBlackholeKills.Add(1)
			s.pc.fail()
		}
	}
}

// PoolMeter is one pool's own record of its connections, embedded in TCPPoolClient and TCPPoolServer. One process runs
// many tunnels (the daemon), and until 5.0.0 these counts were shared by all of them: every tunnel showed the sum, and a
// connection that died in one made the sessions of the others resend what they had in flight.
type PoolMeter struct {
	cc     *TCPCC        // set before the pool's first connection
	live   sync.Map      // *poolConn: the open ones
	deaths atomic.Uint64 // connections that went down
	slow   atomic.Int64  // of those, closed here for delivering far below their share
	drops  atomic.Int64  // packets dropped because a connection's queue was full
}

// newConn is newPoolConn for a connection of this pool.
func (m *PoolMeter) newConn(c net.Conn) *poolConn {
	pc := newPoolConn(c, m.cc)
	pc.m = m
	m.live.Store(pc, struct{}{})
	return pc
}

// ConnDeaths counts this pool's connections that went down (DeathReporter). Whatever was queued on one or still in its
// socket is gone, so a session over the pool polls this and resends its old unacked packets at once (Session.timers)
// instead of waiting out the loss timer.
func (m *PoolMeter) ConnDeaths() uint64 { return m.deaths.Load() }

// PoolConnInfo is one pool connection as /stats shows it: datagrams sent and received since it opened, its send
// queue, and how long its current socket write has been blocked.
type PoolConnInfo struct {
	AgeS      float64 `json:"age_s"`
	Tx        uint64  `json:"tx"`
	Rx        uint64  `json:"rx"`
	Queue     int     `json:"queue"`
	StalledMs int64   `json:"stalled_ms"`
}

// PoolStat is what /stats shows of a tunnel's pools together.
type PoolStat struct {
	Conns       []PoolConnInfo // the open connections, oldest first
	Deaths      uint64
	Slow, Drops int64
}

// PoolStats adds up the pools of one tunnel (its sessions and bond legs have one each).
func PoolStats(pools ...*PoolMeter) (st PoolStat) {
	var pcs []*poolConn
	for _, m := range pools {
		m.live.Range(func(k, _ any) bool { pcs = append(pcs, k.(*poolConn)); return true })
		st.Deaths += m.deaths.Load()
		st.Slow += m.slow.Load()
		st.Drops += m.drops.Load()
	}
	slices.SortFunc(pcs, func(a, b *poolConn) int { return a.born.Compare(b.born) })
	now := time.Now()
	st.Conns = make([]PoolConnInfo, len(pcs))
	for i, pc := range pcs {
		st.Conns[i] = PoolConnInfo{now.Sub(pc.born).Seconds(), pc.tx.Load(), pc.rx.Load(), len(pc.q),
			pc.stalledFor(now.UnixNano()).Milliseconds()}
	}
	return st
}

// The sender spreads datagrams evenly over its pool connections, so each one should deliver about the same number.
// Through a CDN, one connection's far leg can slow down while the sender's own socket to the edge stays clean: the
// edge buffers, everything sent on that connection arrives seconds late, and the session resends it (field
// 2026-10-12, 2.4.6 after ~3 h: about half of all packets resent with zero real loss, and the tunnel fell to ~1 MB/s).
// The sender cannot see it, but the receiver can: once a second each end compares what every connection delivered,
// and closes one that delivered under half the typical (upper-quartile) count for poolSlowWins seconds in a row. The
// client redials it, through a fresh path. Works with any peer version: it only closes connections.
const (
	poolSlowEvery = time.Second
	poolSlowWins  = 3
	poolSlowMin   = 24 // datagrams per connection per window, on average, before anything is judged
	poolSlowAge   = 3 * time.Second
)

// judgeSlow takes one window's delivery counts and returns the connection to close, if any. Only the pool's health
// check calls it, so rxMark and lowWins need no lock.
func judgeSlow(conns []*poolConn, now time.Time) *poolConn {
	type cnt struct {
		pc *poolConn
		d  uint64
	}
	var cs []cnt
	var total uint64
	for _, pc := range conns {
		if pc == nil {
			continue
		}
		select {
		case <-pc.done:
			continue
		default:
		}
		v := pc.rx.Load()
		d := v - pc.rxMark
		pc.rxMark = v
		if now.Sub(pc.born) < poolSlowAge {
			pc.lowWins = 0
			continue
		}
		cs = append(cs, cnt{pc, d})
		total += d
	}
	if len(cs) < 3 || total < uint64(poolSlowMin*len(cs)) {
		for _, c := range cs {
			c.pc.lowWins = 0
		}
		return nil
	}
	ds := make([]uint64, len(cs))
	for i, c := range cs {
		ds[i] = c.d
	}
	slices.Sort(ds)
	ref := ds[len(ds)*3/4]
	var worst *poolConn
	var wd uint64
	for _, c := range cs {
		if 2*c.d >= ref {
			c.pc.lowWins = 0
			continue
		}
		if c.pc.lowWins++; c.pc.lowWins >= poolSlowWins && (worst == nil || c.d < wd) {
			worst, wd = c.pc, c.d
		}
	}
	if worst != nil {
		worst.lowWins = 0
	}
	return worst
}

// rawTCP finds the TCP socket under the TLS / WebSocket / gRPC / fragmenting wrappers (nil for an HTTP/2 stream).
func rawTCP(c net.Conn) *net.TCPConn {
	for i := 0; i < 8 && c != nil; i++ {
		switch x := c.(type) {
		case *net.TCPConn:
			return x
		case *wsConn:
			c = x.Conn
		case *grpcConn:
			c = x.Conn
		case *fragConn:
			c = x.Conn
		case interface{ NetConn() net.Conn }:
			c = x.NetConn()
		default:
			return nil
		}
	}
	return nil
}

// stalledFor is how long the current socket write has been blocked (0 when the writer is not inside one).
func (pc *poolConn) stalledFor(now int64) time.Duration {
	if t := pc.wbusy.Load(); t != 0 {
		return time.Duration(now - t)
	}
	return 0
}

// writeDirect writes b to pc.c while recording wbusy/lastTx from a single timestamp.
func (pc *poolConn) writeDirect(b []byte) error {
	now := time.Now().UnixNano()
	pc.wbusy.Store(now)
	_, err := pc.c.Write(b)
	pc.wbusy.Store(0)
	pc.lastTx.Store(now)
	return err
}

// writeVec writes *bufs to a plain *net.TCPConn in one writev/WSASend syscall with zero heap allocation.
func (pc *poolConn) writeVec(bufs *net.Buffers) error {
	now := time.Now().UnixNano()
	pc.wbusy.Store(now)
	_, err := bufs.WriteTo(pc.tc)
	pc.wbusy.Store(0)
	pc.lastTx.Store(now)
	return err
}

func (pc *poolConn) fail() {
	pc.once.Do(func() {
		close(pc.done)
		if pc.m != nil {
			pc.m.deaths.Add(1) // after done: the resends this wakes must not pick this connection
			pc.m.live.Delete(pc)
		}
		pc.c.Close()
	})
}

// enqueue copies payload p into a pooled pre-framed buffer ([2B BE len][p]) and queues it without blocking.
// False means the queue is full (or the conn is dead) and the packet was dropped.
func (pc *poolConn) enqueue(p []byte) bool {
	return pc.enqueueFramed(p)
}

func (pc *poolConn) enqueueFramed(p []byte) bool {
	select {
	case <-pc.done:
		return false
	default:
	}
	b := getPkt(2 + len(p))
	binary.BigEndian.PutUint16(b[:2], uint16(len(p)))
	copy(b[2:], p)
	select {
	case <-pc.done:
		putPkt(b)
		return false
	case pc.q <- b:
		pc.qb.Add(int64(len(p)))
		select {
		case <-pc.done:
			for {
				select {
				case dropped := <-pc.q:
					if n := len(dropped) - 2; n > 0 {
						pc.qb.Add(-int64(n))
					}
					putPkt(dropped)
				default:
					return false
				}
			}
		default:
			return true
		}
	default:
		if pc.m != nil {
			pc.m.drops.Add(1)
		}
		putPkt(b)
		return false
	}
}

// serve runs the writer in a goroutine and the reader inline until the connection dies.
func (pc *poolConn) serve(wg *sync.WaitGroup, push func([]byte, *rxSlab) bool) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		pc.writeLoop()
	}()
	pc.readLoop(push)
	pc.fail()
}

func (pc *poolConn) writeLoop() {
	defer func() {
		for {
			select {
			case b := <-pc.q:
				if n := len(b) - 2; n > 0 {
					pc.qb.Add(-int64(n))
				}
				putPkt(b)
			default:
				return
			}
		}
	}()
	// Direct *net.TCPConn uses writev (net.Buffers.WriteTo) for zero-copy multi-packet flushes;
	// wrapped conns (TLS/WS/H2/gRPC) coalesce multi-packet bursts into a pooled 64 KB buffer (rdPool)
	// so every flush issues one Write while single packets write straight through with 0 extra copies.
	directTCP := pc.tc != nil && pc.c == pc.tc
	var pkts [32][]byte
	var iovs [32][]byte
	var vecBufs net.Buffers
	for {
		select {
		case <-pc.done:
			return
		case b := <-pc.q:
			if n := len(b) - 2; n > 0 {
				pc.qb.Add(-int64(n))
			}
			if pc.txm != nil {
				pc.txm.XORKeyStream(b[:2], b[:2])
			}
			// Fast path: single packet ready -> write directly with 0 staging copy and 0 pool touches.
			var b2 []byte
			select {
			case b2 = <-pc.q:
			default:
				err := pc.writeDirect(b)
				blen := uint64(len(b))
				putPkt(b)
				pc.tx.Add(1)
				pc.txSize.Add(blen)
				if err != nil {
					pc.fail()
					return
				}
				continue
			}
			if n := len(b2) - 2; n > 0 {
				pc.qb.Add(-int64(n))
			}
			if pc.txm != nil {
				pc.txm.XORKeyStream(b2[:2], b2[:2])
			}
			if directTCP {
				pkts[0], iovs[0] = b, b
				pkts[1], iovs[1] = b2, b2
				k := 2
				batchBytes := uint64(len(b) + len(b2))
				for k < len(pkts) {
					select {
					case bn := <-pc.q:
						if n := len(bn) - 2; n > 0 {
							pc.qb.Add(-int64(n))
						}
						if pc.txm != nil {
							pc.txm.XORKeyStream(bn[:2], bn[:2])
						}
						pkts[k], iovs[k] = bn, bn
						batchBytes += uint64(len(bn))
						k++
					default:
						goto flushVec
					}
				}
			flushVec:
				vecBufs = net.Buffers(iovs[:k])
				err := pc.writeVec(&vecBufs)
				vecBufs = nil
				for i := 0; i < k; i++ {
					putPkt(pkts[i])
					pkts[i] = nil
					iovs[i] = nil
				}
				pc.tx.Add(uint64(k))
				pc.txSize.Add(batchBytes)
				if err != nil {
					pc.fail()
					return
				}
				continue
			}
			// Wrapped conn (TLS / WS / WSS / H2 / H2C / gRPC): coalesce into a pooled 64 KB staging buffer.
			stage := rdPool.Get().(*[rdChunk]byte)
			buf := stage[:]
			off := 0
			var batchPkts, batchBytes uint64
			flushStage := func() error {
				if off == 0 {
					return nil
				}
				err := pc.writeDirect(buf[:off])
				off = 0
				return err
			}
			addPkt := func(pkt []byte) error {
				batchPkts++
				batchBytes += uint64(len(pkt))
				if len(pkt) > len(buf) {
					if err := flushStage(); err != nil {
						putPkt(pkt)
						return err
					}
					err := pc.writeDirect(pkt)
					putPkt(pkt)
					return err
				}
				if off+len(pkt) > len(buf) {
					if err := flushStage(); err != nil {
						putPkt(pkt)
						return err
					}
				}
				off += copy(buf[off:], pkt)
				putPkt(pkt)
				return nil
			}
			err := addPkt(b)
			if err == nil {
				err = addPkt(b2)
			}
			for err == nil {
				select {
				case bn := <-pc.q:
					if n := len(bn) - 2; n > 0 {
						pc.qb.Add(-int64(n))
					}
					if pc.txm != nil {
						pc.txm.XORKeyStream(bn[:2], bn[:2])
					}
					err = addPkt(bn)
				default:
					goto flushWrapped
				}
			}
		flushWrapped:
			if err == nil {
				err = flushStage()
			}
			rdPool.Put(stage)
			pc.tx.Add(batchPkts)
			pc.txSize.Add(batchBytes)
			if err != nil {
				pc.fail()
				return
			}
		}
	}
}

// readLoop reads the connection into pooled refcounted slabs (4 KB when idle/interactive, promoting to 64 KB under bulk)
// and hands out datagrams as disjoint sub-slices.
func (pc *poolConn) readLoop(push func([]byte, *rxSlab) bool) {
	big := false
	smallStreak := 0
	slab := getRxSlab(false)
	defer func() { slab.put() }()
	r, w := 0, 0
	for {
		if w-r < 2 {
			if _, ok := pc.fill(&slab, &r, &w, 2, &big, &smallStreak); !ok {
				return
			}
		}
		buf := slab.buf
		n := int(binary.BigEndian.Uint16(buf[r:]))
		if pc.rxm != nil {
			h := [2]byte{buf[r], buf[r+1]}
			pc.rxm.XORKeyStream(h[:], h[:])
			n = int(binary.BigEndian.Uint16(h[:]))
		}
		if n == 0 || n > poolMaxFrame {
			return
		}
		if w-r < 2+n {
			if _, ok := pc.fill(&slab, &r, &w, 2+n, &big, &smallStreak); !ok {
				return
			}
			buf = slab.buf
		}
		p := buf[r+2 : r+2+n : r+2+n]
		r += 2 + n
		pc.rx.Add(1)
		slab.refs.Add(1)
		if !push(p, slab) {
			slab.put()
			return
		}
	}
}

// fill reads until at least need bytes are buffered at slab.buf[*r:*w], rotating to a fresh pooled slab when the
// current one has no room left for them (or is nearly full, so reads stay large). Promotes 2 KB -> 64 KB on large
// frames or bulk reads, and steps back to 2 KB once smallStreak marks the conn quiet and drained so idle pools
// stay near zero RAM.
func (pc *poolConn) fill(slab **rxSlab, r, w *int, need int, big *bool, smallStreak *int) (int, bool) {
	cur := *slab
	// Any frame or unread residue larger than the small slab MUST stay on a 64 KB slab: checking only
	// need > len(cur.buf) missed rotating a 64 KB slab down to a 2 KB slab after smallStreak>=4 flipped
	// *big=false, which truncated buffered bytes and spun pc.c.Read(cur.buf[2048:]) at 100% CPU forever (4.6.6).
	if need > poolSmallSlab || (*w-*r) > poolSmallSlab || need > len(cur.buf) {
		*big = true
		*smallStreak = 0
	}
	minRoom := poolSlabMin
	if len(cur.buf) == poolSmallSlab {
		minRoom = 512
	}
	shrink := !*big && len(cur.buf) == poolBufSize && *w == *r && need <= poolSmallSlab-512
	if shrink || len(cur.buf)-*r < need || len(cur.buf)-*w < minRoom {
		wantBig := *big || need > poolSmallSlab || (*w-*r) > poolSmallSlab
		ns := getRxSlab(wantBig)
		*w = copy(ns.buf, cur.buf[*r:*w])
		cur.put()
		cur = ns
		*slab, *r = cur, 0
	}
	readAny := false
	zeroReads := 0
	for *w-*r < need {
		if *w >= len(cur.buf) {
			if len(cur.buf) < poolBufSize && need <= poolBufSize {
				ns := getRxSlab(true)
				*w = copy(ns.buf, cur.buf[*r:*w])
				cur.put()
				cur = ns
				*slab, *r = cur, 0
				*big = true
				*smallStreak = 0
			} else {
				return 0, false
			}
		}
		n, err := pc.c.Read(cur.buf[*w:])
		if n > 0 {
			zeroReads = 0
			*w += n
			readAny = true
			if !*big && n >= 1536 {
				*big = true
				*smallStreak = 0
			} else if *big {
				if n < 512 {
					if *smallStreak++; *smallStreak >= 4 {
						*big = false
						*smallStreak = 0
					}
				} else {
					*smallStreak = 0
				}
			}
		} else if err == nil {
			if zeroReads++; zeroReads >= 16 {
				return 0, false
			}
		}
		if err != nil && *w-*r < need {
			if readAny {
				pc.lastRx.Store(time.Now().UnixNano())
			}
			return n, false
		}
	}
	if readAny {
		pc.lastRx.Store(time.Now().UnixNano())
	}
	return 0, true
}

// Stream pinning (2.4.18, direct pools). A session that sends with a lane of PinLaneBase or more asks the pool to
// put the packet on connection (lane-PinLaneBase) mod n, so each stream rides one TCP connection, the way separate
// TCP connections would. Striping every stream over every connection made each stream, and so the whole session,
// wait on whichever connection was stalled in a TCP retransmit: on the lossy Kharej -> Iran path a session moved
// ~20-25 MB/s whether 1, 4 or 8 streams ran, while 8 bare TCP connections moved 78 (field 2026-10-16). A pinned
// connection that is write-stalled or half full falls back to the least-queued one. Other lanes are ignored, as before.
const (
	PinLaneBase = 1 << 24
	ExpressLane = -2 // pure interactive/ACK packets on a direct pinned pool (4.6.7)
)

// pinnedConn returns the pinned connection for lane, or nil when lane does not pin or that connection cannot take it.
func pinnedConn(conns []*poolConn, lane int) *poolConn {
	return pinnedConnTrusted(conns, lane, nil)
}

func pinnedConnTrusted(conns []*poolConn, lane int, ts *trustedIPs) *poolConn {
	return pinnedConnTrustedAt(conns, lane, ts, time.Now().UnixNano())
}

func pinnedConnTrustedAt(conns []*poolConn, lane int, ts *trustedIPs, now int64) *poolConn {
	if lane < PinLaneBase || len(conns) == 0 {
		return nil
	}
	pc := conns[(lane-PinLaneBase)%len(conns)]
	if pc == nil || (ts != nil && !trustedHas(ts, pc.ip)) || pc.full() || pc.suspect.Load() || pc.stalledFor(now) > poolStall {
		return nil
	}
	select {
	case <-pc.done:
		return nil
	default:
	}
	return pc
}

// poolBacklog is the queue depth at which a pool counts as full (Backlogger) and a pinned connection as busy. It is
// short on purpose: the session's loss timer starts when a packet is built, so time spent in our own queue counts as
// flight time. With half of the 256-packet queue (2.4.18 first cut) a packet waited 512 KB per connection before
// even reaching its socket; at a few MB/s per connection that alone neared the 400 ms timer, and with the socket and
// TCP's own recovery on top ~45 % of a download was resent (field 2026-10-16, Kharej -> Iran, 8 streams: srtt
// 165-220 ms over a 38 ms base). 16 packets (64 KB at the default MTU) plus the socket's 128 KB unsent low-water mark
// keep every connection busy while the rest waits in the session, where no timer runs. WAT_POOL_BACKLOG overrides it.
var poolBacklog = func() int {
	if n, err := strconv.Atoi(os.Getenv("WAT_POOL_BACKLOG")); err == nil && n > 0 && n <= poolQueue {
		return n
	}
	return 16
}()

// poolBacklogBytes (3.0.0) bounds the same queue in bytes. Since direct and reverse pools carry 16 KB payloads, the
// 16 packets above meant 256 KB per connection, 4x the 64 KB they were sized as; at ~3 MB/s per connection that is
// ~85 ms of our own queue in front of every packet, interactive ones included. 64 KB keeps the old depth at the
// 4 KB MTU and caps the big-payload queue at the intended size. WAT_POOL_BACKLOG_BYTES overrides it; setting only
// WAT_POOL_BACKLOG keeps the pre-3.0.0 packet-only rule (for an A/B).
var poolBacklogBytes = func() int64 {
	if n, err := strconv.ParseInt(os.Getenv("WAT_POOL_BACKLOG_BYTES"), 10, 64); err == nil && n > 0 {
		return n
	}
	if os.Getenv("WAT_POOL_BACKLOG") != "" {
		return 1 << 62
	}
	return 64 << 10
}()

// full: the connection's queue holds poolBacklog packets or poolBacklogBytes bytes.
func (pc *poolConn) full() bool { return len(pc.q) >= poolBacklog || pc.qb.Load() >= poolBacklogBytes }

// Express lane (3.0.0). With 3 or more connections, bulk packets (pinned to a stream's connection) stay off the
// pool's first connection, so interactive packets, datagrams and ack-only packets, which take the least-queued
// connection, always find one with a short queue: under a bulk transfer every connection used to hold a full
// queue, and a ping or a game packet waited behind it. WAT_NO_EXPRESS=1 turns it off (A/B).
var poolExpress = os.Getenv("WAT_NO_EXPRESS") == ""

// expressSkip is how many leading connections bulk must avoid: 1 with the express lane on and 3+ connections.
func expressSkip(n int) int {
	if poolExpress && n >= 3 {
		return 1
	}
	return 0
}

// backlogged reports whether even the least-queued usable conn already holds poolBacklog packets. Over a lossy path
// the pool's TCP connections stall in their own retransmits, their sockets stop taking data, and the queues fill;
// before 2.4.18 the session kept sending, Send dropped the overflow, and each drop came back as a "loss" ~400 ms later
// (field 2026-10-16, Kharej -> Iran: 61k such losses in 4x200 MB, ~20 MB/s where bare TCP did 78). Holding new data
// while the queues are full turns those drops into backpressure. Since 3.0.0 no conn at all holds as well (see
// TCPPoolClient.Backlogged): the reverse listener and a server whose client is reconnecting no longer drop datagrams.
func backlogged(conns []*poolConn) bool {
	return backloggedTrusted(conns, nil)
}

func backloggedTrusted(conns []*poolConn, ts *trustedIPs) bool {
	if k := expressSkip(len(conns)); k > 0 { // bulk cannot use the express lane, so its room does not count
		if full, live := backlogOfTrusted(conns[k:], ts); live {
			return full
		}
	}
	full, _ := backlogOfTrusted(conns, ts)
	return full
}

// backlogOf: every live conn's queue is full (judged by the unstalled ones while any is), and whether any conn is live.
func backlogOf(conns []*poolConn) (full, live bool) {
	return backlogOfTrusted(conns, nil)
}

func backlogOfTrusted(conns []*poolConn, ts *trustedIPs) (full, live bool) {
	now := time.Now().UnixNano()
	n, unstalled, free, freeAny := 0, 0, false, false
	for _, pc := range conns {
		if pc == nil || (ts != nil && !trustedHas(ts, pc.ip)) {
			continue
		}
		select {
		case <-pc.done:
			continue
		default:
		}
		n++
		room := !pc.full()
		freeAny = freeAny || room
		if pc.suspect.Load() || pc.stalledFor(now) > poolStall {
			continue
		}
		unstalled++
		free = free || room
	}
	if n == 0 {
		return true, false
	}
	if unstalled == 0 { // every conn is stalled: judge by the shortest queue, as leastQueued does
		return !freeAny, true
	}
	return !free, true
}

// pickConn chooses the connection for one packet on the server side: a pinned (bulk) lane takes its stream's
// connection, or the least-queued one, both outside the express lane; everything else the least-queued of all.
func pickConn(conns []*poolConn, lane, start int) *poolConn {
	return pickConnTrusted(conns, lane, start, nil)
}

func pickConnTrusted(conns []*poolConn, lane, start int, ts *trustedIPs) *poolConn {
	return pickConnTrustedAt(conns, lane, start, ts, time.Now().UnixNano())
}

// expressAffinityBytes: pure interactive/ACK packets (lane == ExpressLane) on a direct pinned pool stay on
// the express connection (conns[0]) while it received traffic within 2 s and holds < 16 KB queued. Gating on
// ExpressLane leaves unpinned CDN pools (e.g. WS) free to spread across all connections, and requiring recent
// rx prevents sticking to an old half-open socket after a blackhole redial (4.6.7).
const (
	expressAffinityBytes = 16 << 10
	expressAliveWindow   = int64(2 * time.Second)
)

func pickConnTrustedAt(conns []*poolConn, lane, start int, ts *trustedIPs, now int64) *poolConn {
	if lane >= PinLaneBase && len(conns) > 0 { // a stable order, so a stream keeps its connection
		bulk := conns[expressSkip(len(conns)):] // bulk keeps off the express lane (3.0.0)
		if pc := pinnedConnTrustedAt(bulk, lane, ts, now); pc != nil {
			return pc
		}
		if pc := leastQueuedTrustedAt(bulk, start, ts, now); pc != nil {
			return pc
		}
	} else if lane == ExpressLane && expressSkip(len(conns)) > 0 {
		if pc := conns[0]; pc != nil && (ts == nil || trustedHas(ts, pc.ip)) &&
			!pc.suspect.Load() && pc.stalledFor(now) <= poolStall &&
			now-pc.lastRx.Load() < expressAliveWindow &&
			pc.qb.Load() < expressAffinityBytes && !pc.full() {
			select {
			case <-pc.done:
			default:
				return pc
			}
		}
	}
	return leastQueuedTrustedAt(conns, start, ts, now)
}

// leastQueued picks the live conn with the shortest queue; start rotates so ties spread.
func leastQueued(conns []*poolConn, start int) *poolConn {
	return leastQueuedTrusted(conns, start, nil)
}

func leastQueuedTrusted(conns []*poolConn, start int, ts *trustedIPs) *poolConn {
	return leastQueuedTrustedAt(conns, start, ts, time.Now().UnixNano())
}

func leastQueuedTrustedAt(conns []*poolConn, start int, ts *trustedIPs, now int64) *poolConn {
	var best, any *poolConn
	bl, al := int64(1<<62), int64(1<<62)
	var stuck []*poolConn
	for i := range conns {
		pc := conns[(start+i)%len(conns)]
		if pc == nil || (ts != nil && !trustedHas(ts, pc.ip)) {
			continue
		}
		select {
		case <-pc.done:
			continue
		default:
		}
		l := pc.qb.Load() // bytes, not packets: an ack and a 16 KB payload do not weigh the same (3.0.0)
		if l < al {
			any, al = pc, l
		}
		if d := pc.stalledFor(now); d > poolStall {
			if d > poolStallKill {
				stuck = append(stuck, pc)
			}
			continue
		}
		if pc.suspect.Load() {
			continue
		}
		if l < bl {
			best, bl = pc, l
		}
	}
	if best == nil { // every conn is stalled: the whole path is slow, not one edge
		// ...unless every one has made no progress for poolStallKill: then the sockets are dead, and the kernel would
		// keep retransmitting on them for ~15 min (tcp_retries2) while the session sits in a blackout (prod 2026-10-26).
		// Close the stuck ones so the client slots redial; a stalled conn below that age may still recover.
		for _, pc := range stuck {
			go pc.fail()
		}
		if any != nil && !slices.Contains(stuck, any) {
			return any
		}
		return nil
	}
	for _, pc := range stuck { // a healthy conn exists: drop the stuck ones so the client redials them
		go pc.fail()
	}
	return best
}

// ---------------------------------------------------------------- client

// PoolDialFunc opens one raw connection to the server (plain TCP or TLS).
type PoolDialFunc func(ctx context.Context) (net.Conn, error)

// TCPPoolClient is the client PacketIO over a pool of framed connections. The lane is ignored.
type TCPPoolClient struct {
	PoolMeter
	dial       func(ctx context.Context, slot int) (net.Conn, error)
	hook       atomic.Pointer[func(ctx context.Context, slot int, inner func(context.Context, int) (net.Conn, error)) (net.Conn, error)] // SetDialHook, wraps dial (fake-SNI)
	tlsFn      func() (string, string, bool)                                                                                             // TLS fingerprint, mode and ECH state, nil for non-TLS carriers
	noDirect   bool                                                                                                                      // HTTP carrier: keep 4 KB MTU unless wrapped in ReverseDialRaw (3.3.8)
	ps         *peerSet
	peer       poolAddr
	peerCached atomic.Pointer[net.Addr] // pre-boxed net.Addr for Recv/recvBatch (0 allocs per packet)
	remIP      atomic.Value             // string: remote IP of the newest connection
	id         [8]byte
	slots      []atomic.Pointer[poolConn]
	rx         chan poolRx
	prevSlab   *rxSlab     // owned by Recv goroutine: released on the next Recv call
	prevSlabs  [16]*rxSlab // owned by Recv goroutine: released on the next recvBatch call
	prevSlabN  int
	done       chan struct{}
	ctx        context.Context
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	rr         atomic.Uint32
	once       sync.Once

	keepSlow   atomic.Bool                // never close a connection for delivering below its share (SetKeepSlow)
	maxBackoff atomic.Int64               // cap of the redial backoff in ns (0: poolBackoffMax)
	rotate     atomic.Int64               // churn: recycle a healthy connection after this many ns (0: off, SetRotate)
	rotBytes   atomic.Int64               // churn: also recycle after this many bytes handed to the sockets (0: off)
	logf       atomic.Pointer[dialLogger] // optional, see SetDialLog
	logMu      sync.Mutex
	lastLog    time.Time // last failure line
	failing    bool      // a failure was logged and no connection came up since

	outerIP string // gre-tcp / ipip-tcp: the server's address outside the device, shown instead of the inner one
	onClose func() // runs at the end of Close

	obf    atomic.Pointer[obfsCfg] // SetObfs: hello v2 parameters (nil: the plain 8-byte pool id)
	v2     atomic.Bool             // the next connections open with hello v2 (flipped by mimicWatch against an older listener)
	lastRx atomic.Int64            // unix ns of the last packet received (mimicWatch)
	upAt   atomic.Int64            // unix ns of the last connection that came up
}

// obfsCfg is the hello v2 setup, published as one pointer so the slot goroutines started by the constructor never
// read a half-written value.
type obfsCfg struct {
	key []byte
	sni string
}

// SetObfs makes every new connection open with the TLS-shaped hello v2 and mask its frame lengths (see tcp_mimic.go),
// keyed by psk and naming sni (empty: www.cloudflare.com). Call it right after the pool is built, before traffic.
func (c *TCPPoolClient) SetObfs(psk []byte, sni string) {
	c.setObfs(&obfsCfg{key: psk, sni: sni})
}

func (c *TCPPoolClient) setObfs(o *obfsCfg) {
	c.obf.Store(o)
	c.v2.Store(true)
	c.wg.Add(1)
	go c.mimicWatch()
}

// mimicWatch falls back to the 8-byte pool id when connections come up but the listener never answers (an older
// version reads the long hello as garbage and stays silent), and tries hello v2 again if the plain one is not answered
// either, so a listener that is simply down or upgraded later is found again.
func (c *TCPPoolClient) mimicWatch() {
	defer c.wg.Done()
	t := time.NewTicker(max(mimicFallback/4, 50*time.Millisecond))
	defer t.Stop()
	since := time.Now()
	for {
		select {
		case <-c.done:
			return
		case now := <-t.C:
			if c.upAt.Load() < since.UnixNano() {
				continue // nothing connected in this mode yet: not the hello's fault
			}
			ref, limit := since, mimicFallback
			if last := c.lastRx.Load(); last > since.UnixNano() {
				ref, limit = time.Unix(0, last), mimicLater
			}
			if now.Sub(ref) <= limit {
				continue
			}
			c.v2.Store(!c.v2.Load())
			since = now
			for i := range c.slots {
				if pc := c.slots[i].Load(); pc != nil {
					pc.fail() // the slot redials with the other hello
				}
			}
		}
	}
}

// SetDialHook wraps the pool's dial function (from the next redial on): the fake-SNI layer of the tcp and tls
// carriers uses it to inject its packet into every connection the pool opens. Safe at any time.
func (c *TCPPoolClient) SetDialHook(hook func(ctx context.Context, slot int, inner func(context.Context, int) (net.Conn, error)) (net.Conn, error)) {
	p := hook
	c.hook.Store(&p)
}

// dialer returns the dial function the slots use: the hook, if set, wrapped around dial.
func (c *TCPPoolClient) dialer() func(ctx context.Context, slot int) (net.Conn, error) {
	if h := c.hook.Load(); h != nil {
		return func(ctx context.Context, slot int) (net.Conn, error) { return (*h)(ctx, slot, c.dial) }
	}
	return c.dial
}

// TCPClientOptions configures client dial parameters (source IP binding, dial hook).
type TCPClientOptions struct {
	LocalAddr net.Addr
	CC        *TCPCC
	DialHook  func(ctx context.Context, slot int, inner func(context.Context, int) (net.Conn, error)) (net.Conn, error)
}

// NewTCPPoolClient dials conns (0 = DefaultPoolConns) TCP connections to host:port in the background; Send drops
// until the first one is up, which the session treats as loss.
//
// peer may hold several comma-separated addresses: slot i dials address i%n (see peerSet).
func NewTCPPoolClient(peer string, conns int) (*TCPPoolClient, error) {
	return NewTCPPoolClientOptions(peer, conns, TCPClientOptions{})
}

// NewTCPPoolClientOptions is NewTCPPoolClient with custom TCPClientOptions (e.g. LocalAddr for multi-WAN bonding).
func NewTCPPoolClientOptions(peer string, conns int, opt TCPClientOptions) (*TCPPoolClient, error) {
	addrs, err := SplitPeers(peer)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: 5 * time.Second, LocalAddr: opt.LocalAddr}
	return newSlotClient(opt.CC, addrs, conns, func(ctx context.Context, addr string) (net.Conn, error) {
		return d.DialContext(ctx, "tcp", addr)
	}, opt.DialHook)
}

// newSlotClient is a pool client whose slots spread over addrs; dial opens one connection to one address. A slot
// tries its home address first, then the others at once, and the pool's redial backoff only applies when all failed.
func newSlotClient(cc *TCPCC, addrs []string, conns int, dial func(ctx context.Context, addr string) (net.Conn, error), hook ...func(ctx context.Context, slot int, inner func(context.Context, int) (net.Conn, error)) (net.Conn, error)) (*TCPPoolClient, error) {
	ps := newPeerSet(addrs)
	c, err := newSlotPoolClientInit(func(ctx context.Context, slot int) (net.Conn, error) {
		var last error
		for _, i := range ps.order(slot) {
			if ctx.Err() != nil {
				break
			}
			conn, err := dial(ctx, addrs[i])
			ps.mark(i, err == nil)
			if err == nil {
				return conn, nil
			}
			last = err
		}
		if last == nil {
			last = ctx.Err()
		}
		return nil, last
	}, conns, func(c *TCPPoolClient) {
		c.ps, c.cc = ps, cc
		if len(hook) > 0 && hook[0] != nil {
			c.SetDialHook(hook[0])
		}
	})
	return c, err
}

// TLSInfo reports the TLS fingerprint in use and whether the newest connection used ECH (ok false: not a TLS carrier).
func (c *TCPPoolClient) TLSInfo() (fp, mode string, ech bool, ok bool) {
	if c.tlsFn == nil {
		return "", "", false, false
	}
	fp, mode, ech = c.tlsFn()
	return fp, mode, ech, true
}

// Edges reports the health of each peer address (nil for a client built without addresses).
func (c *TCPPoolClient) Edges() []EdgeStat {
	if c.ps == nil {
		return nil
	}
	return c.ps.edges()
}

func newSlotPoolClientInit(dial func(ctx context.Context, slot int) (net.Conn, error), conns int, initFn func(*TCPPoolClient)) (*TCPPoolClient, error) {
	if conns <= 0 {
		conns = HostProfile().DefaultPoolConns
	}
	if conns > poolMaxConns {
		conns = poolMaxConns
	}
	c := &TCPPoolClient{dial: dial, slots: make([]atomic.Pointer[poolConn], conns),
		rx: make(chan poolRx, poolRxQueue), done: make(chan struct{})}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	if _, err := crand.Read(c.id[:]); err != nil {
		c.cancel()
		return nil, err
	}
	c.peer = poolAddr{key: "server"}
	var initPeer net.Addr = c.peer
	c.peerCached.Store(&initPeer)
	if initFn != nil {
		initFn(c)
	}
	for i := range c.slots {
		c.wg.Add(1)
		go c.slotLoop(i)
	}
	c.wg.Add(1)
	go c.healthLoop()
	return c, nil
}

// healthLoop closes a connection that delivers far below its share (see judgeSlow); its slot redials it.
func (c *TCPPoolClient) healthLoop() {
	defer c.wg.Done()
	t := time.NewTicker(poolSlowEvery)
	defer t.Stop()
	conns := make([]*poolConn, len(c.slots))
	for {
		select {
		case <-c.done:
			return
		case now := <-t.C:
			// A socket whose write has made no progress for poolStallKill is dead for our purposes. leastQueued closes
			// such a conn only when a packet is sent, and a backlogged session sends nothing: when every conn stalls
			// at once (prod 2026-10-26) this sweep is what frees the slots to redial (3.0.1).
			for i := range c.slots {
				pc := c.slots[i].Load()
				conns[i] = pc
				if pc != nil && pc.stalledFor(now.UnixNano()) > poolStallKill {
					pc.fail()
				}
			}
			sweepBlackholes(conns)
			// churn (2.8.0): recycle the connections that hit their budget. At most one per tick, oldest first,
			// so a recycle never lands in the same tick as a slow-connection kill (two closures in one tick halve
			// the judged traffic at once and read as one coordinated event) and the per-connection share the
			// slow check judges against stays honest while a slot redials.
			if rd := time.Duration(c.rotate.Load()); rd > 0 || c.rotBytes.Load() > 0 {
				if pc := c.rotatePick(now); pc != nil {
					pc.fail() // the slot redials it; in-flight datagrams are resent like any death
					continue  // one closure per tick: the guarantee above covers the slow kill too
				}
			}
			if c.keepSlow.Load() {
				continue
			}
			if pc := judgeSlow(conns, now); pc != nil {
				c.slow.Add(1)
				pc.fail()
			}
		}
	}
}

const (
	poolBackoffMax = 3 * time.Second
	poolLogEvery   = 5 * time.Minute
)

type dialLogger struct {
	name string
	f    func(string, ...any)
}

// SetDialLog makes the client report failed dials: the first one, then at most one per few minutes (all slots
// together), and a line when a connection comes up again. name tags the lines (the carrier). Safe at any time.
func (c *TCPPoolClient) SetDialLog(name string, f func(string, ...any)) {
	if f != nil {
		c.logf.Store(&dialLogger{name, f})
	}
}

// SetMaxBackoff caps the redial backoff (default 3 s); a dialer whose far end may simply not be listening wants
// longer, so it neither hammers the peer nor fills the log.
func (c *TCPPoolClient) SetMaxBackoff(d time.Duration) { c.maxBackoff.Store(int64(d)) }

func (c *TCPPoolClient) backoffCap() time.Duration {
	if n := c.maxBackoff.Load(); n > 0 {
		return time.Duration(n)
	}
	return poolBackoffMax
}

func (c *TCPPoolClient) noteFail(err error) {
	l := c.logf.Load()
	if l == nil {
		return
	}
	c.logMu.Lock()
	defer c.logMu.Unlock()
	if now := time.Now(); !c.failing || now.Sub(c.lastLog) >= poolLogEvery {
		c.lastLog = now
		c.failing = true
		l.f("%s: cannot connect (%v); retrying with backoff, next report in %v", l.name, err, poolLogEvery)
	}
}

func (c *TCPPoolClient) noteUp() {
	l := c.logf.Load()
	if l == nil {
		return
	}
	c.logMu.Lock()
	was := c.failing
	c.failing = false
	c.logMu.Unlock()
	if was {
		l.f("%s: connected", l.name)
	}
}

func (c *TCPPoolClient) peerAddr() net.Addr {
	if p := c.peerCached.Load(); p != nil {
		return *p
	}
	return c.peer
}

func (c *TCPPoolClient) sleep(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-c.done:
		return false
	}
}

func (c *TCPPoolClient) push(p []byte, slab *rxSlab) bool {
	if c.obf.Load() != nil {
		c.lastRx.Store(time.Now().UnixNano())
	}
	select {
	case c.rx <- poolRx{p: p, slab: slab}:
		return true
	case <-c.done:
		return false
	}
}

func (c *TCPPoolClient) slotLoop(i int) {
	defer c.wg.Done()
	backoff := 100 * time.Millisecond
	// 3.0.0: the first dial of every slot but slot 0 waits 50-250 ms, so a pool does not open N connections in the
	// same millisecond (a burst of identical handshakes is easy to fingerprint); slot 0 keeps startup fast.
	if i > 0 && !c.sleep(time.Duration(50+mrand.IntN(201))*time.Millisecond) {
		return
	}
	for {
		select {
		case <-c.done:
			return
		default:
		}
		conn, err := c.dialer()(c.ctx, i)
		var txm, rxm *chacha20.Cipher
		if err == nil {
			hello := c.id[:]
			if o := c.obf.Load(); o != nil && c.v2.Load() {
				if h, t, r, herr := buildMimicHello(o.key, o.sni, c.id); herr == nil {
					hello, txm, rxm = h, t, r
				}
			}
			conn.SetWriteDeadline(time.Now().Add(poolHelloWait))
			_, err = conn.Write(hello)
			conn.SetWriteDeadline(time.Time{})
			if err != nil {
				conn.Close()
			}
		}
		if err != nil {
			c.noteFail(err)
			if !c.sleep(backoff) {
				return
			}
			backoff = min(backoff*2, c.backoffCap())
			continue
		}
		c.noteUp()
		var rip string
		if ra, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
			rip = ra.IP.String()
		} else if conn.RemoteAddr() != nil {
			rip = addrIP(conn.RemoteAddr())
		}
		if c.outerIP != "" {
			rip = c.outerIP
		}
		if rip != "" {
			if prev, _ := c.remIP.Load().(string); prev != rip {
				c.remIP.Store(rip)
				var a net.Addr = poolAddr{key: c.peer.key, ip: rip}
				c.peerCached.Store(&a)
			}
		}
		pc := c.newConn(conn)
		pc.txm, pc.rxm = txm, rxm
		c.upAt.Store(time.Now().UnixNano())
		if rd := time.Duration(c.rotate.Load()); rd > 0 || c.rotBytes.Load() > 0 {
			b := rollRotate(rd, c.rotBytes.Load())
			pc.rot.Store(&b)
		}
		c.slots[i].Store(pc)
		select { // Close may have swept the slots just before the Store
		case <-c.done:
			pc.fail()
		default:
		}
		t0 := time.Now()
		pc.serve(&c.wg, c.push)
		c.slots[i].Store(nil)
		if time.Since(t0) > time.Second {
			backoff = 100 * time.Millisecond
		}
		if !c.sleep(backoff) {
			return
		}
		backoff = min(backoff*2, c.backoffCap())
	}
}

// Send copies p into the chosen connection's queue.
func (c *TCPPoolClient) Send(p []byte, path int) error {
	select {
	case <-c.done:
		return net.ErrClosed
	default:
	}
	c.sendOne(p, path, time.Now().UnixNano())
	return nil
}

// SendBatch amortizes the done check and time.Now() syscall across a full pump batch (4.6.5).
func (c *TCPPoolClient) SendBatch(ps [][]byte, lanes []int) error {
	select {
	case <-c.done:
		return net.ErrClosed
	default:
	}
	now := time.Now().UnixNano()
	for i, p := range ps {
		lane := 0
		if i < len(lanes) {
			lane = lanes[i]
		}
		c.sendOne(p, lane, now)
	}
	return nil
}

func (c *TCPPoolClient) sendOne(p []byte, path int, now int64) {
	// inline the snapshot: the pump calls this thousands of times a second and the old
	// make()+copy per packet was pure GC pressure (audit 2026-10-22, transport #4).
	// pinnedConn and leastQueued keep their slice form for the server/tests; here the
	// selection is written out against c.slots directly.
	var pc *poolConn
	skip := 0
	if path >= PinLaneBase {
		skip = expressSkip(len(c.slots)) // bulk keeps off the express lane
	}
	if path >= PinLaneBase && len(c.slots) > skip { // pinned first, exactly like pinnedConn
		if cand := c.slots[skip+(path-PinLaneBase)%(len(c.slots)-skip)].Load(); cand != nil &&
			!cand.full() && !cand.suspect.Load() && cand.stalledFor(now) <= poolStall {
			select {
			case <-cand.done:
			default:
				pc = cand
			}
		}
	} else if path == ExpressLane && expressSkip(len(c.slots)) > 0 {
		if cand := c.slots[0].Load(); cand != nil &&
			!cand.suspect.Load() && cand.stalledFor(now) <= poolStall &&
			now-cand.lastRx.Load() < expressAliveWindow &&
			cand.qb.Load() < expressAffinityBytes && !cand.full() {
			select {
			case <-cand.done:
			default:
				pc = cand
			}
		}
	}
	// leastQueued: rotate start, prefer unstalled and non-suspect, then shortest queue. Bulk first looks outside the
	// express lane, then at every conn, so it still has a way out while the other slots dial (as pickConn on the server).
	for from := skip; pc == nil && from >= 0; from-- {
		start := int(c.rr.Add(1))
		var best, any *poolConn
		bl, al := int64(1<<62), int64(1<<62)
		for i := range c.slots {
			k := (start + i) % len(c.slots)
			if k < from {
				continue
			}
			cand := c.slots[k].Load()
			if cand == nil {
				continue
			}
			select {
			case <-cand.done:
				continue
			default:
			}
			l := cand.qb.Load()
			if !cand.suspect.Load() && cand.stalledFor(now) <= poolStall && l < bl {
				best, bl = cand, l
			}
			if l < al {
				any, al = cand, l
			}
		}
		if best == nil {
			pc = any // every conn stalled: judge by the shortest queue, as leastQueued does
		} else {
			pc = best
		}
	}
	if pc != nil {
		pc.enqueueFramed(p) // full queue: drop, the session repairs it
	}
}

// rotateBudget is the jittered lifetime/byte budget of one pool connection (SetRotate). Every recycle rolls a
// fresh one, so no two connections share a period.
type rotateBudget struct {
	at    time.Time
	bytes int64
}

// rollRotate jitters the base budget: ±40 % on time, ±25 % on bytes (RESEARCH.md part 3 §2: a fixed reconnect period
// is itself a fingerprint). Floors: 10 s / 1 MB, so a bad roll cannot hot-loop the redialer.
func rollRotate(base time.Duration, baseBytes int64) rotateBudget {
	b := rotateBudget{}
	if base > 0 {
		j := time.Duration(float64(base) * (0.6 + 0.8*jitter01()))
		if j < 10*time.Second {
			j = 10 * time.Second
		}
		b.at = time.Now().Add(j)
	}
	if baseBytes > 0 {
		j := int64(float64(baseBytes) * (0.75 + 0.5*jitter01()))
		if j < 1<<20 {
			j = 1 << 20
		}
		b.bytes = j
	}
	return b
}

// jitter01 is a uniform [0,1) jitter source (spread, not secrecy: crypto strength is not needed).
func jitter01() float64 {
	var b [8]byte
	_, _ = crand.Read(b[:])
	return float64(binary.LittleEndian.Uint64(b[:])>>11) / (1 << 53)
}

// rotateDue reports whether the connection hit its churn budget. bytes is a byte budget compared against the
// bytes handed to the socket (2.8.1: it was datagram count, which at the default 4096-byte MTU ran the byte
// axis ~256x late and under a larger -mtu far too early — the budget's unit is bytes and so is the counter's).
func (pc *poolConn) rotateDue(now time.Time) bool {
	b := pc.rot.Load()
	if b == nil {
		return false
	}
	if !b.at.IsZero() && now.After(b.at) {
		return true
	}
	return b.bytes > 0 && int64(pc.txSize.Load()) >= b.bytes
}

// SetKeepSlow turns off the slow-connection check for a direct path (see TCPPoolServer.SetKeepSlow).
func (c *TCPPoolClient) SetKeepSlow(v bool) { c.keepSlow.Store(v) }

// rotatePick returns the oldest live connection that is due for its churn recycle (nil when none is, or when the
// recycle would strip the pool's last usable connection). At most one per health tick: a redial gap is invisible
// to the session (it resends like any connection death) but two closures in one tick halve the pool at once, and
// the slow check's per-connection share judgement reads better on a pool that loses one connection at a time.
func (c *TCPPoolClient) rotatePick(now time.Time) *poolConn {
	usable := 0
	for i := range c.slots {
		if pc := c.slots[i].Load(); pc != nil && !pc.full() && pc.stalledFor(now.UnixNano()) <= poolStall {
			select {
			case <-pc.done:
			default:
				usable++
			}
		}
	}
	if usable <= 1 { // never strip the last usable conn: on a 1-slot pool every recycle is a full outage
		return nil
	}
	var best *poolConn
	for i := range c.slots {
		pc := c.slots[i].Load()
		if pc == nil {
			continue
		}
		select {
		case <-pc.done:
			continue
		default:
		}
		if pc.rotateDue(now) && (best == nil || pc.born.Before(best.born)) {
			best = pc
		}
	}
	return best
}

// SetRotate turns on connection churn (2.8.0): a healthy pool connection is recycled after d, or after bytes
// handed to its socket (whichever comes first), so no long-lived flow presents a months-stable
// lifetime x volume profile to a behavioral classifier (RESEARCH.md part 3, bbs #649: lifetime is the strongest
// real-world tell). Each connection's budget is jittered ±40 % in time and ±25 % in count and re-rolled on every recycle,
// so the redials do not line up into a synchronized, fingerprintable period. Recycling closes one connection at
// a moment the pool picks itself: the session treats it like any connection death (in-flight datagrams are
// resent), and the slot redials immediately. d <= 0 and bytes <= 0 disable their axis. Client side only.
func (c *TCPPoolClient) SetRotate(d time.Duration, bytes int64) {
	c.rotate.Store(int64(d))
	c.rotBytes.Store(bytes)
}

// Backlogged reports whether the pool's send queues are full (Backlogger).
// Since 3.0.0 a client pool with no live connection counts as backlogged too: Send would drop the packet, and a
// datagram (UDP forwarding) is never repaired, so every datagram sent while the pool (re)connected was lost (the first
// datagram of each new session on loopback; HTTP carriers in the field, whose connections churn). Holding is safe:
// acks and pings still go out (and are dropped), stream data waits in the session where no loss timer runs.
func (c *TCPPoolClient) Backlogged() bool {
	if k := expressSkip(len(c.slots)); k > 0 { // as backlogged(): bulk's room is outside the express lane
		if full, live := c.backlogFrom(k); live {
			return full
		}
	}
	full, _ := c.backlogFrom(0)
	return full
}

// backlogFrom is backlogOf over c.slots[from:], inline: no per-tick allocation on the 1 kHz pump path (audit 2026-10-22).
func (c *TCPPoolClient) backlogFrom(from int) (full, live bool) {
	now := time.Now().UnixNano()
	n, unstalled, free, freeAny := 0, 0, false, false
	for i := from; i < len(c.slots); i++ {
		pc := c.slots[i].Load()
		if pc == nil {
			continue
		}
		select {
		case <-pc.done:
			continue
		default:
		}
		n++
		room := !pc.full()
		freeAny = freeAny || room
		if pc.suspect.Load() || pc.stalledFor(now) > poolStall {
			continue
		}
		unstalled++
		free = free || room
	}
	if n == 0 {
		return true, false
	}
	if unstalled == 0 {
		return !freeAny, true
	}
	return !free, true
}

// Clone returns a new pool client to the same peer(s) with the same dial function, and with it the same TLS engine
// (fingerprint, ECH state and cache) and the same per-address health, but its own connections and its own random
// pool id, so the server sees an independent pool. The clone's slot i dials as slot i+slotOffset of the original
// would, which moves its starting edge on a multi-address -peer. (-sessions N, client only, 2.3.0.)
func (c *TCPPoolClient) Clone(slotOffset int) (*TCPPoolClient, error) {
	return newSlotPoolClientInit(func(ctx context.Context, slot int) (net.Conn, error) {
		return c.dial(ctx, slot+slotOffset)
	}, len(c.slots), func(n *TCPPoolClient) {
		n.ps, n.tlsFn, n.noDirect, n.outerIP, n.cc = c.ps, c.tlsFn, c.noDirect, c.outerIP, c.cc
		n.hook.Store(c.hook.Load()) // the fake-SNI wrapper rides along, like every other dial-path setting
		if o := c.obf.Load(); o != nil {
			n.setObfs(o) // -tcp-mimic: the clone's connections must look like TLS too
		}
		n.keepSlow.Store(c.keepSlow.Load())
		n.maxBackoff.Store(c.maxBackoff.Load())
		n.rotate.Store(c.rotate.Load())
		n.rotBytes.Store(c.rotBytes.Load())
		if l := c.logf.Load(); l != nil {
			n.logf.Store(l)
		}
	})
}

func (c *TCPPoolClient) releasePrevSlabs() {
	if c.prevSlab != nil {
		c.prevSlab.put()
		c.prevSlab = nil
	}
	for i := 0; i < c.prevSlabN; i++ {
		c.prevSlabs[i].put()
		c.prevSlabs[i] = nil
	}
	c.prevSlabN = 0
}

func (c *TCPPoolClient) releaseBatch() { c.releasePrevSlabs() }

func (c *TCPPoolClient) Recv() ([]byte, int, net.Addr, error) {
	c.releasePrevSlabs()
	select {
	case r := <-c.rx:
		c.prevSlab = r.slab
		return r.p, 0, c.peerAddr(), nil
	case <-c.done:
		return nil, 0, nil, net.ErrClosed
	}
}

func (c *TCPPoolClient) recvBatch(dst []rxItem) (int, error) {
	c.releasePrevSlabs()
	limit := min(len(dst), len(c.prevSlabs))
	select {
	case r := <-c.rx:
		peer := c.peerAddr()
		dst[0] = rxItem{p: r.p, src: peer}
		c.prevSlabs[0] = r.slab
		n := 1
		for n < limit {
			select {
			case r = <-c.rx:
				dst[n] = rxItem{p: r.p, src: peer}
				c.prevSlabs[n] = r.slab
				n++
			default:
				c.prevSlabN = n
				return n, nil
			}
		}
		c.prevSlabN = n
		return n, nil
	case <-c.done:
		return 0, net.ErrClosed
	}
}

func (c *TCPPoolClient) recvSlab() ([]byte, *rxSlab, int, net.Addr, error) {
	select {
	case r := <-c.rx:
		return r.p, r.slab, 0, c.peerAddr(), nil
	case <-c.done:
		return nil, nil, 0, nil, net.ErrClosed
	}
}

// Conns reports how many pool connections are currently up.
func (c *TCPPoolClient) Conns() int {
	n := 0
	for i := range c.slots {
		if c.slots[i].Load() != nil {
			n++
		}
	}
	return n
}

// CopiesOnSend: Send always copies p into a pooled packet buffer before enqueueing, so the session can recycle its
// sealed output buffer in its lock-free L1 outStack immediately after Send returns.
func (c *TCPPoolClient) CopiesOnSend() bool { return true }

func (c *TCPPoolClient) SetPeer(net.Addr) {}

func (c *TCPPoolClient) Profile() Profile {
	p := poolProfile
	p.NoDirect = c.noDirect
	return p
}

func (c *TCPPoolClient) Close() error {
	c.once.Do(func() {
		close(c.done)
		c.cancel()
		for i := range c.slots {
			if pc := c.slots[i].Load(); pc != nil {
				pc.fail()
			}
		}
		c.wg.Wait()
		if c.onClose != nil {
			c.onClose()
		}
		for {
			select {
			case r := <-c.rx:
				r.slab.put()
			default:
				return
			}
		}
	})
	return nil
}

// ---------------------------------------------------------------- server

// TCPPoolServer is the server RawIO: one listener, many pools. Recv's src and SendTo's dst are poolAddr values.
type TCPPoolServer struct {
	PoolMeter
	ln        net.Listener
	rx        chan rxPkt
	prevSlab  *rxSlab     // owned by Recv goroutine when external callers use Recv() directly
	prevSlabs [16]*rxSlab // owned by Recv goroutine: released on the next recvBatch call
	prevSlabN int
	done      chan struct{}
	wg        sync.WaitGroup
	rr        atomic.Uint32
	once      sync.Once
	mu        sync.RWMutex
	pools     map[string]map[*poolConn]struct{}
	ordered   map[string][]*poolConn // the same pools in born order, kept under mu by add/remove for the hot SendTo
	all       map[net.Conn]struct{}  // every accepted conn, so Close also reaches ones still in their hello
	perIP     map[string]int         // accepted conns per remote IP (anti-DoS cap; owned by mu)
	merge     atomic.Bool            // reverse mode: every conn joins one pool whatever its hello id says
	keep      atomic.Bool            // never close a connection for delivering below its share (SetKeepSlow)
	lnClosed  atomic.Bool            // StopListen (3.5.0): listener closed on purpose; acceptLoop exits, conns live
	obfKey    atomic.Pointer[[]byte] // SetObfs: PSK that lets the listener recognise hello v2 (nil: only the plain pool id)
	noDirect  bool                   // HTTP carrier: keep 4 KB MTU unless wrapped in ReverseListenIO (3.3.8)
	outerIP   atomic.Pointer[string] // gre-tcp / ipip-tcp: the client's address outside the device, shown instead of the inner one
	onClose   func()                 // runs at the end of Close

	// Reverse merge mode: source IPs whose connections delivered a packet the session authenticated. SendTo only
	// writes to those, so an unauthenticated dialer can neither receive the tunnel's packets nor hold it hostage.
	trustMu     sync.Mutex
	trusted     atomic.Pointer[trustedIPs]
	trustLive   atomic.Bool // a connection from a trusted address is up; see trustNow
	sweepNeeded atomic.Bool // set on add/addTrustedIP; cleared once sweepUntrusted finds zero untrusted conns (4.6.6)
}

type trustedIPs []string

const (
	maxTrustedIPs  = 8
	poolTrustGrace = 5 * time.Second // a new conn gets this long to deliver an authenticated packet before it is reaped
)

// SetObfs lets the listener accept hello v2 (tcp_mimic.go) next to the plain 8-byte pool id, which it tells apart by the
// first five bytes. A connection that starts like a hello v2 but does not verify is closed without an answer.
func (s *TCPPoolServer) SetObfs(psk []byte) { s.obfKey.Store(&psk) }

// addTrustedIP pins one source address that delivered an authenticated session packet (reverse merge mode only). The
// list is small and FIFO-bounded so a peer whose egress address changes keeps working.
func (s *TCPPoolServer) addTrustedIP(ip string) {
	if ip == "" {
		return
	}
	if cur := s.trusted.Load(); cur != nil && trustedHas(cur, ip) {
		return
	}
	s.trustMu.Lock()
	defer s.trustMu.Unlock()
	cur := s.trusted.Load()
	if cur != nil && trustedHas(cur, ip) {
		return
	}
	var ips trustedIPs
	if cur != nil {
		ips = *cur
	}
	if len(ips) >= maxTrustedIPs {
		ips = ips[1:]
	}
	list := make(trustedIPs, 0, len(ips)+1) // a fresh slice: ipTrusted reads the stored one without a lock
	list = append(list, ips...)
	list = append(list, ip)
	s.trusted.Store(&list)
	s.trustLive.Store(true)
	s.sweepNeeded.Store(true)
}

// trustNow is the list that restricts the reverse pool, nil while no connection from a trusted address is up: then every
// connection is as good as before the first authenticated packet. Until 5.0.2 the list held forever, so a server that
// came back from another address got no packet it could answer and stayed locked out until this side restarted.
func (s *TCPPoolServer) trustNow() *trustedIPs {
	if !s.trustLive.Load() {
		return nil
	}
	return s.trusted.Load()
}

// noteTrust runs when a connection of the reverse pool SET came or went, with s.mu held.
func (s *TCPPoolServer) noteTrust(set map[*poolConn]struct{}) {
	s.trustMu.Lock()
	defer s.trustMu.Unlock()
	ts, live := s.trusted.Load(), false
	for pc := range set {
		live = live || trustedHas(ts, pc.ip)
	}
	s.trustLive.Store(live)
}

// ipTrusted reports whether ip is allowed to receive tunnel packets on a merged reverse pool. Before any address has
// authenticated, every connection is allowed (the pool has nothing to protect yet); afterwards only authenticated ones.
func (s *TCPPoolServer) ipTrusted(ip string) bool {
	cur := s.trustNow()
	return cur == nil || trustedHas(cur, ip)
}

func trustedHas(list *trustedIPs, ip string) bool {
	if list == nil {
		return false
	}
	for _, x := range *list {
		if x == ip {
			return true
		}
	}
	return false
}

// SetKeepSlow turns off the slow-connection check (2.4.7) for a direct path (2.4.18). It exists for a CDN edge whose
// far leg slows down; on a direct but lossy path every connection's delivery swings with its own TCP retransmits
// (field 2026-10-16, Kharej -> Iran: 2 to 209 Mbit/s per connection in one sample), and closing one throws away
// everything queued on it.
func (s *TCPPoolServer) SetKeepSlow(v bool) { s.keep.Store(v) }

// NewTCPPoolServer listens on addr (":4443"). cc may be nil, here and in the other pool constructors.
func NewTCPPoolServer(addr string, cc *TCPCC) (*TCPPoolServer, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return newPoolServer(ln, cc), nil
}

func newPoolServer(ln net.Listener, cc *TCPCC) *TCPPoolServer {
	s := &TCPPoolServer{PoolMeter: PoolMeter{cc: cc}, ln: ln, rx: make(chan rxPkt, poolRxQueue), done: make(chan struct{}),
		pools: map[string]map[*poolConn]struct{}{}, ordered: map[string][]*poolConn{}, all: map[net.Conn]struct{}{},
		perIP: map[string]int{}}
	s.wg.Add(2)
	go s.acceptLoop()
	go s.healthLoop()
	return s
}

// healthLoop closes, per pool, a connection that delivers far below its share (see judgeSlow); the client redials.
func (s *TCPPoolServer) healthLoop() {
	defer s.wg.Done()
	t := time.NewTicker(poolSlowEvery)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case now := <-t.C:
			s.mu.Lock()
			pools := make([][]*poolConn, 0, len(s.pools))
			for _, set := range s.pools {
				conns := make([]*poolConn, 0, len(set))
				for pc := range set {
					conns = append(conns, pc)
				}
				pools = append(pools, conns)
			}
			s.mu.Unlock()
			for _, cs := range pools { // a write blocked for poolStallKill is a dead socket, whatever keep-slow says (3.0.1)
				for _, pc := range cs {
					if pc.stalledFor(now.UnixNano()) > poolStallKill {
						pc.fail()
					}
				}
				sweepBlackholes(cs)
			}
			nowNano := now.UnixNano()
			for _, cs := range pools { // idle conns: a stranger can hold a slot only for a bounded time (audit 2026-11-03)
				for _, pc := range cs {
					if pc.tx.Load() == 0 && now.Sub(pc.born) > poolIdleNever {
						pc.fail() // no session ever sent on it: a handshake that never completed, or a slot squatter
						continue
					}
					if last := max(pc.lastRx.Load(), pc.lastTx.Load(), pc.born.UnixNano()); nowNano-last > int64(poolIdleHard) {
						pc.fail()
					}
				}
			}
			if s.merge.Load() { // reverse pool: after the first authenticated packet, strangers lose their slots
				if ts := s.trustNow(); ts != nil {
					for _, cs := range pools {
						for _, pc := range cs {
							if !trustedHas(ts, pc.ip) && now.Sub(pc.born) > poolTrustGrace {
								pc.fail()
							}
						}
					}
				}
			}
			for _, cs := range pools {
				if s.keep.Load() {
					break
				}
				if pc := judgeSlow(cs, now); pc != nil {
					s.slow.Add(1)
					pc.fail()
				}
			}
		}
	}
}

// Addr is the bound address (useful with port 0).
func (s *TCPPoolServer) Addr() net.Addr { return s.ln.Addr() }

// StopListen (3.5.0, scepter latch) closes the listener but leaves accepted connections working: the latch
// stands down after its first authenticated contact, and Close() would cut that contact's session with it.
// acceptLoop exits once the closed listener errors; Close still fully reaps everything.
func (s *TCPPoolServer) StopListen() error {
	s.lnClosed.Store(true)
	return s.ln.Close()
}

func (s *TCPPoolServer) acceptLoop() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			select {
			case <-s.done:
				return
			default:
			}
			if s.lnClosed.Load() {
				return // StopListen: no new pools; the existing ones keep serving
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			time.Sleep(50 * time.Millisecond) // transient (EMFILE...): do not spin
			continue
		}
		ip := addrIP(c.RemoteAddr())
		s.mu.Lock()
		select {
		case <-s.done:
			s.mu.Unlock()
			c.Close()
			return
		default:
		}
		if s.perIP[ip] >= poolMaxPerIP {
			s.mu.Unlock()
			c.Close() // one source cannot hold every pool slot (audit 2026-11-03); the real client just redials
			continue
		}
		s.perIP[ip]++
		s.all[c] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go s.handle(c)
	}
}

func (s *TCPPoolServer) handle(c net.Conn) {
	defer s.wg.Done()
	ip := addrIP(c.RemoteAddr())
	defer func() {
		s.mu.Lock()
		delete(s.all, c)
		if n := s.perIP[ip]; n <= 1 {
			delete(s.perIP, ip)
		} else {
			s.perIP[ip] = n - 1
		}
		s.mu.Unlock()
	}()
	c.SetReadDeadline(time.Now().Add(poolHelloWait)) // also bounds a TLS handshake
	var id [8]byte
	if _, err := io.ReadFull(c, id[:]); err != nil {
		c.Close()
		return
	}
	var txm, rxm *chacha20.Cipher
	if k := s.obfKey.Load(); k != nil && isMimicPrefix(id[:]) {
		hello := make([]byte, mimicHelloLen)
		copy(hello, id[:])
		var ok bool
		if _, err := io.ReadFull(c, hello[len(id):]); err == nil {
			id, txm, rxm, ok = parseMimicHello(*k, hello)
		}
		if !ok {
			c.Close()
			return
		}
	}
	c.SetReadDeadline(time.Time{})
	pc := s.newConn(c)
	pc.ip = ip
	pc.txm, pc.rxm = txm, rxm
	key := string(id[:])
	if s.merge.Load() {
		key = reverseKey
	}
	if !s.add(key, pc) {
		pc.fail()
		return
	}
	if o := s.outerIP.Load(); o != nil {
		ip = *o
	}
	var src net.Addr = poolAddr{key: key, ip: ip}
	pc.serve(&s.wg, func(p []byte, slab *rxSlab) bool {
		select {
		case s.rx <- rxPkt{p: p, slab: slab, src: src}:
			return true
		case <-s.done:
			return false
		}
	})
	s.remove(key, pc)
}

func (s *TCPPoolServer) add(key string, pc *poolConn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.done:
		return false
	default:
	}
	set := s.pools[key]
	if set == nil {
		if len(s.pools) >= poolMaxPools {
			return false
		}
		set = map[*poolConn]struct{}{}
		s.pools[key] = set
	}
	if len(set) >= poolMaxConns {
		if !s.merge.Load() {
			return false
		}
		// Reverse mode has ONE pool, so a stranger must never be able to lock the dialing side out of it: evict the
		// oldest connection (preferring one that never delivered an authenticated packet) and let the new dialer in.
		// SendTo only writes to trusted source IPs, so an evicted stranger loses nothing it was entitled to.
		o := s.ordered[key]
		if len(o) == 0 {
			return false
		}
		victim := o[0]
		if ts := s.trustNow(); ts != nil {
			for _, c := range o {
				if !trustedHas(ts, c.ip) {
					victim = c
					break
				}
			}
		}
		delete(set, victim)
		next := make([]*poolConn, 0, len(o))
		for _, c := range o {
			if c != victim {
				next = append(next, c)
			}
		}
		s.ordered[key] = next
		go victim.fail()
	}
	set[pc] = struct{}{}
	s.ordered[key] = append(s.ordered[key], pc) // born order kept on change: SendTo must not sort per packet
	if s.merge.Load() {
		s.noteTrust(set)
		s.sweepNeeded.Store(true)
	}
	return true
}

func (s *TCPPoolServer) remove(key string, pc *poolConn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if set := s.pools[key]; set != nil {
		delete(set, pc)
		if s.merge.Load() {
			s.noteTrust(set)
		}
		if len(set) == 0 {
			delete(s.pools, key)
			delete(s.ordered, key)
		} else if o := s.ordered[key]; o != nil {
			for i, x := range o {
				if x == pc {
					// fresh array, never shift in place: SendTo reads the old slice without s.mu,
					// and append(o[:i], ...) would move entries under its feet (race, audit 2026-10-22)
					no := append([]*poolConn(nil), o[:i]...)
					s.ordered[key] = append(no, o[i+1:]...)
					break
				}
			}
		}
	}
}

func (s *TCPPoolServer) releasePrevSlabs() {
	if s.prevSlab != nil {
		s.prevSlab.put()
		s.prevSlab = nil
	}
	for i := 0; i < s.prevSlabN; i++ {
		s.prevSlabs[i].put()
		s.prevSlabs[i] = nil
	}
	s.prevSlabN = 0
}

func (s *TCPPoolServer) Recv() ([]byte, int, net.Addr, error) {
	s.releasePrevSlabs()
	select {
	case r := <-s.rx:
		s.prevSlab = r.slab
		return r.p, 0, r.src, nil
	case <-s.done:
		return nil, 0, nil, net.ErrClosed
	}
}

func (s *TCPPoolServer) recvBatch(dst []rxItem) (int, error) {
	s.releasePrevSlabs()
	limit := min(len(dst), len(s.prevSlabs))
	select {
	case r := <-s.rx:
		dst[0] = rxItem{p: r.p, src: r.src}
		s.prevSlabs[0] = r.slab
		n := 1
		for n < limit {
			select {
			case r = <-s.rx:
				dst[n] = rxItem{p: r.p, src: r.src}
				s.prevSlabs[n] = r.slab
				n++
			default:
				s.prevSlabN = n
				return n, nil
			}
		}
		s.prevSlabN = n
		return n, nil
	case <-s.done:
		return 0, net.ErrClosed
	}
}

func (s *TCPPoolServer) recvSlab() ([]byte, *rxSlab, int, net.Addr, error) {
	select {
	case r := <-s.rx:
		return r.p, r.slab, 0, r.src, nil
	case <-s.done:
		return nil, nil, 0, nil, net.ErrClosed
	}
}

func (s *TCPPoolServer) SendTo(p []byte, lane int, dst net.Addr) error {
	a, ok := dst.(poolAddr)
	if !ok {
		return net.ErrClosed
	}
	s.mu.RLock()
	conns := s.ordered[a.key] // born-ordered copy kept by add/remove: read-locked without writer contention
	s.mu.RUnlock()
	var ts *trustedIPs
	if s.merge.Load() {
		ts = s.trustNow()
	}
	pc := pickConnTrusted(conns, lane, int(s.rr.Add(1)), ts)
	if pc != nil {
		pc.enqueueFramed(p)
	}
	if ts != nil && s.sweepNeeded.Load() {
		s.sweepUntrusted(conns, ts)
	}
	return nil // no live conn or full queue: dropped, the session repairs it
}

// SendBatchTo sends a pump batch to dst under a single RLock + map lookup + time.Now() syscall (4.6.5).
func (s *TCPPoolServer) SendBatchTo(ps [][]byte, lanes []int, dst net.Addr) error {
	a, ok := dst.(poolAddr)
	if !ok {
		return net.ErrClosed
	}
	s.mu.RLock()
	conns := s.ordered[a.key]
	s.mu.RUnlock()
	var ts *trustedIPs
	if s.merge.Load() {
		ts = s.trustNow()
	}
	now := time.Now().UnixNano()
	base := int(s.rr.Add(uint32(len(ps)))) - len(ps) + 1
	for i, p := range ps {
		lane := 0
		if i < len(lanes) {
			lane = lanes[i]
		}
		if pc := pickConnTrustedAt(conns, lane, base+i, ts, now); pc != nil {
			pc.enqueueFramed(p)
		}
	}
	if ts != nil && s.sweepNeeded.Load() {
		s.sweepUntrusted(conns, ts)
	}
	return nil
}

// sweepUntrusted closes old untrusted conns that survived past poolTrustGrace (pickConnTrusted skips them).
// Clears sweepNeeded once no live untrusted conns remain so steady-state SendTo/SendBatchTo pay a single atomic load.
func (s *TCPPoolServer) sweepUntrusted(conns []*poolConn, ts *trustedIPs) {
	stillUntrusted := false
	for _, uc := range conns {
		if uc == nil {
			continue
		}
		select {
		case <-uc.done:
			continue
		default:
		}
		if !trustedHas(ts, uc.ip) {
			if time.Since(uc.born) > poolTrustGrace {
				uc.fail()
			} else {
				stillUntrusted = true
			}
		}
	}
	if !stillUntrusted {
		s.sweepNeeded.Store(false)
	}
}

// BackloggedTo reports whether the pool behind dst has its send queues full (RawBacklogger).
func (s *TCPPoolServer) BackloggedTo(dst net.Addr) bool {
	a, ok := dst.(poolAddr)
	if !ok {
		return false
	}
	s.mu.RLock()
	conns := s.ordered[a.key]
	s.mu.RUnlock()
	var ts *trustedIPs
	if s.merge.Load() {
		ts = s.trustNow()
	}
	return backloggedTrusted(conns, ts)
}

// CopiesOnSend: SendTo always copies p into a pooled packet buffer before enqueueing.
func (s *TCPPoolServer) CopiesOnSend() bool { return true }

func (s *TCPPoolServer) Profile() Profile {
	p := poolProfile
	p.NoDirect = s.noDirect
	return p
}

// Pools and Conns report the live pool and connection counts.
func (s *TCPPoolServer) Pools() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.pools)
}

func (s *TCPPoolServer) Conns() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := 0
	for _, set := range s.pools {
		n += len(set)
	}
	return n
}

func (s *TCPPoolServer) Close() error {
	s.once.Do(func() {
		s.mu.Lock()
		close(s.done)
		s.mu.Unlock()
		s.ln.Close()
		s.mu.Lock()
		for c := range s.all {
			c.Close()
		}
		s.mu.Unlock()
		s.wg.Wait()
		if s.onClose != nil {
			s.onClose()
		}
		for {
			select {
			case r := <-s.rx:
				r.slab.put()
			default:
				return
			}
		}
	})
	return nil
}
