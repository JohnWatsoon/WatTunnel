package wat

import (
	"errors"
	"io"
	"math"
	"sync"
	"sync/atomic"
	"time"
)

var (
	ErrReset        = errors.New("wat: stream reset")
	ErrClosed       = errors.New("wat: closed")
	ErrTooManyConns = errors.New("wat: too many streams")
)

type frameRef struct {
	sid, off uint64
	n        int
	fin      bool
}

type seg struct {
	off  uint64
	data []byte
}

// monoEpoch anchors monotonic int64 timestamps (ns since process start - 24h) so per-stream timers and
// session tombstones carry 0 GC pointers and stay immune to wall-clock jumps. 0 means unset.
var monoEpoch = time.Now().Add(-24 * time.Hour)

func monoNS(t time.Time) int64 {
	ns := t.Sub(monoEpoch).Nanoseconds()
	if ns == 0 {
		return 1
	}
	return ns
}

// Stream is one reliable, ordered byte stream (one TCP connection) inside a Session.
// Pointer-bearing fields come first and all scalar fields follow, so Go's GC scan bitmap stops early
// across hundreds/thousands of concurrent streams.
type Stream struct {
	s      *Session
	fg     *fairGroup
	err    error
	rc, wc sync.Cond // readers / writers wait on these (both guarded by s.mu)
	snd    sndQueue  // unacknowledged data; its first byte is stream offset sbase
	ready  rdQueue   // in-order bytes Read has not taken yet
	retx   []frameRef
	acked  rangeSet
	segs   []seg

	id        uint64
	sbase     uint64
	snext     uint64 // next never-sent offset
	peerMax   uint64
	finOff    uint64
	sentTotal uint64
	heat      float64 // recent bytes sent, halving every prioHalfLife (bulky)
	rnext     uint64
	slowWin   uint64 // >0: the smaller window advertised while the local reader lags (tuneSlow)
	slowC     uint64
	consumed  uint64
	advMax    uint64
	win       uint64 // window this end advertises beyond consumed: streamWindow, auto-tuned upward (see tuneWindow)
	tuneRx    uint64 // rnext at the start of the current measuring epoch
	rhigh     uint64 // highest stream offset received so far, in order or not (tuneWindow: did the sender hit our edge?)
	peerFinO  uint64
	heatAtNS  int64 // monoNS when heat was last decayed (0 = unset)
	slowAtNS  int64 // monoNS for tuneSlow (0 = unset)
	tuneAtNS  int64 // monoNS for tuneWindow (0 = unset)

	segHead int    // index of first live out-of-order segment in segs (avoids cap-draining st.segs[1:])
	pin     int    // direct pool: the stream's connection slot, handed out round-robin (Session.pinNext)
	wcWant  int    // smallest chunk (<= 64 KB) a blocked writer wants before waking (coalesces bulk wakeups)
	group   uint32 // fair-queue group (SetGroup): the public port the stream belongs to
	rcWait  int32  // goroutines currently blocked in rc.Wait (guarded by s.mu)
	wcWait  int32  // goroutines currently blocked in wc.Wait (guarded by s.mu)

	finQueued   bool
	finSent     bool
	finAcked    bool
	inActive    bool
	tuneEdge    bool // rhigh reached the advertised edge during the current measuring epoch
	peerFin     bool
	eof         bool
	rdClosed    bool // the local reader is gone: drop buffered data and let the stream finish without it
	dead        bool
	wakePending bool // queued in Session.wakeList during a batched recvLoop pass
}

func (st *Stream) wakeReaders() {
	if st.rcWait > 0 {
		if st.s.deferWake {
			if !st.wakePending {
				st.wakePending = true
				st.s.wakeList = append(st.s.wakeList, st)
			}
			return
		}
		st.rc.Broadcast()
	}
}

func (st *Stream) wakeWriters() {
	if st.wcWait > 0 {
		st.wcWant = 0
		st.wc.Broadcast()
	}
}

// maybeWakeWriters wakes blocked Write callers only once enough room is open for the smallest waiting write
// (or the send buffer has drained), avoiding 4x wakeup storms per 64 KB bulk write while keeping small writes instant.
func (st *Stream) maybeWakeWriters() {
	if st.wcWait == 0 {
		return
	}
	avail := st.writeCap() - st.snd.n
	if avail > 0 && (st.wcWant <= 0 || avail >= st.wcWant || st.snext == st.sbase+uint64(st.snd.n)) {
		st.wcWant = 0
		st.wc.Broadcast()
	}
}

func (s *Session) newStream(id uint64) *Stream {
	st := &Stream{s: s, id: id, peerMax: streamWindow, advMax: streamWindow, win: streamWindow}
	st.rc.L = &s.mu
	st.wc.L = &s.mu
	st.pin = s.pinNext
	s.pinNext = (s.pinNext + 1) % (1 << 20)
	s.streams[id] = st
	return st
}

// ID reports the stream's session-unique id. Immutable, so no lock is needed. Id 0 is the scepter management
// stream (3.5.0): the server side routes by it before reading the 2-byte target-port header a user stream carries.
func (st *Stream) ID() uint64 { return st.id }

func (st *Stream) sendable() bool {
	if len(st.retx) > 0 {
		return true
	}
	if st.snext < st.sbase+uint64(st.snd.n) && st.snext < st.peerMax {
		return true
	}
	return st.finQueued && !st.finSent && st.snext == st.finOff
}

// Write queues data for sending; it blocks while the unacknowledged buffer is full.
func (st *Stream) Write(b []byte) (int, error) {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	total := 0
	for len(b) > 0 {
		n := 0 // writeCap read once: the process budget it checks moves with every other session
		for st.err == nil && !st.finQueued {
			if n = st.writeCap() - st.snd.n; n > 0 {
				break
			}
			want := min(len(b), 64<<10)
			if st.wcWant == 0 || want < st.wcWant {
				st.wcWant = want
			}
			st.wcWait++
			st.wc.Wait()
			st.wcWait--
			if st.wcWait == 0 {
				st.wcWant = 0
			}
		}
		if st.err != nil {
			return total, st.err
		}
		if st.finQueued {
			return total, ErrClosed
		}
		if n > len(b) {
			n = len(b)
		}
		st.snd.write(b[:n])
		b = b[n:]
		total += n
		s.activateWrite(st, n)
	}
	return total, nil
}

// sendCap is how many unacknowledged bytes Write may buffer: 4 MB, or what the peer has advertised beyond that
// (a peer that never advertises more than the implicit 4 MB window keeps exactly the old behaviour).
func (st *Stream) sendCap() int {
	if st.peerMax > st.sbase+sendBufMax {
		return int(min(st.peerMax-st.sbase, st.s.winCap))
	}
	return sendBufMax
}

// writeCap bounds total buffered send bytes: at most sendStage ahead of snext (or 2*sendStage once >=2 MB is already
// in flight on a fast stream) so stalled or paced streams never park 4 MB of unsent data each, while fast high-BDP
// streams still keep their full peer window (up to winCap) in flight without starving pump(). Over the process memory
// budget every stream holds at most sendStage (3.2.0: a server with 32 clients was OOM-killed at 2.7 GB).
func (st *Stream) writeCap() int {
	if sndHeld.Load() > memBudget.Load() {
		return sendStage
	}
	room := 0
	if st.peerMax > st.sbase {
		room = int(min(st.peerMax-st.sbase, st.s.winCap))
	}
	inFlight := int(st.snext - st.sbase)
	stage := sendStage
	if inFlight >= 2<<20 {
		stage = 2 * sendStage
	}
	return min(st.sendCap(), room+sendStage, inFlight+stage)
}

// tuneSlow shrinks the window this end advertises while the local reader, not the tunnel, sets the pace. A user on a
// slow last mile otherwise parks a full window (4 MB) here and as much again at the sender (field 2026-10-12: 180
// streams held ~700 MB on each end). Once per RTT: if unread data keeps piling up, the window becomes slowWinRTTs
// RTTs of what the reader actually consumed (at least slowWinMin); when the backlog runs dry it grows back by half. The
// advertised limit never moves back, updates just pause, so an older sender is unaffected (2.4.3).
func (st *Stream) tuneSlow(now time.Time) {
	nowNS := monoNS(now)
	if st.slowAtNS == 0 {
		st.slowAtNS, st.slowC = nowNS, st.consumed
		return
	}
	rtt := max(st.s.cc.srtt, 5*time.Millisecond)
	el := time.Duration(nowNS - st.slowAtNS)
	if el < rtt {
		if el < 0 {
			st.slowAtNS = nowNS
		}
		return
	}
	used := st.consumed - st.slowC
	st.slowAtNS, st.slowC = nowNS, st.consumed
	lim := st.win
	if st.slowWin > 0 {
		lim = st.slowWin
	}
	if st.rnext-st.consumed > min(lim/2, 512<<10) {
		w := max(uint64(float64(used)*float64(rtt)/float64(el))*slowWinRTTs, slowWinMin)
		st.slowWin = w
		if w >= st.win {
			st.slowWin = 0
		}
	} else if st.slowWin > 0 && st.rnext-st.consumed < lim/4 { // the reader is starving: open up again
		st.slowWin += st.slowWin / 2
		if st.slowWin >= st.win {
			st.slowWin = 0
		}
	}
}

// tuneWindow grows the window this end advertises (receiver-driven; the sender just honours frWindow). Once per
// RTT it looks at how much arrived: a sender that fills most of the window every RTT is window-limited, so the
// window doubles toward 2x the observed bytes per RTT (cap maxStreamWin per stream, maxSessionWin extra per session).
// A reader that lags (more than a quarter of the window unread) stops the growth. The advertised limit never moves
// back, so nothing already granted is refused.
func (st *Stream) tuneWindow(now time.Time) {
	s := st.s
	if s.noWinTune {
		return
	}
	nowNS := monoNS(now)
	if st.tuneAtNS == 0 {
		st.tuneAtNS, st.tuneRx = nowNS, st.rnext
		return
	}
	rtt := s.cc.srtt
	if rtt < 5*time.Millisecond {
		rtt = 5 * time.Millisecond
	}
	if dt := time.Duration(nowNS - st.tuneAtNS); dt < rtt {
		if dt < 0 {
			st.tuneAtNS = nowNS
		}
		return
	}
	got := st.rnext - st.tuneRx
	edge := st.tuneEdge
	st.tuneAtNS, st.tuneRx, st.tuneEdge = nowNS, st.rnext, false
	// Grow when the sender filled half the window in one RTT, or when it ran into the advertised edge at all. The
	// second case is a lossy multi-connection path (2.4.18): one connection stalled in a TCP retransmit holds the
	// in-order point back while the others fill the window with out-of-order data, so in-order arrivals per RTT never
	// reach half the window and a 4 MB window capped one stream at ~18 MB/s on an emulated 100 MB/s path.
	if st.win >= s.winCap || (got < st.win/2 && !edge) || st.rnext-st.consumed > st.win/4 {
		return
	}
	nw := min(max(2*got, st.win), 2*st.win, s.winCap)
	if edge {
		nw = min(2*st.win, s.winCap)
	}
	if nw <= st.win || s.winExtra+(nw-st.win) > s.maxSessionWin || winHeld.Load()+int64(nw-st.win) > memBudget.Load() {
		return
	}
	s.winExtra += nw - st.win
	winHeld.Add(int64(nw - st.win))
	st.win = nw
}

// CloseWrite sends FIN: the peer's Read returns io.EOF after the buffered data.
func (st *Stream) CloseWrite() error {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.err != nil {
		return st.err
	}
	if !st.finQueued {
		st.finQueued = true
		st.finOff = st.sbase + uint64(st.snd.n)
		s.activate(st)
	}
	return nil
}

// Read returns in-order bytes, io.EOF after the peer's FIN.
func (st *Stream) Read(b []byte) (int, error) {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	for st.ready.n == 0 && !st.eof && st.err == nil {
		st.rcWait++
		st.rc.Wait()
		st.rcWait--
	}
	if st.ready.n == 0 {
		if st.err != nil {
			return 0, st.err
		}
		st.maybeFinish()
		return 0, io.EOF
	}
	n := st.ready.read(b)
	st.releaseRx(n)
	st.consumed += uint64(n)
	now := time.Now()
	st.tuneWindow(now)
	st.tuneSlow(now)
	lim := st.win
	if st.slowWin > 0 {
		lim = st.slowWin
	}
	if st.consumed+lim > st.advMax && st.consumed+lim-st.advMax >= lim/4 {
		st.advMax = st.consumed + lim
		var f []byte
		f = append(f, frWindow)
		f = appendUv(f, st.id)
		f = appendUv(f, st.advMax)
		s.ctrl = append(s.ctrl, f)
		s.kick()
	}
	st.maybeFinish()
	return n, nil
}

// multiChunkWriter lets a WriterTo target (e.g. portWriter wrapping *net.TCPConn) flush up to 4
// popped receive chunks in a single writev syscall instead of 4 separate Write calls (4.6.6).
type multiChunkWriter interface {
	WriteChunks(chunks [][]byte) (int, error)
}

// Gathering (5.0.0): over a datagram carrier WriteTo woke for almost every packet, so a download cost one write to the
// local socket per 1.4 KB, about 40 % of the client's CPU. A stream that moved gatherAfter without a pause and wrote less
// than gatherEvery ago now lets data pile up until then (or to gatherMin). Everything else is written at once: a
// response of up to 1 MB on a kept connection would otherwise end 1 ms later.
const (
	gatherAfter = 1 << 20
	gatherMin   = 32 << 10
	gatherEvery = time.Millisecond
	gatherIdle  = 5 * time.Millisecond // a pause this long starts the count again
)

// WriteTo implements io.WriterTo: writes received stream bytes directly from rdQueue's pooled chunks
// without holding a copy buffer while blocked or copying through an intermediate slice. Pops up to 4 ready chunks
// per s.mu acquisition to slash mutex contention under bulk load, and reuses s.now (4.6.4 / 4.6.5).
func (st *Stream) WriteTo(w io.Writer) (int64, error) {
	s := st.s
	var total int64
	type popped struct {
		ch   []byte
		s, e int
	}
	var batch [4]popped
	var iovs [4][]byte
	mcw, hasMCW := w.(multiChunkWriter)
	var wroteAt time.Time
	var burst int64 // written since the last pause
	s.mu.Lock()
	for {
		if st.ready.n == 0 && !st.eof && st.err == nil {
			for st.ready.n == 0 && !st.eof && st.err == nil {
				st.rcWait++
				st.rc.Wait()
				st.rcWait--
			}
			if time.Since(wroteAt) > gatherIdle {
				burst = 0
			}
		}
		if st.ready.n == 0 {
			err := st.err
			if err == nil {
				st.maybeFinish()
			}
			s.mu.Unlock()
			return total, err
		}
		if burst >= gatherAfter && st.ready.n < gatherMin && !st.eof && st.err == nil {
			if d := gatherEvery - time.Since(wroteAt); d > 0 {
				s.mu.Unlock()
				time.Sleep(d)
				s.mu.Lock()
				if st.ready.n == 0 { // reset or closed meanwhile
					continue
				}
			}
		}
		k := 0
		popBytes := 0
		for k < len(batch) && st.ready.n > 0 {
			ch, start, end := st.ready.popChunk()
			batch[k] = popped{ch, start, end}
			popBytes += end - start
			k++
		}
		s.mu.Unlock()

		var wrote int
		var werr error
		if k > 1 && hasMCW {
			for i := 0; i < k; i++ {
				iovs[i] = batch[i].ch[batch[i].s:batch[i].e]
			}
			wn, err := mcw.WriteChunks(iovs[:k])
			wrote = wn
			total += int64(wn)
			if err != nil {
				werr = err
			} else if wn < popBytes {
				werr = io.ErrShortWrite
			}
			for i := 0; i < k; i++ {
				iovs[i] = nil
				putChunk(batch[i].ch)
				batch[i].ch = nil
			}
		} else {
			for i := 0; i < k; i++ {
				if werr == nil {
					data := batch[i].ch[batch[i].s:batch[i].e]
					wn, err := w.Write(data)
					wrote += wn
					total += int64(wn)
					if err != nil {
						werr = err
					} else if wn < len(data) {
						werr = io.ErrShortWrite
					}
				}
				putChunk(batch[i].ch)
				batch[i].ch = nil
			}
		}

		burst += int64(wrote)
		wroteAt = time.Now()
		s.mu.Lock()
		// Release all detached chunks from rxHeld (dropRxBuffers only counts what remains in st.ready).
		st.releaseRx(popBytes)
		if werr != nil {
			s.mu.Unlock()
			return total, werr
		}
		st.consumed += uint64(wrote)
		now := s.now
		if now.IsZero() {
			now = time.Now()
		}
		st.tuneWindow(now)
		st.tuneSlow(now)
		lim := st.win
		if st.slowWin > 0 {
			lim = st.slowWin
		}
		if !st.dead && st.consumed+lim > st.advMax && st.consumed+lim-st.advMax >= lim/4 {
			st.advMax = st.consumed + lim
			f := make([]byte, 0, 24)
			f = append(f, frWindow)
			f = appendUv(f, st.id)
			f = appendUv(f, st.advMax)
			s.ctrl = append(s.ctrl, f)
			s.kick()
		}
		st.maybeFinish()
	}
}

// Reset aborts the stream in both directions.
func (st *Stream) Reset() {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.dead {
		return
	}
	var f []byte
	f = append(f, frRst)
	f = appendUv(f, st.id)
	s.ctrl = append(s.ctrl, f)
	s.kick()
	s.killStream(st, ErrReset)
}

func (s *Session) killStream(st *Stream, err error) {
	if st.dead {
		return
	}
	st.dead = true
	if extra := st.win - streamWindow; extra > 0 {
		if s.winExtra >= extra {
			s.winExtra -= extra
		} else {
			s.winExtra = 0
		}
		winHeld.Add(-int64(extra))
	}
	st.snd.reset()
	if st.err == nil {
		st.err = err
	}
	delete(s.streams, st.id)
	if s.lastRxSt == st {
		s.lastRxSt = nil
	}
	if s.lastAckSt == st {
		s.lastAckSt = nil
	}
	s.tomb[st.id] = monoNS(s.now)
	st.dropRxBuffers()
	st.wakeReaders()
	st.wakeWriters()
}

// CloseRead abandons the receive side. The bridge calls it once the local connection is gone: any buffered-but-unread
// data is dropped so it no longer blocks the stream from finishing, and if the peer is still sending (no FIN yet) the
// stream is reset to stop it. Without this a stream whose local reader stopped with data still buffered -- common when
// a client connection closes mid-transfer -- never satisfied maybeFinish's "ready drained" test and leaked (the Iran
// client held streams with no local TCP behind them; field 2026-10-13).
func (st *Stream) CloseRead() {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.dead || st.rdClosed {
		return
	}
	st.rdClosed = true
	st.dropRxBuffers()
	if !st.eof { // peer has not closed: we can take no more, so abort both directions
		var f []byte
		f = append(f, frRst)
		f = appendUv(f, st.id)
		s.ctrl = append(s.ctrl, f)
		s.kick()
		s.killStream(st, ErrReset)
		return
	}
	st.maybeFinish() // peer already finished: drop what is left and retire once our own FIN is acked
}

// maybeFinish retires a stream once both directions are complete and drained.
func (st *Stream) maybeFinish() {
	if st.dead || !st.finAcked || st.sbase != st.finOff || !st.eof || (!st.rdClosed && st.ready.n > 0) {
		return
	}
	s := st.s
	st.dead = true
	delete(s.streams, st.id)
	if s.lastRxSt == st {
		s.lastRxSt = nil
	}
	if s.lastAckSt == st {
		s.lastAckSt = nil
	}
	s.tomb[st.id] = monoNS(s.now)
	if extra := st.win - streamWindow; extra > 0 {
		if s.winExtra >= extra {
			s.winExtra -= extra
		} else {
			s.winExtra = 0
		}
		winHeld.Add(-int64(extra))
	}
	st.snd.reset()
	st.dropRxBuffers()
	st.wakeReaders()
	st.wakeWriters()
}

func (st *Stream) onAcked(f frameRef) {
	if f.n > 0 {
		// Fast path: in-order ACK with no out-of-order ACK holes bypasses rangeSet completely.
		if len(st.acked) == 0 && f.off == st.sbase {
			drop := uint64(f.n)
			if drop > uint64(st.snd.n) {
				drop = uint64(st.snd.n)
			}
			st.snd.drop(int(drop))
			st.sbase += drop
			st.maybeWakeWriters()
		} else {
			st.acked.add(f.off, f.off+uint64(f.n))
			if len(st.acked) > 0 && st.acked[0].lo <= st.sbase && st.acked[0].hi > st.sbase {
				drop := st.acked[0].hi - st.sbase
				if drop > uint64(st.snd.n) {
					drop = uint64(st.snd.n)
				}
				st.snd.drop(int(drop)) // acked chunks go back to the pool at once: nothing to shrink or re-copy
				st.sbase += drop
				if st.acked[0].hi <= st.sbase {
					st.acked = append(st.acked[:0], st.acked[1:]...)
				}
				st.maybeWakeWriters()
			}
		}
	}
	if f.fin {
		st.finAcked = true
	}
	st.maybeFinish()
}

func (st *Stream) onLost(f frameRef) {
	if f.n > 0 && (st.acked.covered(f.off, f.off+uint64(f.n)) || f.off+uint64(f.n) <= st.sbase) {
		return
	}
	if f.n == 0 && f.fin && st.finAcked {
		return
	}
	st.retx = append(st.retx, f)
	st.s.activate(st)
}

func uvlen(v uint64) int {
	n := 1
	for v >= 0x80 {
		v >>= 7
		n++
	}
	return n
}

// emit appends at most one frame to p. fit=false means the next frame does not fit the remaining room.
func (st *Stream) emit(p []byte, sp *sentPkt, room int) (np []byte, sent, fit bool) {
	hdr := 1 + uvlen(st.id) + 10 + 2
	for len(st.retx) > 0 {
		f := st.retx[0]
		if f.n > 0 && (st.acked.covered(f.off, f.off+uint64(f.n)) || f.off+uint64(f.n) <= st.sbase) {
			st.retx = st.retx[1:]
			continue
		}
		if f.n == 0 && f.fin && st.finAcked {
			st.retx = st.retx[1:]
			continue
		}
		off, n := f.off, f.n
		if off < st.sbase { // the front part was acked and freed meanwhile
			cut := int(st.sbase - off)
			off, n = st.sbase, n-cut
		}
		fin := f.fin
		if hdr+n > room {
			piece := room - hdr
			if piece <= 0 {
				return p, false, false
			}
			st.retx[0] = frameRef{sid: st.id, off: off + uint64(piece), n: n - piece, fin: f.fin}
			n = piece
			fin = false
		} else {
			if len(st.retx) == 1 {
				st.retx = st.retx[:0]
			} else {
				copy(st.retx, st.retx[1:])
				st.retx = st.retx[:len(st.retx)-1]
			}
		}
		p = st.appendFrame(p, off, n, fin)
		sp.frames = append(sp.frames, frameRef{st.id, off, n, fin})
		sp.rtx = true
		return p, true, true
	}
	end := st.sbase + uint64(st.snd.n)
	limit := end
	if st.peerMax < limit {
		limit = st.peerMax
	}
	if st.snext < limit {
		n := int(limit - st.snext)
		if n > room-hdr {
			n = room - hdr
		}
		if n <= 0 {
			return p, false, false
		}
		fin := st.finQueued && st.snext+uint64(n) == st.finOff
		off := st.snext
		p = st.appendFrame(p, off, n, fin)
		sp.frames = append(sp.frames, frameRef{st.id, off, n, fin})
		st.snext += uint64(n)
		st.sentTotal += uint64(n)
		st.cool(st.s.now)
		st.heat += float64(n)
		if fin {
			st.finSent = true
		}
		st.maybeWakeWriters()
		return p, true, true
	}
	if st.finQueued && !st.finSent && st.snext == st.finOff {
		if hdr > room {
			return p, false, false
		}
		p = st.appendFrame(p, st.snext, 0, true)
		sp.frames = append(sp.frames, frameRef{st.id, st.snext, 0, true})
		st.finSent = true
		return p, true, true
	}
	return p, false, true
}

func (st *Stream) appendFrame(p []byte, off uint64, n int, fin bool) []byte {
	t := byte(frStream)
	if fin {
		t = frStreamFin
	}
	p = append(p, t)
	p = appendUv(p, st.id)
	p = appendUv(p, off)
	p = appendUv(p, uint64(n))
	if n > 0 {
		p = st.snd.appendRange(p, int(off-st.sbase), n)
	}
	return p
}

// insert stores received bytes without overlap, then delivers whatever became contiguous.
func (st *Stream) insert(off uint64, data []byte) {
	if end := off + uint64(len(data)); end > st.rhigh {
		st.rhigh = end
		if end+st.win/8 >= st.advMax {
			st.tuneEdge = true
		}
	}
	if off == st.rnext && st.segHead == len(st.segs) && len(data) > 0 { // in order, nothing buffered: no copy into a segment first
		st.holdRx(len(data))
		st.appendReady(data)
		st.rnext += uint64(len(data))
		data = nil
	}
	for len(data) > 0 {
		if off < st.rnext {
			skip := st.rnext - off
			if skip >= uint64(len(data)) {
				break
			}
			data, off = data[skip:], off+skip
			continue
		}
		// Inline binary search in live segments st.segs[st.segHead:] (no sort.Search closure overhead).
		lo, hi := st.segHead, len(st.segs)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			if st.segs[mid].off+uint64(len(st.segs[mid].data)) > off {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		i := lo
		if i < len(st.segs) && st.segs[i].off <= off {
			skip := st.segs[i].off + uint64(len(st.segs[i].data)) - off
			if skip >= uint64(len(data)) {
				break
			}
			data, off = data[skip:], off+skip
			continue
		}
		limit := uint64(len(data))
		if i < len(st.segs) && st.segs[i].off < off+limit {
			limit = st.segs[i].off - off
		}
		cp := getPkt(int(limit))
		copy(cp, data[:limit])
		st.holdRx(len(cp))
		// Compact before append would allocate when dead slots sit at the head.
		if st.segHead > 0 && len(st.segs) == cap(st.segs) {
			n := copy(st.segs, st.segs[st.segHead:])
			clear(st.segs[n:])
			st.segs = st.segs[:n]
			i -= st.segHead
			st.segHead = 0
		}
		// Fast append: arrivals behind a hole usually ascend (retransmit stream order), so appending
		// skips the O(n) shift-insert that dominated the out-of-order path at a 4 MB window (audit
		// 2026-10-22); the shift stays for a true middle insert.
		if i == len(st.segs) {
			st.segs = append(st.segs, seg{off, cp})
		} else {
			st.segs = append(st.segs, seg{})
			copy(st.segs[i+1:], st.segs[i:])
			st.segs[i] = seg{off, cp}
		}
		data, off = data[limit:], off+limit
	}
	for st.segHead < len(st.segs) && st.segs[st.segHead].off == st.rnext {
		sg := st.segs[st.segHead]
		st.appendReady(sg.data)
		st.rnext += uint64(len(sg.data))
		putPkt(sg.data)
		st.segs[st.segHead].data = nil
		st.segHead++
	}
	if st.segHead == len(st.segs) {
		if cap(st.segs) > 32 {
			st.segs = nil
		} else {
			st.segs = st.segs[:0]
		}
		st.segHead = 0
	} else if st.segHead >= 32 && st.segHead*2 >= len(st.segs) {
		n := copy(st.segs, st.segs[st.segHead:])
		clear(st.segs[n:])
		st.segs = st.segs[:n]
		st.segHead = 0
	}
	if st.peerFin && st.rnext == st.peerFinO {
		st.eof = true
	}
	st.wakeReaders()
	st.maybeFinish()
}

// SetGroup puts the stream into a fair-queue group (the public port it serves). Bulk streams of different groups get
// equal shares of the link; streams in one group share that group's share. The default group is 0.
func (st *Stream) SetGroup(g uint32) {
	s := st.s
	s.mu.Lock()
	st.group = g
	s.mu.Unlock()
}

// appendReady adds in-order bytes for Read.
func (st *Stream) appendReady(data []byte) { st.ready.write(data) }

// holdRx charges bytes stored for Read against the process receive budget (session.go rxRoom).
func (st *Stream) holdRx(n int) { rxHeld.Add(int64(n)) }

// releaseRx returns the bytes Read consumed; by construction it never takes rxHeld below zero.
func (st *Stream) releaseRx(n int) { rxHeld.Add(-int64(n)) }

// dropRxBuffers frees everything the receive side still holds and returns its bytes to the process budget. It is
// idempotent: a second call finds the buffers empty and releases nothing.
func (st *Stream) dropRxBuffers() {
	n := st.ready.n
	for i := st.segHead; i < len(st.segs); i++ {
		n += len(st.segs[i].data)
		putPkt(st.segs[i].data)
	}
	rxHeld.Add(-int64(n))
	st.ready.reset()
	st.segs = nil
	st.segHead = 0
}

// rdQueue holds received in-order bytes as a queue of pooled chunks (2.5.1). A stream starting with a tiny burst
// (<= 512 B) takes a 512 B chunk, up to 4 KB takes a 4 KB chunk, and larger writes or subsequent chunks use 64 KB.
// Inline chBuf[1] eliminates the slice-header heap allocation for single-chunk streams; drained streams hold 0 B.
type rdQueue struct {
	ch    [][]byte
	chBuf [1][]byte
	r     int // read offset in ch[0]
	w     int // write offset in the last chunk
	n     int // unread bytes
}

const (
	rdTinyChunk  = 512
	rdSmallChunk = 4 << 10
	rdChunk      = 64 << 10
)

var (
	rdTinyPool  = sync.Pool{New: func() any { return new([rdTinyChunk]byte) }}
	rdSmallPool = sync.Pool{New: func() any { return new([rdSmallChunk]byte) }}
	rdPool      = sync.Pool{New: func() any { return new([rdChunk]byte) }}
)

// getChunkFor picks a pooled chunk sized to both the already-queued volume and incoming write size:
// interactive streams stay in 512 B / 4 KB chunks until > 8 KB is buffered, instead of jumping straight
// to 64 KB on the second small write (4.6.7).
func getChunkFor(queued, n int) []byte {
	if queued == 0 && n <= rdTinyChunk {
		return rdTinyPool.Get().(*[rdTinyChunk]byte)[:]
	}
	if queued <= 8<<10 && n <= rdSmallChunk {
		return rdSmallPool.Get().(*[rdSmallChunk]byte)[:]
	}
	return rdPool.Get().(*[rdChunk]byte)[:]
}

func putChunk(c []byte) {
	switch cap(c) {
	case rdTinyChunk:
		rdTinyPool.Put((*[rdTinyChunk]byte)(c[:rdTinyChunk]))
	case rdSmallChunk:
		rdSmallPool.Put((*[rdSmallChunk]byte)(c[:rdSmallChunk]))
	case rdChunk:
		rdPool.Put((*[rdChunk]byte)(c[:rdChunk]))
	}
}

func (q *rdQueue) write(p []byte) {
	for len(p) > 0 {
		if len(q.ch) == 0 || q.w == len(q.ch[len(q.ch)-1]) {
			if q.ch == nil {
				q.ch = q.chBuf[:0]
			}
			q.ch = append(q.ch, getChunkFor(q.n, len(p)))
			q.w = 0
		}
		last := q.ch[len(q.ch)-1]
		c := copy(last[q.w:], p)
		q.w += c
		q.n += c
		p = p[c:]
	}
}

func (q *rdQueue) read(b []byte) int {
	t := 0
	for t < len(b) && q.n > 0 {
		end := len(q.ch[0])
		if len(q.ch) == 1 {
			end = q.w
		}
		c := copy(b[t:], q.ch[0][q.r:end])
		t += c
		q.r += c
		q.n -= c
		if q.r == end {
			if len(q.ch) == 1 { // drained: keep nothing
				q.reset()
				break
			}
			putChunk(q.ch[0])
			copy(q.ch, q.ch[1:])
			q.ch[len(q.ch)-1] = nil
			q.ch = q.ch[:len(q.ch)-1]
			q.r = 0
		}
	}
	return t
}

// popChunk detaches the front chunk and returns it with its unread byte range [start, end). Caller must putChunk(chunk).
func (q *rdQueue) popChunk() (chunk []byte, start, end int) {
	chunk = q.ch[0]
	start = q.r
	end = len(chunk)
	if len(q.ch) == 1 {
		end = q.w
		q.ch[0] = nil
		q.chBuf[0] = nil
		if cap(q.ch) > 8 || cap(q.ch) <= 1 {
			q.ch = nil
		} else {
			q.ch = q.ch[:0]
		}
		q.r, q.w, q.n = 0, 0, 0
		return chunk, start, end
	}
	copy(q.ch, q.ch[1:])
	q.ch[len(q.ch)-1] = nil
	q.ch = q.ch[:len(q.ch)-1]
	q.r = 0
	q.n -= end - start
	return chunk, start, end
}

func (q *rdQueue) reset() {
	for _, c := range q.ch {
		if c != nil {
			putChunk(c)
		}
	}
	clear(q.ch)
	q.chBuf[0] = nil
	if cap(q.ch) > 8 || cap(q.ch) <= 1 {
		q.ch = nil
	} else {
		q.ch = q.ch[:0]
	}
	q.r, q.w, q.n = 0, 0, 0
}

// prioHalfLife is how fast a stream's recent volume decays when the scheduler sorts interactive from bulk (3.0.0).
// Before, a stream was interactive until it had sent prioBytes in its whole life, so a long-lived forwarded connection
// (a VPN inbound with mux, carrying one user's every flow) turned bulk within seconds and its game or ping packets
// queued behind downloads for good. Now a stream is bulk while it sends more than ~prioBytes per 1.4 s, about 44 KB/s
// steady, and turns interactive again a few seconds after it goes quiet. A fresh stream still turns bulk after its
// first prioBytes, as before.
const prioHalfLife = time.Second

// cool decays heat to now and returns it. Skips math.Exp2 below 5 ms (without advancing heatAtNS) so decay stays
// accurate while avoiding per-packet transcendental calls during bursts.
func (st *Stream) cool(now time.Time) float64 {
	nowNS := monoNS(now)
	if st.heat == 0 {
		st.heatAtNS = nowNS
		return 0
	}
	if st.heatAtNS == 0 {
		st.heatAtNS = nowNS
		return st.heat
	}
	if dt := time.Duration(nowNS - st.heatAtNS); dt >= 5*time.Millisecond {
		if dt >= 32*prioHalfLife {
			st.heat = 0
		} else {
			st.heat *= math.Exp2(-dt.Seconds() / prioHalfLife.Seconds())
		}
		st.heatAtNS = nowNS
	} else if dt < 0 {
		st.heatAtNS = nowNS
	}
	return st.heat
}

// bulky: the stream sent prioBytes or more recently (it goes to the fair-queued bulk class, not the interactive one).
func (st *Stream) bulky(now time.Time) bool { return st.cool(now) >= prioBytes }

// sndQueue holds a stream's unacknowledged bytes as pooled chunks (3.2.0): a 512 B or 4 KB first chunk for small
// bursts so hundreds of interactive streams do not pin 64 KB each, and 64 KB chunks for bulk transfers. Only ch[0]
// may be < rdChunk; every subsequent chunk is rdChunk, keeping appendRange O(1).
type sndQueue struct {
	ch    [][]byte
	chBuf [1][]byte
	r     int // offset of the first held byte in ch[0]
	w     int // write offset in the last chunk
	n     int // bytes held
}

func (q *sndQueue) write(p []byte) {
	sndHeld.Add(int64(len(p)))
	for len(p) > 0 {
		if len(q.ch) == 0 || q.w == len(q.ch[len(q.ch)-1]) {
			// Promote a full 512 B first chunk in-place to 4 KB when total queued bytes still fit in 4 KB,
			// avoiding a 64 KB allocation for ~600 B–4 KB interactive bursts while preserving O(1) ch[1:] indexing.
			if len(q.ch) == 1 && len(q.ch[0]) < rdSmallChunk && q.n+len(p) <= rdSmallChunk {
				old := q.ch[0]
				ns := rdSmallPool.Get().(*[rdSmallChunk]byte)[:]
				kept := copy(ns, old[q.r:q.w])
				putChunk(old)
				q.ch[0] = ns
				q.r, q.w = 0, kept
			} else {
				if q.ch == nil {
					q.ch = q.chBuf[:0]
				}
				var c []byte
				if len(q.ch) == 0 {
					c = getChunkFor(0, len(p))
				} else {
					c = rdPool.Get().(*[rdChunk]byte)[:]
				}
				q.ch = append(q.ch, c)
				q.w = 0
			}
		}
		last := q.ch[len(q.ch)-1]
		c := copy(last[q.w:], p)
		q.w += c
		q.n += c
		p = p[c:]
	}
}

func (q *sndQueue) drop(k int) {
	k = min(k, q.n)
	sndHeld.Add(-int64(k))
	q.r += k
	q.n -= k
	if q.n == 0 {
		q.release()
		return
	}
	for q.r >= len(q.ch[0]) {
		q.r -= len(q.ch[0])
		putChunk(q.ch[0])
		copy(q.ch, q.ch[1:])
		q.ch[len(q.ch)-1] = nil
		q.ch = q.ch[:len(q.ch)-1]
	}
}

// appendRange appends k held bytes starting off bytes after the first one.
func (q *sndQueue) appendRange(p []byte, off, k int) []byte {
	pos := q.r + off
	c0 := len(q.ch[0])
	for k > 0 {
		var chunk []byte
		var o int
		if pos < c0 {
			chunk, o = q.ch[0], pos
		} else {
			rem := pos - c0
			chunk, o = q.ch[1+rem/rdChunk], rem%rdChunk
		}
		c := min(k, len(chunk)-o)
		p = append(p, chunk[o:o+c]...)
		pos += c
		k -= c
	}
	return p
}

func (q *sndQueue) reset() {
	sndHeld.Add(-int64(q.n))
	q.release()
}

func (q *sndQueue) release() {
	for _, c := range q.ch {
		if c != nil {
			putChunk(c)
		}
	}
	clear(q.ch)
	q.chBuf[0] = nil
	if cap(q.ch) > 8 || cap(q.ch) <= 1 {
		q.ch = nil
	} else {
		q.ch = q.ch[:0]
	}
	q.r, q.w, q.n = 0, 0, 0
}

// Process-wide memory accounting (3.2.0): send bytes held by every stream of every session, and the receive-window
// growth granted beyond the 4 MB bases. Neither grows past memBudget (SetMemBudget; default an eighth of the RAM).
var sndHeld, winHeld, memBudget atomic.Int64

// rxHeld is received stream data buffered for Read (ready plus out-of-order segments) across every session. The base
// windows are deliberately not charged: 4 MB x 8192 streams would exhaust the budget on windows alone, while only the
// bytes actually stored can grow with a peer that ignores backpressure (session.go rxRoom gates them).
var rxHeld atomic.Int64

func init() { memBudget.Store(defaultMemBudget(HostProfile().TotalRAMMB)) }

func defaultMemBudget(ramMB int) int64 {
	if ramMB <= 0 {
		return 256 << 20
	}
	return max(int64(ramMB)<<20/8, 64<<20)
}

// SetMemBudget sets the process budget for stream buffers in bytes (0 = default: an eighth of the RAM).
func SetMemBudget(b int64) {
	if b <= 0 {
		b = defaultMemBudget(HostProfile().TotalRAMMB)
	}
	memBudget.Store(b)
}
