package main

// Per-port traffic counters, rate limits and quotas.
//
// Every public port (client: the port users connect to; server: the target port) has a portStat of atomics that the
// copy loops update; one 1 s ticker derives rates and peaks, enforces quotas and (every -state-save seconds, default
// 30) persists quota usage and the lifetime totals. Limits come from the config's `limits:` list and are hot-reloaded.
// With no limit set the only per-chunk cost is a few atomic adds and two atomic loads.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/JohnWatsoon/WatTunnel/wat"
)

type limitSpec struct {
	Port        int
	Rate, Quota int64  // bytes/s per direction, bytes up+down; 0 = unlimited
	Period      string // quota reset: "day", "week" or "month" (local clock, 3.3.6); "" = never
}

// periodStart is the start of the quota period holding t, in t's location: 00:00 of the day, Monday 00:00, or 00:00
// of the 1st of the month.
func periodStart(t time.Time, period string) time.Time {
	d := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, t.Location())
	switch period {
	case "week":
		return d.AddDate(0, 0, -((int(d.Weekday()) + 6) % 7))
	case "month":
		return d.AddDate(0, 0, 1-d.Day())
	}
	return d
}

// periodNext is the start of the quota period after the one holding t.
func periodNext(t time.Time, period string) time.Time {
	s := periodStart(t, period)
	switch period {
	case "week":
		return s.AddDate(0, 0, 7)
	case "month":
		return s.AddDate(0, 1, 0)
	}
	return s.AddDate(0, 0, 1)
}

// parseSize parses "5MB", "1.5GB", "300k", "1000" (decimal units: 1 MB = 1e6 bytes).
func parseSize(s string) (int64, error) {
	t := strings.ToUpper(strings.TrimSpace(s))
	t = strings.TrimSuffix(t, "B")
	mul := 1.0
	if n := len(t); n > 0 {
		switch t[n-1] {
		case 'K':
			mul = 1e3
		case 'M':
			mul = 1e6
		case 'G':
			mul = 1e9
		case 'T':
			mul = 1e12
		}
		if mul != 1 {
			t = t[:n-1]
		}
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(t), 64)
	val := f * mul
	if err != nil || f < 0 || math.IsNaN(val) || math.IsInf(val, 0) || val >= float64(1<<63) {
		return 0, fmt.Errorf("bad size %q", s)
	}
	return int64(val), nil
}

// parseRate parses a per-port rate limit into bytes/s, accepting both byte units ("5MB", "5M", "300k", "5MB/s")
// and bit units ("10mbit", "10mbps", "500kbit", "1gbit", "10mbit/s"; decimal SI, divided by 8).
func parseRate(s string) (int64, error) {
	t := strings.ToUpper(strings.TrimSpace(s))
	t = strings.TrimSuffix(t, "/S")
	bits := false
	switch {
	case strings.HasSuffix(t, "BITS"):
		t, bits = strings.TrimSuffix(t, "BITS"), true
	case strings.HasSuffix(t, "BIT"):
		t, bits = strings.TrimSuffix(t, "BIT"), true
	case strings.HasSuffix(t, "BPS"):
		t, bits = strings.TrimSuffix(t, "BPS"), true
	default:
		t = strings.TrimSuffix(t, "B")
	}
	mul := 1.0
	if n := len(t); n > 0 {
		switch t[n-1] {
		case 'K':
			mul = 1e3
		case 'M':
			mul = 1e6
		case 'G':
			mul = 1e9
		case 'T':
			mul = 1e12
		}
		if mul != 1 {
			t = t[:n-1]
		}
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(t), 64)
	if err != nil || f < 0 || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, fmt.Errorf("bad rate %q", s)
	}
	val := f * mul
	if bits {
		val /= 8
	}
	if math.IsNaN(val) || math.IsInf(val, 0) || val >= float64(1<<63) {
		return 0, fmt.Errorf("bad rate %q", s)
	}
	if f > 0 && val < 1 {
		return 1, nil
	}
	return int64(math.Round(val)), nil
}

func parseLimitItem(s string) (limitSpec, error) {
	f := strings.Fields(s)
	var ls limitSpec
	if len(f) == 0 {
		return ls, fmt.Errorf("limit needs a port")
	}
	p, err := strconv.Atoi(f[0])
	if err != nil || p < 1 || p > 65535 {
		return ls, fmt.Errorf("bad limit port %q", f[0])
	}
	ls.Port = p
	for _, kvs := range f[1:] {
		k, v, ok := strings.Cut(kvs, "=")
		if !ok {
			return ls, fmt.Errorf("want rate=SIZE, quota=SIZE or period=day|week|month, got %q", kvs)
		}
		switch k {
		case "period":
			if v != "day" && v != "week" && v != "month" {
				return ls, fmt.Errorf("bad period %q (day, week or month)", v)
			}
			ls.Period = v
		case "rate":
			n, err := parseRate(v)
			if err != nil {
				return ls, err
			}
			ls.Rate = n
		case "quota":
			n, err := parseSize(v)
			if err != nil {
				return ls, err
			}
			ls.Quota = n
		default:
			return ls, fmt.Errorf("unknown limit key %q", k)
		}
	}
	if ls.Period != "" && ls.Quota == 0 {
		return ls, fmt.Errorf("period=%s needs a quota=SIZE", ls.Period)
	}
	return ls, nil
}

func limitsKey(c *fileConfig) string { return fmt.Sprintf("%v", c.Limits) }

// bucket is a token bucket; wait sleeps (debt model), allow drops instead (datagrams).
type bucket struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newBucket(rate int64) *bucket {
	b := float64(rate) / 10
	minBurst := min(float64(32<<10), max(float64(rate), float64(4<<10)))
	if b < minBurst {
		b = minBurst
	}
	return &bucket{rate: float64(rate), burst: b, tokens: b, last: time.Now()}
}

func (b *bucket) refill() {
	now := time.Now()
	b.tokens += now.Sub(b.last).Seconds() * b.rate
	if b.tokens > b.burst {
		b.tokens = b.burst
	}
	b.last = now
}

func (b *bucket) wait(n int) {
	b.waitFor(n, nil)
}

func (b *bucket) waitFor(n int, abort func() bool) bool {
	if n <= 0 {
		return true
	}
	rem := float64(n)
	for {
		if abort != nil && abort() {
			return false
		}
		b.mu.Lock()
		b.refill()
		if b.tokens >= rem {
			b.tokens -= rem
			b.mu.Unlock()
			return true
		}
		if b.tokens > 0 && rem > b.burst {
			// A write larger than burst drains in slices so it never wedges on tokens >= rem.
			rem -= b.tokens
			b.tokens = 0
		}
		need := rem - b.tokens
		if need > b.burst {
			need = b.burst
		}
		d := time.Duration(need / b.rate * float64(time.Second))
		b.mu.Unlock()
		if d > 50*time.Millisecond {
			d = 50 * time.Millisecond
		} else if d < 200*time.Microsecond {
			d = 200 * time.Microsecond
		}
		time.Sleep(d)
	}
}

func (b *bucket) allow(n int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.refill()
	if b.tokens <= 0 {
		return false
	}
	b.tokens -= float64(n)
	return true
}

type portStat struct {
	port                                                  int
	bytesUp, bytesDown, connsTotal, connsActive, udpFlows atomic.Int64
	dgUp, dgDown, errs, refused                           atomic.Int64
	rateUp, rateDown, peakUp, peakDown                    atomic.Int64
	lastUp, lastDown                                      int64 // ticker goroutine only
	baseUp, baseDown, baseConns                           int64 // totals from before the last restart (set once at creation)
	qused, quota, rateLim                                 atomic.Int64
	bUp, bDown                                            atomic.Pointer[bucket]

	mu    sync.Mutex
	conns map[net.Conn]struct{}

	reg *registry // the tunnel it belongs to, for dbg (nil in tests)
}

// dbg logs for `debug: true`.
func (p *portStat) dbg(f string, a ...any) {
	if p.reg != nil && p.reg.debug {
		p.reg.logf(f, a...)
	}
}

func (p *portStat) exceeded() bool {
	q := p.quota.Load()
	return q > 0 && p.qused.Load() >= q
}

func (p *portStat) add(up bool, n int) {
	if up {
		p.bytesUp.Add(int64(n))
	} else {
		p.bytesDown.Add(int64(n))
	}
	// qused counts only traffic served under an active quota: bytes from an unlimited period
	// must not be charged when a quota later appears by hot-reload (audit 2026-10-22).
	if q := p.quota.Load(); q > 0 && p.qused.Add(int64(n)) >= q {
		p.kill()
	}
}

// track registers an accepted connection; false = quota used up, caller closes it.
func (p *portStat) track(c net.Conn) bool {
	if p.exceeded() {
		p.refused.Add(1)
		return false
	}
	p.mu.Lock()
	if p.conns == nil {
		p.conns = map[net.Conn]struct{}{}
	}
	p.conns[c] = struct{}{}
	p.mu.Unlock()
	p.connsTotal.Add(1)
	p.connsActive.Add(1)
	return true
}

func (p *portStat) untrack(c net.Conn) {
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
	p.connsActive.Add(-1)
}

// kill closes every tracked connection (quota exceeded).
func (p *portStat) kill() {
	p.mu.Lock()
	cs := make([]net.Conn, 0, len(p.conns))
	for c := range p.conns {
		cs = append(cs, c)
	}
	p.mu.Unlock()
	for _, c := range cs {
		c.Close()
	}
}

// dgramOK gates one datagram: false when the quota is used up or the port's rate is exceeded (dropped).
func (p *portStat) dgramOK(up bool, n int) bool {
	b := p.bDown.Load()
	if up {
		b = p.bUp.Load()
	}
	if p.exceeded() || b != nil && !b.allow(n) {
		p.refused.Add(1)
		return false
	}
	return true
}

func (p *portStat) dgram(up bool, n int) {
	if up {
		p.dgUp.Add(1)
	} else {
		p.dgDown.Add(1)
	}
	p.add(up, n)
}

// copy pipes src to dst counting (and, if limited, pacing) every chunk. up = client->server payload.
// copy starts with a small buffer and doubles it (up to copyBufMax) only while reads fill it: most forwarded
// connections are idle or carry small requests, and two 32 KB buffers per connection were ~40 MB of a 200 MB heap at
// ~1300 connections (field 2026-10-12, 2.4.7 heap profiles on both ends).
const (
	copyBufMin = 1 << 10
	copyBufMax = 64 << 10
)

// copyBufs recycles copy buffers as concrete array pointers (1, 4, 16, 64 KB), keeping idle/interactive
// connections at 1 KB (halving idle proxy buffer RAM at 1000+ conns) while scaling 4x per full read to 64 KB
// (matching wat's 64 KB sndQueue chunks and halving Stream.Write mutex acquisitions under bulk).
var (
	copyPool1K  = sync.Pool{New: func() any { return new([1 << 10]byte) }}
	copyPool4K  = sync.Pool{New: func() any { return new([4 << 10]byte) }}
	copyPool16K = sync.Pool{New: func() any { return new([16 << 10]byte) }}
	copyPool64K = sync.Pool{New: func() any { return new([64 << 10]byte) }}
)

func getCopyBuf(size int) []byte {
	switch {
	case size <= 1<<10:
		return copyPool1K.Get().(*[1 << 10]byte)[:]
	case size <= 4<<10:
		return copyPool4K.Get().(*[4 << 10]byte)[:]
	case size <= 16<<10:
		return copyPool16K.Get().(*[16 << 10]byte)[:]
	default:
		return copyPool64K.Get().(*[64 << 10]byte)[:]
	}
}

func putCopyBuf(b []byte) {
	switch cap(b) {
	case 1 << 10:
		copyPool1K.Put((*[1 << 10]byte)(b[:1<<10]))
	case 4 << 10:
		copyPool4K.Put((*[4 << 10]byte)(b[:4<<10]))
	case 16 << 10:
		copyPool16K.Put((*[16 << 10]byte)(b[:16<<10]))
	case 64 << 10:
		copyPool64K.Put((*[64 << 10]byte)(b[:64<<10]))
	}
}

type portWriter struct {
	p   *portStat
	dst io.Writer
	up  bool
	seq *atomic.Uint64 // optional per-direction progress counter for half-close zombie detection
}

func (pw *portWriter) Write(buf []byte) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	b := pw.p.bDown.Load()
	if pw.up {
		b = pw.p.bUp.Load()
	}
	if b != nil {
		ok := b.waitFor(len(buf), func() bool {
			if pw.p.exceeded() {
				return true
			}
			cur := pw.p.bDown.Load()
			if pw.up {
				cur = pw.p.bUp.Load()
			}
			return cur != b
		})
		if !ok && pw.p.exceeded() {
			return 0, fmt.Errorf("port %d quota exceeded", pw.p.port)
		}
	}
	w, err := pw.dst.Write(buf)
	pw.p.add(pw.up, w)
	if w > 0 && pw.seq != nil {
		pw.seq.Add(1)
	}
	return w, err
}

// WriteChunks flushes up to 4 receive chunks from *wat.Stream.WriteTo in one writev syscall on *net.TCPConn
// when no per-port rate limit is active (4.6.6).
func (pw *portWriter) WriteChunks(chunks [][]byte) (int, error) {
	total := 0
	for _, c := range chunks {
		total += len(c)
	}
	if total == 0 {
		return 0, nil
	}
	b := pw.p.bDown.Load()
	if pw.up {
		b = pw.p.bUp.Load()
	}
	if b == nil {
		if tc, ok := pw.dst.(*net.TCPConn); ok {
			bufs := net.Buffers(chunks)
			n, err := bufs.WriteTo(tc)
			w := int(n)
			pw.p.add(pw.up, w)
			if w > 0 && pw.seq != nil {
				pw.seq.Add(1)
			}
			return w, err
		}
	}
	wrote := 0
	for _, c := range chunks {
		n, err := pw.Write(c)
		wrote += n
		if err != nil {
			return wrote, err
		}
	}
	return wrote, nil
}

func (p *portStat) copy(dst io.Writer, src io.Reader, up bool) (int64, error) {
	return p.copySeq(dst, src, up, nil)
}

func (p *portStat) copySeq(dst io.Writer, src io.Reader, up bool, seq *atomic.Uint64) (int64, error) {
	// Fast path ONLY for *wat.Stream: writes directly from its pooled receive chunks with zero intermediate copy
	// and holds no copy buffer while blocked. Never match generic io.WriterTo: *net.TCPConn implements io.WriterTo
	// for splice(2), and when dst is &portWriter it falls back to net.genericWriteTo -> io.Copy, allocating an
	// unpooled 32 KB buffer per TCP connection and bypassing copyPool completely (field heap profile, 4.6.6).
	if st, ok := src.(*wat.Stream); ok {
		pw := portWriter{p: p, dst: dst, up: up, seq: seq}
		return st.WriteTo(&pw)
	}
	buf := getCopyBuf(copyBufMin)
	defer func() { putCopyBuf(buf) }()
	var total int64
	smallReads := 0
	for {
		n, err := src.Read(buf)
		if n > 0 {
			b := p.bDown.Load()
			if up {
				b = p.bUp.Load()
			}
			if b != nil {
				ok := b.waitFor(n, func() bool {
					if p.exceeded() {
						return true
					}
					cur := p.bDown.Load()
					if up {
						cur = p.bUp.Load()
					}
					return cur != b
				})
				if !ok && p.exceeded() {
					return total, fmt.Errorf("port %d quota exceeded", p.port)
				}
			}
			w, werr := dst.Write(buf[:n])
			p.add(up, w)
			if w > 0 && seq != nil {
				seq.Add(1)
			}
			total += int64(w)
			if werr != nil {
				return total, werr
			}
			// Grow 4x on full read without copying buf; shrink back down after consecutive small reads so bursty
			// connections do not pin 64 KB buffers while sitting interactive or idle.
			if n == len(buf) && len(buf) < copyBufMax {
				next := min(4*len(buf), copyBufMax)
				putCopyBuf(buf)
				buf = getCopyBuf(next)
				smallReads = 0
			} else if len(buf) > copyBufMin && n < len(buf)/4 {
				if smallReads++; smallReads >= 2 {
					next := max(len(buf)/4, copyBufMin)
					putCopyBuf(buf)
					buf = getCopyBuf(next)
					smallReads = 0
				}
			} else {
				smallReads = 0
			}
		}
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}

func (p *portStat) setLimit(ls limitSpec) {
	p.quota.Store(ls.Quota)
	p.rateLim.Store(ls.Rate)
	if ls.Rate > 0 {
		if b := p.bUp.Load(); b == nil || int64(b.rate) != ls.Rate {
			p.bUp.Store(newBucket(ls.Rate))
			p.bDown.Store(newBucket(ls.Rate))
		}
	} else {
		p.bUp.Store(nil)
		p.bDown.Store(nil)
	}
	if p.exceeded() {
		p.kill()
	}
}

// registry is what one tunnel counts and where it logs. One process runs many tunnels, so none of this is a package
// variable.
type registry struct {
	logf  func(string, ...any) // set, like debug, before any traffic
	debug bool

	udpRejected atomic.Uint64 // server: datagrams for a port that is not allowed
	udpCapDrops atomic.Uint64 // UDP flows refused because the cap was reached

	mu     sync.Mutex
	stats  map[string]*portStat // "c:20001" / "s:20001"
	limits map[int]limitSpec
	loaded map[int]int64 // quota usage read from the state file
	pstart map[int]int64 // unix start of the current quota period, per port with a period (state file "period:PORT")
	path   string        // quota state file ("" = no persistence)

	// Lifetime totals (2.5.0): bytes and connections per port and the session's wire bytes, kept across restarts in
	// totPath. /ports and /stats report base + what this process counted.
	totPath  string
	tot      map[string][3]int64 // "c:20001" -> up, down, conns; "session" -> in, out, 0
	sess     func() (in, out uint64)
	sessBase [2]int64

	saveMu        sync.Mutex // one disk writer at a time: the .tmp + rename pair must not interleave between callers
	lastTotJSON   []byte
	lastQuotaJSON []byte

	hasPeriods atomic.Bool // true when any limitSpec carries a Period (lets 1 Hz tick skip rollPeriods when none)
	tickMu     sync.Mutex
	tickBuf    []*portStat
}

var portReg = newRegistry()

func newRegistry() *registry {
	return &registry{logf: log.Printf, stats: map[string]*portStat{}, limits: map[int]limitSpec{}, loaded: map[int]int64{}, pstart: map[int]int64{}}
}

func (r *registry) get(side string, port int) *portStat {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.getLocked(side+":"+strconv.Itoa(port), port)
}

// udpFlows is how many UDP flows the tunnel has open.
func (r *registry) udpFlows() (n int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range r.stats {
		n += p.udpFlows.Load()
	}
	return n
}

func (r *registry) getLocked(k string, port int) *portStat {
	p := r.stats[k]
	if p == nil {
		p = &portStat{port: port, reg: r}
		p.qused.Store(r.loaded[port])
		if t, ok := r.tot[k]; ok {
			p.baseUp, p.baseDown, p.baseConns = t[0], t[1], t[2]
		}
		if ls, ok := r.limits[port]; ok {
			p.setLimit(ls)
		}
		r.stats[k] = p
	}
	return p
}

// applyLimits replaces the limit set; ports no longer listed become unlimited.
func (r *registry) applyLimits(ls []limitSpec) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.limits = map[int]limitSpec{}
	anyPeriod := false
	for _, l := range ls {
		r.limits[l.Port] = l
		if l.Period != "" {
			anyPeriod = true
		}
	}
	r.hasPeriods.Store(anyPeriod)
	for port, q := range r.loaded {
		if r.limits[port].Quota == 0 && q != 0 {
			delete(r.loaded, port)
		}
	}
	for _, p := range r.stats {
		lim := r.limits[p.port]
		if lim.Quota == 0 {
			p.qused.Store(0)
		}
		p.setLimit(lim)
	}
	for p := range r.pstart {
		if r.limits[p].Period == "" {
			delete(r.pstart, p)
		}
	}
}

// rollPeriods starts a new quota period on every port whose period rolled over by now: its used bytes go to zero and
// a used-up port reopens. A port seen for the first time only records the current start. True when one rolled.
func (r *registry) rollPeriods(now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	rolled := false
	for port, ls := range r.limits {
		if ls.Period == "" {
			continue
		}
		cur := periodStart(now, ls.Period).Unix()
		if old, ok := r.pstart[port]; ok && old < cur {
			delete(r.loaded, port)
			for _, p := range r.stats {
				if p.port == port {
					p.qused.Store(0)
				}
			}
			r.logf("port %d: new %s quota period, usage reset", port, ls.Period)
			rolled = true
		} else if ok {
			continue
		}
		r.pstart[port] = cur
	}
	return rolled
}

func (r *registry) loadQuota(path string) {
	r.saveMu.Lock()
	r.lastQuotaJSON = nil
	r.saveMu.Unlock()
	r.path = path
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	// period starts sit in the same map as "period:PORT" keys: a pre-3.3.6 loader skips keys that are not a number
	var m map[string]int64
	if json.Unmarshal(b, &m) != nil {
		r.logf("quota state %s: unreadable, starting from zero", path)
		return
	}
	r.mu.Lock()
	for k, v := range m {
		if p, err := strconv.Atoi(k); err == nil {
			r.loaded[p] = v
		} else if p, err := strconv.Atoi(strings.TrimPrefix(k, "period:")); err == nil && strings.HasPrefix(k, "period:") {
			r.pstart[p] = v
		}
	}
	r.mu.Unlock()
}

// hostID identifies this machine; a totals file written elsewhere belongs to another server's traffic, and showing
// it here (a config copied to a new VPS) reads as a broken counter. Empty = unknown, the check is skipped.
var hostID = func() string {
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if b, err := os.ReadFile(p); err == nil {
			if s := strings.TrimSpace(string(b)); s != "" {
				return s
			}
		}
	}
	return ""
}()

// loadTotals reads the lifetime totals; sess reports this process's session bytes for the "session" entry.
func (r *registry) loadTotals(path string, sess func() (in, out uint64)) {
	r.saveMu.Lock()
	r.lastTotJSON = nil
	r.saveMu.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.totPath, r.sess, r.tot = path, sess, map[string][3]int64{}
	if hostID != "" {
		idPath := path + ".host"
		if b, err := os.ReadFile(idPath); err == nil && strings.TrimSpace(string(b)) != hostID {
			r.logf("traffic totals %s: written on another machine, starting from zero", path)
			_ = os.Remove(path)
		}
		_ = os.WriteFile(idPath, []byte(hostID+"\n"), 0o600)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	if json.Unmarshal(b, &r.tot) != nil {
		r.logf("traffic totals %s: unreadable, starting from zero", path)
		r.tot = map[string][3]int64{}
		return
	}
	t := r.tot["session"]
	r.sessBase = [2]int64{t[0], t[1]}
}

// sessionTotals is the session's wire bytes in and out since the totals file was started.
func (r *registry) sessionTotals(in, out uint64) (int64, int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sessBase[0] + int64(in), r.sessBase[1] + int64(out)
}

// saveTotals writes the lifetime totals atomically (tmp file + rename; saveMu held via save).
func (r *registry) saveTotals() {
	r.mu.Lock()
	if r.totPath == "" {
		r.mu.Unlock()
		return
	}
	m := make(map[string][3]int64, len(r.tot)+len(r.stats))
	for k, v := range r.tot {
		m[k] = v
	}
	for k, p := range r.stats {
		m[k] = [3]int64{p.baseUp + p.bytesUp.Load(), p.baseDown + p.bytesDown.Load(), p.baseConns + p.connsTotal.Load()}
	}
	path, sess, base := r.totPath, r.sess, r.sessBase
	r.mu.Unlock()
	if sess != nil {
		in, out := sess()
		m["session"] = [3]int64{base[0] + int64(in), base[1] + int64(out), 0}
	}
	b, _ := json.Marshal(m)
	if bytes.Equal(b, r.lastTotJSON) {
		return
	}
	tmp := path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		if err := os.Rename(tmp, path); err != nil {
			r.logf("traffic totals: %v", err)
		} else {
			r.lastTotJSON = b
		}
	}
}

// save writes quota usage and the lifetime totals atomically (tmp file + rename). One writer at a time:
// the periodic ticker, the shutdown save and /quota/reset can overlap, and two writers on the same .tmp
// file interleave and publish a corrupt state (audit 2026-10-21).
func (r *registry) save() {
	r.saveMu.Lock()
	defer r.saveMu.Unlock()
	r.saveTotals()
	if r.path == "" {
		return
	}
	r.mu.Lock()
	m := map[string]int64{}
	for p, v := range r.loaded {
		m[strconv.Itoa(p)] = v
	}
	for _, p := range r.stats {
		if p.quota.Load() > 0 {
			m[strconv.Itoa(p.port)] = p.qused.Load()
		}
	}
	for p, v := range r.pstart {
		m["period:"+strconv.Itoa(p)] = v
	}
	r.mu.Unlock()
	b, _ := json.Marshal(m)
	if bytes.Equal(b, r.lastQuotaJSON) {
		return
	}
	tmp := r.path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		if err := os.Rename(tmp, r.path); err != nil {
			r.logf("quota state: %v", err)
		} else {
			r.lastQuotaJSON = b
		}
	}
}

// resetQuota zeroes the used bytes of port on every side; false if the port is unknown.
func (r *registry) resetQuota(port int) bool {
	r.mu.Lock()
	_, found := r.loaded[port]
	delete(r.loaded, port)
	for _, p := range r.stats {
		if p.port == port {
			p.qused.Store(0)
			found = true
		}
	}
	r.mu.Unlock()
	r.save()
	return found
}

// run is the 1 s ticker: rates, peaks, quota enforcement, and a state save every saveEvery (0 = only on shutdown,
// from -state-save / F8).
func (r *registry) run(saveEvery time.Duration) {
	r.runCtx(context.Background(), saveEvery)
}

func (r *registry) runCtx(ctx context.Context, saveEvery time.Duration) {
	tk := time.NewTicker(time.Second)
	defer tk.Stop()
	n := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			r.tick()
			n++
			if saveEvery > 0 && time.Duration(n)*time.Second%saveEvery == 0 {
				r.save()
			}
		}
	}
}

func (r *registry) tick() {
	r.tickMu.Lock()
	defer r.tickMu.Unlock()
	if r.hasPeriods.Load() && r.rollPeriods(time.Now()) {
		r.save()
	}
	r.mu.Lock()
	if len(r.stats) == 0 {
		r.mu.Unlock()
		return
	}
	r.tickBuf = r.tickBuf[:0]
	for _, p := range r.stats {
		r.tickBuf = append(r.tickBuf, p)
	}
	ps := r.tickBuf
	r.mu.Unlock()
	for _, p := range ps {
		u, d := p.bytesUp.Load(), p.bytesDown.Load()
		ru, rd := u-p.lastUp, d-p.lastDown
		p.rateUp.Store(ru)
		p.rateDown.Store(rd)
		p.lastUp, p.lastDown = u, d
		if ru > p.peakUp.Load() {
			p.peakUp.Store(ru)
		}
		if rd > p.peakDown.Load() {
			p.peakDown.Store(rd)
		}
		if p.exceeded() {
			p.kill()
		}
	}
	clear(ps)
}

// portSnapshot is the typed JSON view of one forwarded port in /ports and /stats (replaces per-poll map[string]any
// allocations when the web panel polls /stats every second, 4.6.7).
type portSnapshot struct {
	BytesUp        int64  `json:"bytes_up"`
	BytesDown      int64  `json:"bytes_down"`
	BytesUpTotal   int64  `json:"bytes_up_total"`
	BytesDownTotal int64  `json:"bytes_down_total"`
	ConnsTotal     int64  `json:"conns_total"`
	ConnsAllTime   int64  `json:"conns_all_time"`
	ConnsActive    int64  `json:"conns_active"`
	UDPFlowsActive int64  `json:"udp_flows_active"`
	DgramUp        int64  `json:"dgram_up"`
	DgramDown      int64  `json:"dgram_down"`
	Errors         int64  `json:"errors"`
	Refused        int64  `json:"refused"`
	RateBpsUp      int64  `json:"rate_bps_up"`
	RateBpsDown    int64  `json:"rate_bps_down"`
	PeakBpsUp      int64  `json:"peak_bps_up"`
	PeakBpsDown    int64  `json:"peak_bps_down"`
	RateLimitBps   int64  `json:"rate_limit_bps"`
	QuotaLimit     int64  `json:"quota_limit"`
	QuotaUsed      int64  `json:"quota_used"`
	QuotaExceeded  bool   `json:"quota_exceeded"`
	QuotaPeriod    string `json:"quota_period"`
	QuotaResetsAt  int64  `json:"quota_resets_at"`
}

// snapshot is the /ports map for one side ("c" or "s").
func (r *registry) snapshot(side string) map[string]portSnapshot {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]portSnapshot, len(r.stats))
	now := time.Now()
	for k, p := range r.stats {
		if !strings.HasPrefix(k, side+":") {
			continue
		}
		per, resets := r.limits[p.port].Period, int64(0)
		if per != "" {
			resets = periodNext(now, per).Unix()
		}
		up, down, ct := p.bytesUp.Load(), p.bytesDown.Load(), p.connsTotal.Load()
		out[strconv.Itoa(p.port)] = portSnapshot{
			BytesUp: up, BytesDown: down,
			BytesUpTotal: p.baseUp + up, BytesDownTotal: p.baseDown + down,
			ConnsTotal: ct, ConnsAllTime: p.baseConns + ct,
			ConnsActive:    p.connsActive.Load(),
			UDPFlowsActive: p.udpFlows.Load(), DgramUp: p.dgUp.Load(), DgramDown: p.dgDown.Load(),
			Errors: p.errs.Load(), Refused: p.refused.Load(),
			RateBpsUp: p.rateUp.Load(), RateBpsDown: p.rateDown.Load(),
			PeakBpsUp: p.peakUp.Load(), PeakBpsDown: p.peakDown.Load(),
			RateLimitBps: p.rateLim.Load(), QuotaLimit: p.quota.Load(),
			QuotaUsed: p.qused.Load(), QuotaExceeded: p.exceeded(),
			QuotaPeriod: per, QuotaResetsAt: resets,
		}
	}
	return out
}

// quotaResetHandler: POST /quota/reset?port=N, loopback callers only.
func quotaResetHandler(w http.ResponseWriter, r *http.Request) {
	quotaResetHandlerFor(portReg)(w, r)
}

func quotaResetHandlerFor(reg *registry) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			http.Error(w, "loopback only", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		p, err := strconv.Atoi(r.URL.Query().Get("port"))
		if err != nil {
			http.Error(w, "bad port", http.StatusBadRequest)
			return
		}
		if !reg.resetQuota(p) {
			http.Error(w, "unknown port", http.StatusNotFound)
			return
		}
		fmt.Fprintf(w, "{\"port\":%d,\"reset\":true}\n", p)
	}
}
