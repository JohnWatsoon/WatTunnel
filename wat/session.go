// Package wat is WatTunnel: a multiplexed, encrypted, paced transport for paths that only pass ICMP echo.
package wat

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/sys/cpu"
)

// hwAES reports whether this CPU has hardware AES + carryless multiply instructions (AES-NI+PCLMULQDQ on x86_64,
// AES+PMULL on ARM64). When both ends have it, frKex negotiates AES-128-GCM via frCipher for 3-5x faster AEAD;
// otherwise both stay on ChaCha20-Poly1305. Var so tests can exercise mixed hardware combinations.
var hwAES = (cpu.X86.HasAES && cpu.X86.HasPCLMULQDQ) || (cpu.ARM64.HasAES && cpu.ARM64.HasPMULL)

const (
	MaxPayload    = 640 // default datagram size: ICMP echo payload cap, stays under the 680 route MTU after IP+ICMP headers
	MinPayload    = 256 // bounds of Config.MaxPayload
	MaxPayloadHi  = 1400
	hdrLen        = 16 // session id (8) + explicit packet number (8); nonce = 4 zero bytes + pn
	tagLen        = 16
	overhead      = hdrLen + tagLen
	streamWindow  = 4 << 20
	sendBufMax    = 4 << 20
	maxStreamWin  = 16 << 20  // default auto-tuned window cap per stream; Config.WinMax lowers it (stream.go tuneWindow)
	maxSessionWin = 64 << 20  // total window growth beyond the 4 MB bases, per session
	sendStage     = 256 << 10 // Write may buffer this much beyond the peer's window (stream.go writeCap)
	slowWinMin    = 256 << 10 // a lagging reader's window floor (stream.go tuneSlow)
	slowWinRTTs   = 2
	prioBytes     = 64 << 10 // streams that sent less than this recently go first (interactive traffic; Stream.bulky)
	dirServerBit  = uint64(1) << 63
	replayWin     = 1024
	// A pool of TCP connections reorders by a whole head-of-line stall (60-100 ms of packets, ~1900 at 640 B and
	// 12 MB/s); a window of 1024 turned every late packet after a stall into a "replay" and dropped it (measured).
	// 16384 was ~0.3-0.7 s at 30-70 MB/s: a connection in a few rounds of TCP loss recovery outlasted it, and the data
	// it then delivered was dropped as a replay and resent (field 2026-10-16, 32 connections: 2005 such packets per
	// 200 MB). 131072 (a 1 MB ring) covers ~4 s at 125 MB/s with 4 KB packets.
	reliableReplayWin = 131072
	directMTU         = 16 << 10 // default datagram size on a direct pool (2.5.0)
	maxStreams        = 8192
	ipIcmpHdr         = 28
)

// PathNextChooser queries the next scheduled path before packet serialization.
type PathNextChooser interface {
	NextPath(interactive bool) int
}

type pathPacerModer interface {
	PacerMode() (reliable, direct, anyRel, icmpClamp bool)
}

var ErrSessionDead = errors.New("wat: session closed")

type Config struct {
	Server     bool
	Key        []byte
	SID        uint64        // session id (client: random if 0; server sessions get the client's)
	Paths      int           // client: lanes (ICMP identifiers) to stripe over
	InitBps    float64       // starting pace, bytes/s (default 1.5 MB/s)
	MaxBps     float64       // pace ceiling, bytes/s (default 16 MB/s)
	MinBps     float64       // pace floor (default 200 KB/s)
	Slack      time.Duration // extra RTT over the minimum tolerated before slowing down (default 8 ms)
	Boot       uint64        // server process id (random per run); clients reset their streams when it changes
	MaxPayload int           // datagram size cap incl. header and tag; 0 = MaxPayload (640), bounded to [256, 1400]
	Hedge      bool          // send young packets twice on different lanes (costs ~8% extra packets)
	FEC        bool          // adaptive XOR parity after bursts of small packets (both ends must enable it; see fec.go)
	// FECOnLoss/FECOffLoss (3.3.0, F11) are the sender-side loss gate in fraction form: parity is sent while the
	// measured loss is above FECOnLoss and stops once it falls below FECOffLoss (fecGate in fec.go), with a minimum
	// dwell between flips. The zero value keeps the 1.7.0-3.2.x behavior (no gate, parity for every burst);
	// cmd/wattun passes -fec-on-loss/-fec-off-loss (2 % / 0.5 %).
	FECOnLoss, FECOffLoss float64
	// Repair (3.4.3) turns on the sliding-window coded repair (repair.go): a repair symbol every few data
	// packets so the receiver rebuilds lost packets locally instead of waiting for the sender's loss timer
	// and a retransmit round trip. Off by default; both ends need 3.4.3+ (a mixed pair exchanges no repair:
	// symbols flow only after each side sees the peer's frRepairCap).
	Repair bool
	// RepairAsk (3.4.3, repair v2) adds the receiver-driven NACK layer on top of Repair: the receiver names
	// its missing pns (frRepairAsk) and the sender answers with a targeted symbol covering exactly those pns.
	// The v1 diagnosis was coverage thinness — at the adaptive spacing a 32-packet window sees ~1.3 covering
	// symbols, so ~half the holes were never covered; the ask closes that by naming the holes. Requires
	// Repair (a no-op otherwise); experimental, gated on the kill-harness verdict, no flag yet.
	RepairAsk bool
	// FastRtx (3.4.3) is the fast-retransmit experiment: a packet the peer's ACKs have named as a gap
	// (a larger pn acked while it is not) fastRtxGaps times in a row is declared lost immediately
	// instead of waiting for the loss timer. Sender-local policy reading ACK info that already
	// exists — no wire change, an old peer needs nothing. Inactive on reliable/direct carriers, where
	// spurious retransmits were costly (cc.go relLossMul history). Off by default.
	FastRtx bool
	// BurstCap (3.4.3) caps the pacer's token bucket in bytes (0 = off, the dynamic ceiling rate*0.005+64 KB
	// for datagram carriers). That ceiling is how much a late pump tick can release in one wakeup: with it,
	// a late tick dumped ~94 KB onto the link at once and the link queue read a 60 ms p99 that an interactive
	// echo queues behind during bulk (phase-1 diag, 2026-11-21). The cap is raised to one packet, so steady
	// bulk is untouched (tokens sit below one packet in 100 % of busy ticks). Opt-in, sender-local, no wire
	// change.
	BurstCap float64
	// RateTune (3.4.3) retunes the delay-AIMD pair: the cut becomes gentler (x0.97 instead of x0.93) and fires
	// only when the tick-avg RTT GREW over the previous tick, so a standing queue at a stable size stops
	// triggering cuts and the rate settles near link rate instead of sawing between drain and refill (diagcc,
	// 2026-11-21: 19-44 cuts per 16-32 MB, average 5.3-7.3 MB/s of a ~9.4-9.7 ceiling). The trade is a standing
	// queue (elevated srtt). Still delay-based only: loss never cuts. Opt-in, sender-local, no wire change; off
	// keeps today's behavior byte-identical.
	RateTune bool
	NoKex    bool        // skip the forward-secrecy key exchange on this session (same as WAT_NO_KEX, but per session)
	Bond     PathTimings // multipath health/probe timings (server side; zero = production values)
	// AllowClients (W10, 3.3.0) is the server-side client allowlist: a new session is admitted only from a source IP
	// inside one of these prefixes. The check runs before admit on the unauthenticated packet, so even a valid packet
	// from a non-allowed source is dropped. Empty = every source (the pre-3.3.0 behavior). Only a carrier that reports
	// the peer's own IP can be filtered: the direct icmp/udp/tcp/tls/gre/ipip carriers and a bond of them. Behind a
	// CDN (ws/wss/h2/h2c/grpc) the source is the CDN edge, not the client, and a reverse pool's dialed connections
	// report no client IP at all, so those sources are rejected while the list is set (cmd/wattun warns for a CDN
	// carrier or -sni and does not apply the list with -reverse).
	AllowClients []netip.Prefix
	// ShapeData (W7, 3.3.0): pad packets that carry stream data to randomized realistic sizes, spending at most this
	// fraction (0..0.25) of the stream bytes actually sent. 0 = off: no per-packet work at all. See shape.go.
	ShapeData float64
	// NoiseBps (F13, 3.3.0): while the session has no user data in either direction, send non-ack-eliciting filler
	// packets at this many bytes/s; 0 = off. NoiseFrom/NoiseTo are a local-clock minute-of-day window [from, to)
	// (both 0 = all day; may wrap past midnight). See shape.go.
	NoiseBps           float64
	NoiseFrom, NoiseTo int
	// Direct: the reliable carrier runs straight between the two servers (reverse mode, or tcp/tls), with no CDN that
	// could buffer in between. The only queues are our pool's and the sockets', which push back (Backlogger), so the
	// session lets TCP set the pace: a window of about a second of delivery and a long loss timer (2.4.18, see cc.go).
	Direct bool
	// PingEvery: idle keepalive interval (default 2 s). Raise it on paths whose filter rate-limits steady
	// periodic packets into a penalty box (observed live 2026-10-22: 30 ICMP echo req/min to one host
	// collapsed to 95% loss until a ~5 min cooldown). Both ends need it only if BOTH are idle-quiet;
	// a single-sided raise already halves the rate.
	PingEvery time.Duration
	// LegacyMaskFlip restores the 2.x masked/plain guessing: a client flips its header form after 3 s of silence
	// (and again on a 30 s mid-session reset) so an old peer that only speaks the other form can be joined.
	// 3.3.8: default OFF. The automatic flip was a cleartext downgrade - a censor only had to drop packets for
	// ~3 s at flow start and the client exposed the session id and packet number in plain, and the server then
	// latched to the peer's form per authenticated packet. Joining a pre-3.0 peer is an explicit opt-in now.
	LegacyMaskFlip bool
	// NoMask sends and expects the plain packet header (session id and packet number in clear). The default masks
	// both (hdrmask.go); with -legacy-mask-flip the client still guesses against a peer older than 3.0.0.
	NoMask bool
	// NoShape turns off the random padding of small packets and the jitter on the idle keepalive (hdrmask.go).
	NoShape bool
	// WinMax caps the receive window this end advertises per stream, so it also caps what the peer's sender may
	// buffer for that stream (stream.go sendCap/writeCap). Clamped to 4-64 MB; 0 = the
	// host profile's cap (hardware.go: 4 MB lean, 16 MB standard, 32 MB highperf; a fixed 16 MB before 3.0.3). 4 MB pins the window at the base, i.e. no auto-tuning. Set it on
	// a small VPS to bound memory: with the default, N concurrent bulk streams let the sender hold up to N x 16 MB,
	// measured 2026-10-27 as 148-214 MB of live heap for 8 streams on a 894 MB box. Windows are receiver-driven, so
	// each end bounds the direction it receives; set it on both ends to bound both.
	WinMax uint64
	// Pairing (3.5.0, Scepter phase A) attaches a pairing credential to this session: the client may then open the
	// reserved scepter stream (sid 0) and speak the JSONL management plane (scepter.go). nil = unpaired, exactly the
	// pre-3.5 behavior: no scepter stream is ever opened, so an old peer never sees sid 0 (both ends need 3.5.0).
	Pairing *PairingConfig
	// Per-session overrides (4.7.0 single-daemon isolation): 0 = fall back to process global / env default,
	// >0 = forced on, <0 = forced off. Keeps concurrent tunnels inside one process from mutating process globals.
	Batch       int
	LossCeiling int
	Governor    int
	Logf        func(string, ...any)
}

type Stats struct {
	PktsOut, PktsIn, BytesOut, BytesIn uint64
	Retrans, Dropped                   uint64
	AckLate                            uint64 // packets acked only by a late-ACK frame (older than the newest 64 ranges)
	RxDup, RxTooOld                    uint64 // packets dropped as already received / older than the replay window
	RateBps                            float64
	SRTT, MinRTT                       time.Duration
	Streams                            int
	Inflight                           int
	// datagrams (UDP forwarding)
	DgramSent, DgramRecv                       uint64
	DgramDropQueue, DgramDropSize, DgramDropRx uint64
	DgramFragmented, DgramReassembled          uint64 // datagrams sent in pieces / rebuilt from pieces (2.5.0)
	FecSent, FecRecovered                      uint64
	FecState                                   string  // F11 loss gate: "on" while this end sends parity, else "off"
	RepairSent, RepairRecovered                uint64  // sliding-window coded repair symbols sent / holes rebuilt (3.4.3)
	PadBytes                                   uint64  // W7 data-shaping padding added (frame + filler), 3.3.0
	NoiseSent, NoiseBytes                      uint64  // F13 idle-noise packets sent and their wire bytes, 3.3.0
	CeilingBps, LossPct                        float64 // loss-aware soft ceiling (0 = none); last judged interval loss in percent

	// pacer diagnostics (2.4.10)
	CC            CCDiag
	FloorBps      float64
	Cwnd          int
	LossTime, PTO time.Duration
	RelLossMul    float64
	WinBlocked    int // streams with data waiting but no window from the peer
}

type sentPkt struct {
	pn       uint64
	at       time.Time
	size     int
	frames   []frameRef
	ctrl     [][]byte
	frameBuf [2]frameRef // inline backing for 1-2 stream frames/pkt (eliminates per-packet heap allocs)
	ctrlBuf  [2][]byte   // inline backing for 1-2 control frames/pkt
	dgram    bool        // carries datagrams: tracked for pacing/inflight only, never retransmitted
	lane     int         // path it was sent on (the ICMP lane, or the bond path)
	done     bool        // acked or declared lost
	lost     bool        // declared lost (bond: a late ack still proves the path alive)
	gaps     int         // consecutive ACKs that named a larger pn while this one was unacked (fast retransmit, 3.4.3); dies with done
	rtx      bool        // carries resent stream data (a pinned pool sends it on any connection, not the stream's own)
	prio     bool        // interactive-only stream data (young streams/handshakes/pings): uses prioPTO on reliable pools (4.6.4)
}

type outPkt struct {
	p       []byte
	lane    int
	dupLane int         // >=0: send the identical datagram again on this lane (hedge against random loss)
	aead    cipher.AEAD // non-nil: p holds header + plaintext, sealed by the send loop after it drops s.mu (sealOut)
}

type Session struct {
	cfg  Config
	sid  uint64
	io   PacketIO
	aead cipher.AEAD
	// forward-secrecy key exchange (2.10.0, both ends; see onKex): the client offers an ephemeral X25519 key until
	// the server's reply switches it, the server answers offers until a packet sealed with the fresh key arrives.
	oldAead      cipher.AEAD // the key before the switch: still opens in-flight packets for kexGrace, then dropped
	pskAead      cipher.AEAD // the original PSK key: seals the restart probes (never dropped; a restarted peer's only way in)
	probeUntil   time.Time   // client: while set, send PSK-sealed kex offers and accept PSK packets — the peer may have restarted and lost the fresh key
	kexPriv      []byte      // this side's ephemeral X25519 private key (nil: no exchange — WAT_NO_KEX, an old peer, or a bad peer key)
	kexPub       []byte      // the matching public key, sent as the frKex frame
	kexAead      cipher.AEAD // server: the fresh key, tried first on receive until the client proves it switched
	kexPeerPub   []byte      // server: the client's ephemeral public key
	kexServerPub []byte      // client: the server's ephemeral public key (for frCipher upgrade)
	kexShared    []byte      // ephemeral X25519 shared secret while frCipher may still upgrade AEAD
	kexCipher    byte        // negotiated cipher id (0 = ChaCha20-Poly1305, cipherAES128GCM = AES-128-GCM)
	kexOfferAt   time.Time   // server: last offer received (kexAead expires kexGrace after the offers stop)
	kexReplyPend bool        // server: answer the offer with our own key in the next packet
	kexSentAt    time.Time   // client: last offer sent (re-offered a second later if the reply is lost)
	kexStart     time.Time   // client: when the current offer round began (10 s without a reply re-arms with fresh keys)
	kexAt        time.Time   // when the fresh key took over in both directions
	kexDone      bool
	rxKeys       atomic.Pointer[[2]cipher.AEAD] // {aead, oldAead} while kexDone, else nil: handle's lock-free open (pubRxKeys)
	kexGrace     time.Duration                  // old-key grace / stale-exchange expiry (a copy of the kexGrace default; a field so tests can shrink it per session without racing other sessions' pumps)
	kexGiveUp    time.Duration                  // client: how long to keep offering before re-arming with fresh keys (same reasoning)
	probeAfter   time.Duration                  // client: copies of kexProbeAfter/kexProbeFor (same reasoning)
	probeFor     time.Duration
	mu           sync.Mutex
	now          time.Time

	closed        bool
	stop          chan struct{}
	nextPN        uint64
	laneRR        int
	laneSeen      map[int]time.Time
	lastLanePrune time.Time
	lanes         []int

	// receive state
	rxAny        bool
	rxLargest    uint64
	rxBits       []uint64 // replay window bitset: 1024 bits (128 B), or reliableReplayWin bits (16 KB) for reliable/bond
	replayWin    uint64
	ackMax       int // SACK ranges per ACK frame (the wire format allows 64)
	rxKeep       int // received ranges remembered
	ackEvery     int // ack after this many ack-eliciting packets (or 2 ms)
	rxRanges     rangeSet
	rxSince      []uint64 // reliable: packet numbers received since the last ACK (lateAck reports the ones it leaves out)
	rxLate       rangeSet // reliable: received packets no ACK has reported yet, below the newest ackMax ranges
	lateAck      bool
	curRxPN      uint64    // packet number currently being handled (under s.mu)
	dupCheckAt   time.Time // recvLoop-owned throttle for duplicate-PN frBoot recovery checks
	rxAt         time.Time
	ackPend      int
	ackSince     time.Time
	ackAt        time.Time    // when the newest ack was built (ackDue)
	lastRecv     time.Time    // cleared after 30 s of silence (the session then counts as dead)
	srcPort      int          // server: last UDP source port of the peer, for udp-hop detection (3.3.9)
	srcHops      int          // server: how often that port changed
	lastAuth     time.Time    // same, never cleared: what LastRecv reports
	lastAuthNS   atomic.Int64 // lock-free unix ns mirror of lastAuth for Alive() and LastRecv() (4.6.5)
	lastAuthIP   string       // cached authenticated poolAddr.ip so PeerAuthenticated skips steady-state packets (4.6.7)
	lastAuthAddr net.Addr     // cached authenticated non-poolAddr peer address

	streams       map[uint64]*Stream
	lastRxSID     uint64 // 1-entry cache for onStream (cleared on delete/reset)
	lastRxSt      *Stream
	lastAckSID    uint64 // 1-entry cache for ackOne (cleared on delete/reset)
	lastAckSt     *Stream
	tomb          map[uint64]int64 // monoNS when stream died (0 GC pointers)
	lastTombPrune time.Time
	nextSID       uint64
	acceptQ       []*Stream
	acceptC       *sync.Cond
	prio          streamQ // interactive streams (sent < prioBytes), FIFO
	bulk          fairQ   // bulk streams: fair between groups (public ports), round-robin inside a group
	ctrl          [][]byte
	sent          []*sentPkt
	sentHead      int
	inflight      int
	cc            cc
	lastSend      time.Time
	txFreshBytes  int           // stream bytes written since the last emitted stream packet (micro-coalescing, 4.6.7)
	pumpWait      time.Duration // last timer duration armed by pump()
	wantPing      bool
	pingGap       time.Duration // idle time before the next keepalive: PingEvery, re-rolled after each ping (nextPingGap)
	hk            []byte        // header-mask key (nil: NoMask)
	hkWords       hdrMaskWords  // precomputed little-endian key words for maskHdrWords
	masked        atomic.Bool   // seal outgoing packets with a masked header: the client's guess, the server's echo of what it received
	maskFlip      time.Time     // client: when the masked/plain guess last changed while no packet had authenticated (-legacy-mask-flip only)
	peerMaskOK    atomic.Bool   // the peer's padding carried the "I read masked headers" byte (hdrmask.go): a client that guessed plain then switches to masked for good
	stats         Stats
	openBuf       []byte
	openBatchBuf  []byte        // recvLoop-owned scratch for batched decrypt (freed when quiet)
	wakeList      []*Stream     // streams to wakeReaders once after a batched recv pass (under s.mu)
	deferWake     bool          // true while applying a recv batch under s.mu
	noWinTune     bool          // tests: behave like a peer that never advertises more than the implicit window
	winCap        uint64        // per-stream window ceiling this end advertises: cfg.WinMax, or auto-tuned from host profile (stream.go)
	maxSessionWin uint64        // total window growth beyond base windows per session: auto-tuned from host profile (stream.go)
	winExtra      uint64        // sum over streams of (win - streamWindow): the auto-tuned growth in use
	winSlack      uint64        // bytes a peer's largest datagram may overshoot the advertised stream window
	maxPlain      int           // plaintext bytes per datagram: cfg.MaxPayload - header - tag
	outCap        int           // max wire packet capacity for outStack (actual carrier/bond MTU, not always 16 KB)
	explicitMTU   bool          // caller provided Config.MaxPayload > 0
	plainBuf      []byte        // reused packet assembly buffer for non-copier carriers (build runs under s.mu)
	nextOut       []byte        // staged out buffer for zero-copy build on copier carriers (reused when build emits nothing)
	lastIdleTrim  time.Time     // last time idle session caches (outStack, spFree, slices) were released
	txNonce       [12]byte      // seal runs under s.mu; kept here because an array passed to the AEAD interface escapes to the heap
	loopNonce     [12]byte      // sealOut's nonce: used only by the send loop, outside s.mu
	rxNonce       [12]byte      // handle runs on the receive goroutine only
	copier        bool          // the carrier copies a datagram inside Send, so the buffer may be reused as soon as Send returns
	pumpSlow      bool          // pump is sleeping >2 ms (guarded by s.mu); used to wake pump promptly on delayed ACKs
	maySend       atomic.Bool   // lock-free hint that streams/datagrams may want Backlogged() checked before s.mu.Lock()
	outStack      [][]byte      // fast L1-cached buffer recycler for pump goroutine
	batcher       BatchSender   // nil: send one datagram at a time
	backlog       Backlogger    // nil: the carrier has no send queues of its own to report
	deathIO       DeathReporter // the carrier's own connection-death counter, when it has one (pool carriers)
	held          bool          // this pump round: the carrier's send queues are full, no new data
	pin           bool          // direct pool: send each packet on its first stream's own connection (PinLaneBase+slot)
	pinNext       int           // next stream's connection slot: round-robin, so 8 streams over 8 connections use all 8
	deaths        uint64        // connection deaths already handled (per-IO when the carrier reports, else global)
	bp            [][]byte
	bl            []int
	spFree        []*sentPkt
	ackRs         []rng // parsed ACK ranges, valid for one parse

	fec      *fecState    // nil unless Config.FEC
	repair   *repairState // nil unless Config.Repair (3.4.3 coded downlink)
	padAllow float64      // W7: banked padding budget (bytes), refilled by stream bytes sent
	noise    *noiseState  // F13: idle-noise budget, nil unless Config.NoiseBps > 0
	noiseBuf []byte       // F13: packet assembly scratch for a noise packet
	lastUser time.Time    // last packet carrying user data (stream/datagram), either direction: the idle clock
	hedgeTok float64      // bytes of hedging allowed: ~8% of what was sent
	bootAt   time.Time
	peerBoot uint64
	wake     chan struct{}

	// Bifrost frEndpoint (3.3.9, client only): the bond legs whose name carries ":down" — this end never sends
	// on them, so it announces each one's bound receive port to the server (epAt: last announce, endpointEvery).
	epLegs []int
	epAt   time.Time

	dq             [][]byte // encoded frDgram frames waiting to go out (unreliable, bounded)
	dqBytes        int
	dgIn           chan Datagram
	fragID         uint64               // next id for a fragmented datagram
	reasm          map[fragKey]*fragBuf // datagrams being rebuilt from pieces
	lastReasmPrune time.Time
	dbuf           []byte // scratch: datagram frames chosen for the packet being built

	// multipath (nil/empty for every single-carrier PacketIO)
	chooser    PathChooser
	fb         PathFeedback
	bulkHolder interface{ BulkHeld() bool }
	pcc        []pathCC
	probeQ     []int
	ackBuf     []*sentPkt
	lostRing   []lostRec // reliable single carrier: recently declared lost, for spurious-resend detection
	smpBuf     []*sentPkt
}

// pathCC is the session's own per-path delay/ordering state, used only with a PathChooser: loss detection must
// compare a packet with later packets of ITS path (paths of different delay reorder against each other), and the
// pacer must see queueing growth on a path, not the difference between two paths.
type pathCC struct {
	srtt, minRTT time.Duration
	minAt, at    time.Time
	minCand      time.Duration // lowest RTT seen in second half of sliding minRTT window
	minCandAt    time.Time
	largest      uint64
	have         bool
	reliable     bool
	spread       bool // Profile.Spread: the path reorders by design, loss by age only
	srcPort      int  // server: the leg's last udp source port and how often it changed, see noteSrcPort
	srcHops      int
	ackOnly      int // ack-only packets since the last PING on this path
	pingAt       time.Time
}

const ackPingGap = 500 * time.Millisecond

func NewSession(cfg Config, pio PacketIO) (*Session, error) {
	if cfg.Paths <= 0 {
		cfg.Paths = 1
	}
	prof := profileOf(pio)
	if cfg.InitBps == 0 {
		cfg.InitBps = 1.5e6
		if prof.InitBps > 0 {
			cfg.InitBps = prof.InitBps
		}
	}
	if cfg.MaxBps == 0 {
		cfg.MaxBps = 16e6
	}
	if cfg.MinBps == 0 {
		cfg.MinBps = 2e5
	}
	if cfg.Slack == 0 {
		cfg.Slack = 8 * time.Millisecond
	}
	if cfg.PingEvery <= 0 {
		cfg.PingEvery = 2 * time.Second
	}
	hi := MaxPayloadHi
	if prof.MaxMTU > hi {
		hi = prof.MaxMTU
	}
	explicitMTU := cfg.MaxPayload > 0
	if cfg.MaxPayload == 0 {
		cfg.MaxPayload = MaxPayload
		if prof.MTU > 0 {
			cfg.MaxPayload = prof.MTU
		}
		if cfg.Direct && prof.Reliable && !prof.NoDirect && prof.MaxMTU >= directMTU {
			// A direct pool has no CDN or middlebox to fit: 16 KB datagrams cut the packets, acks and seals per byte
			// by 4 against the 4 KB default (2.5.0). Any peer version reads them (the pool frame takes up to 64 KB).
			cfg.MaxPayload = directMTU
		}
	}
	cfg.MaxPayload = min(max(cfg.MaxPayload, MinPayload), hi)
	// M1/M15 (3.3.0): an explicit -mtu may not exceed what the carrier itself can frame. A carrier with a MaxMTU
	// advertises its hard ceiling (a direct pool: 16 KB); otherwise its MTU is the ceiling (shaped carriers, gre/ipip:
	// the header they add comes out of the 1400 B datagram, so mtu 1400 used to overflow the wire by up to 72 bytes).
	// The clamp lives here as well as in cmd/wattun so the server's admitted sessions obey the same ceiling.
	ceiling := prof.MaxMTU
	if ceiling <= 0 {
		ceiling = prof.MTU
	}
	if ceiling > 0 && cfg.MaxPayload > ceiling {
		cfg.MaxPayload = ceiling
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.SID == 0 {
		var b [8]byte
		if _, err := crand.Read(b[:]); err != nil {
			return nil, err
		}
		cfg.SID = binary.BigEndian.Uint64(b[:]) | 1
	}
	aead, err := sessionAEAD(cfg.Key, cfg.SID)
	if err != nil {
		return nil, err
	}
	s := &Session{
		cfg: cfg, sid: cfg.SID, io: pio, aead: aead, pskAead: aead, stop: make(chan struct{}),
		kexGrace: kexGrace, kexGiveUp: kexGiveUp, probeAfter: kexProbeAfter, probeFor: kexProbeFor,
		laneSeen: map[int]time.Time{}, streams: map[uint64]*Stream{}, tomb: map[uint64]int64{},
		nextSID: 1, now: time.Now(), wake: make(chan struct{}, 1),
		cc:          newCC(cfg.InitBps, cfg.MinBps, cfg.MaxBps, cfg.Slack),
		maxPlain:    cfg.MaxPayload - overhead,
		explicitMTU: explicitMTU,
		winSlack:    uint64(hi - overhead),
	}
	s.pingGap, s.maskFlip = cfg.PingEvery, time.Now()
	hp := HostProfile()
	s.winCap = hp.WinCap
	s.maxSessionWin = hp.MaxSessionWin
	if cfg.WinMax > 0 {
		s.winCap = min(max(cfg.WinMax, uint64(streamWindow)), 64<<20)
	}
	if !cfg.NoMask {
		s.hk = hdrMaskKey(cfg.Key)
		s.hkWords = newHdrMaskWords(s.hk)
		s.masked.Store(!cfg.Server)
	}
	s.cc.reliable = prof.Reliable
	s.cc.spread = prof.Spread
	s.cc.burstCap = cfg.BurstCap
	s.cc.rateTune = cfg.RateTune
	s.cc.lossAwareMode = cfg.LossCeiling
	s.cc.gov.mode = cfg.Governor
	s.cc.direct = prof.Reliable && cfg.Direct && !noDirect
	s.pin = s.cc.direct && !noPin && !isChooser(pio)                      // a chooser routes by its own lanes; PinLaneBase means another path there
	if prof.Reliable && cfg.MinBps == 2e5 && cfg.InitBps > s.cc.minRate { // default floor: never pace a TCP pool below its start rate
		s.cc.minRate = min(cfg.InitBps, cfg.MaxBps)
	}
	s.replayWin, s.ackMax, s.rxKeep, s.ackEvery = replayWin, 20, 64, 6
	if prof.Reliable { // pool reordering leaves a hole per stalled connection's packets: track and report more of them
		s.replayWin, s.ackMax, s.rxKeep = reliableReplayWin, 64, 512
		s.lateAck = !noLateAck
		s.ackEvery = 16 // TCP below never loses a datagram: fewer acks, less work for both ends (2.5.0); 2 ms still bounds it
	}
	if prof.Spread {
		s.replayWin = reliableReplayWin
		s.trackSpread()
	}
	if ch, ok := pio.(PathChooser); ok && ch.NumPaths() > 0 {
		s.replayWin = reliableReplayWin // paths of different delay put packets thousands of numbers behind each other
	}
	s.rxBits = make([]uint64, s.replayWin/64)
	if b, ok := pio.(Backlogger); ok && !noBacklog {
		s.backlog = b
	}
	s.deathIO, _ = pio.(DeathReporter) // per-IO death counter: repairs only after THIS carrier lost a conn
	if b, ok := pio.(BatchSender); ok && batchWantedFor(cfg.Batch) {
		s.batcher = b // BondIO and multiSubIO override SendBatch cleanly for per-path batching (4.6.7)
	}
	if copies(pio) {
		s.copier = true
	} else {
		s.plainBuf = make([]byte, 0, s.maxPlain)
	}
	s.dgIn = make(chan Datagram, dgramRxCap)
	if ch, ok := pio.(PathChooser); ok && ch.NumPaths() > 0 {
		s.chooser = ch
		s.cc.bond = true
		s.pcc = make([]pathCC, ch.NumPaths())
		s.smpBuf = make([]*sentPkt, ch.NumPaths())
		maxHi := hi
		for i := range s.pcc {
			pp := ch.PathProfile(i)
			s.pcc[i].reliable = pp.Reliable
			s.pcc[i].spread = pp.Spread
			s.cc.spread = s.cc.spread || pp.Spread
			if pp.MaxMTU > maxHi {
				maxHi = pp.MaxMTU
			}
		}
		s.winSlack = uint64(maxHi - overhead)
		s.cc.maxPathPlain = maxHi - overhead
		s.ackMax, s.rxKeep = 64, 512 // two paths reorder and double the holes: report as many ranges as the wire allows
		s.lateAck = !noLateAck       // 3.3.8: report older multipath holes too, even when a datagram leg is in the bond
		s.fb, _ = pio.(PathFeedback)
		s.bulkHolder, _ = pio.(interface{ BulkHeld() bool })
		if pr, ok := pio.(PathProber); ok {
			pr.SetProber(s.probePath)
		}
		s.syncBondPacer()
	}
	if !cfg.Server { // Bifrost (3.3.9): which bond legs are ":down" — the client announces their receive endpoints
		// (read outside the chooser block: only a bond implements PathDirs, but the emit path below is io-shaped)
		if pd, ok := pio.(PathDirs); ok {
			for i, d := range pd.PathDirs() {
				if d == DirDown {
					s.epLegs = append(s.epLegs, i)
				}
			}
		}
	}
	s.cc.maxPlain = s.maxPlain
	s.outCap = max(s.maxPlain+overhead, s.cc.maxPathPlain+overhead)
	if cfg.FEC {
		s.fec = newFec()
		s.fec.gate.onLoss, s.fec.gate.offLoss = cfg.FECOnLoss, cfg.FECOffLoss // F11: zero = no gate (3.3.0)
	}
	if cfg.Repair {
		s.repair = newRepair()
	}
	if cfg.NoiseBps > 0 {
		// L2: the idle clock exists only for -noise; with noise off the session does no lastUser bookkeeping at all.
		s.lastUser = s.now // noise measures idleness from the session's creation
		s.noise = &noiseState{bps: cfg.NoiseBps}
	}
	// A client run has its own random session id and with it its own key, so its packet numbers can start at 0 and two
	// clients on one key (two slots) are independent sessions. A restarted SERVER meets the same session id again, so
	// its packet numbers start at the wall clock in microseconds: a new run always continues above the old one (no
	// nonce reuse, and the client does not mistake the new packets for replays of the old ones). SetPNFloor keeps that
	// true when the wall clock steps back across a restart.
	if cfg.Server {
		s.nextPN = dirServerBit | max(uint64(time.Now().UnixMicro()), pnFloor.Load())&(1<<62-1)
	}
	s.acceptC = sync.NewCond(&s.mu)
	if !cfg.Server {
		for i := 0; i < cfg.Paths; i++ {
			s.lanes = append(s.lanes, i)
		}
	}
	if !noKex && !cfg.NoKex { // both ends generate an ephemeral X25519 key; onKex turns the exchange into a key switch (2.10.0)
		priv := make([]byte, 32)
		if _, err := crand.Read(priv); err != nil {
			return nil, err
		}
		pub, err := curve25519.X25519(priv, curve25519.Basepoint)
		if err != nil {
			return nil, err
		}
		s.kexPriv, s.kexPub, s.kexStart = priv, pub, s.now
	} else {
		// No key exchange: publish steady-state PSK key immediately so handleBatch runs from packet 1.
		s.rxKeys.Store(&[2]cipher.AEAD{s.aead, nil})
	}
	go s.recvLoop()
	go s.pump()
	return s, nil
}

// sessionAEAD derives the per-session key: the same PSK with another session id is a different key.
func sessionAEAD(key []byte, sid uint64) (cipher.AEAD, error) {
	h := sha256.New()
	h.Write([]byte("github.com/JohnWatsoon/WatTunnel/v2:"))
	h.Write(key)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], sid)
	h.Write(b[:])
	return chacha20poly1305.New(h.Sum(nil))
}

// sessionAEADEx derives the fresh key after the X25519 exchange (2.10.0, both ends): PSK, session id, both ephemeral
// public keys (client's first) and the shared secret all go into the hash. Everything sealed after the switch stays
// confidential even if the PSK leaks later (forward secrecy); the packets of the first RTT remain PSK-only.
func sessionAEADEx(key []byte, sid uint64, shared, clientPub, serverPub []byte) (cipher.AEAD, error) {
	h := sha256.New()
	h.Write([]byte("github.com/JohnWatsoon/WatTunnel/v2:"))
	h.Write(key)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], sid)
	h.Write(b[:])
	h.Write(clientPub)
	h.Write(serverPub)
	h.Write(shared)
	return chacha20poly1305.New(h.Sum(nil))
}

// sessionAESEx derives the fresh AES-128-GCM AEAD when both ends advertise hardware AES support via frCipher.
// Domain-separated from ChaCha20-Poly1305; uses the identical 12-byte nonce, 16-byte tag, and 8-byte AAD.
func sessionAESEx(key []byte, sid uint64, shared, clientPub, serverPub []byte) (cipher.AEAD, error) {
	h := sha256.New()
	h.Write([]byte("github.com/JohnWatsoon/WatTunnel/v2:aes128gcm:"))
	h.Write(key)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], sid)
	h.Write(b[:])
	h.Write(clientPub)
	h.Write(serverPub)
	h.Write(shared)
	blk, err := aes.NewCipher(h.Sum(nil)[:16])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// kexGrace is how long the key before the switch still authenticates in-flight packets. Every session copies it
// into its kexGrace field (timers reads the field), so a test can shrink one session's grace without racing other
// sessions' pumps. kexGiveUp is how long a client keeps offering before re-arming with fresh keys.
// kexProbeAfter/kexProbeFor bound the restart probe: a client that has switched keys but heard nothing for
// kexProbeAfter while it keeps sending suspects the peer restarted (a restarted peer cannot open the fresh
// key), and sends lone PSK-sealed kex offers for kexProbeFor so a restarted peer can authenticate it again.
var kexGrace = 30 * time.Second

var kexGiveUp = 10 * time.Second

var (
	kexProbeAfter = 4 * time.Second // a send this long after the last received packet starts the probe
	kexProbeFor   = 10 * time.Second
)

// onKex handles a peer frKex frame (s.mu held). The client offers on every packet (a second apart when the reply is
// lost) until the reply switches its key; the server answers every offer until a packet only the fresh key opens
// proves the client has switched. A peer key that yields the all-zero shared secret (a low-order point) ends the
// exchange: the session stays on the PSK key, exactly like talking to an older peer.
func (s *Session) onKex(pub []byte, now time.Time) {
	if noKex || s.kexPriv == nil || (s.kexDone && s.probeUntil.IsZero()) || len(pub) != 32 {
		return
	}
	if !s.cfg.Server {
		if s.oldAead != nil {
			return // an earlier reply already switched the key (nil again while probing, so a restarted peer's reply lands)
		}
		shared, err := curve25519.X25519(s.kexPriv, pub)
		if err != nil || allZero(shared) {
			s.kexPriv = nil
			return
		}
		fresh, err := sessionAEADEx(s.cfg.Key, s.sid, shared, s.kexPub, pub)
		if err != nil {
			s.kexPriv = nil
			return
		}
		s.oldAead, s.aead, s.kexAt, s.kexDone = s.aead, fresh, now, true
		s.kexShared = shared
		s.kexServerPub = append(s.kexServerPub[:0], pub...)
		s.kexCipher = 0
		s.probeUntil = time.Time{}
		s.pubRxKeys()
		return
	}
	if s.kexPeerPub != nil && s.kexAead != nil && bytes.Equal(s.kexPeerPub, pub) {
		s.kexReplyPend = true // our reply was lost: the client is still offering
		s.kexOfferAt = now
		return
	}
	// a different pub (the client re-armed with fresh keys after our reply was lost) or a stale
	// exchange (the old kexAead expired): start over with the offered key. Only the PSK-authenticated
	// peer reaches here, so substitution fails closed at the AEAD either way.
	shared, err := curve25519.X25519(s.kexPriv, pub)
	if err != nil || allZero(shared) {
		s.kexPriv = nil
		return
	}
	s.kexPeerPub = append([]byte(nil), pub...)
	s.kexShared = shared
	s.kexCipher = 0
	s.kexOfferAt = now
	fresh, err := sessionAEADEx(s.cfg.Key, s.sid, shared, pub, s.kexPub) // the client's public key first, as on the client side
	if err != nil {
		s.kexPriv = nil
		return
	}
	s.kexAead = fresh
	s.kexReplyPend = true
}

// onCipher upgrades the freshly-negotiated kex AEAD to hardware AES-128-GCM when both ends support it (s.mu held).
func (s *Session) onCipher(id byte) {
	if id != cipherAES128GCM || !hwAES || s.kexCipher != 0 || len(s.kexShared) != 32 || len(s.kexPub) != 32 {
		return
	}
	if s.cfg.Server {
		if s.kexDone || len(s.kexPeerPub) != 32 {
			return
		}
		if a, err := sessionAESEx(s.cfg.Key, s.sid, s.kexShared, s.kexPeerPub, s.kexPub); err == nil {
			s.kexAead = a
			s.kexCipher = cipherAES128GCM
		}
		return
	}
	if !s.kexDone || len(s.kexServerPub) != 32 {
		return
	}
	if a, err := sessionAESEx(s.cfg.Key, s.sid, s.kexShared, s.kexPub, s.kexServerPub); err == nil {
		s.aead = a
		s.kexCipher = cipherAES128GCM
		s.pubRxKeys()
		clear(s.kexShared)
		s.kexShared, s.kexServerPub = nil, nil
	}
}

// kexPending: this side has a frKex frame to send (the guards in build let such a packet out even when it is empty).
func (s *Session) kexPending() bool {
	if s.cfg.Server {
		return s.kexReplyPend && s.kexAead != nil
	}
	return s.kexPriv != nil && !s.kexDone
}

// kexReserve reports how many trailing bytes build() should leave open for appendKex on this packet so
// saturated bulk streams never starve the initial X25519 / AES-128-GCM handshake.
func (s *Session) kexReserve(now time.Time) int {
	if !s.kexPending() {
		return 0
	}
	if !s.cfg.Server && !s.kexSentAt.IsZero() && now.Sub(s.kexSentAt) < time.Second {
		return 0
	}
	need := 1 + len(s.kexPub)
	if (!s.cfg.Server && hwAES) || (s.cfg.Server && s.kexCipher == cipherAES128GCM) {
		need += 2
	}
	return need
}

// appendKex adds this side's frKex frame (and frCipher when advertising/confirming hardware AES-128-GCM) as the LAST
// frames of the packet. cipherAdded reports whether frCipher was appended so build defers frEndpoint to the next packet.
func (s *Session) appendKex(p []byte, now time.Time, maxLen int) ([]byte, bool) {
	wantCipher := (!s.cfg.Server && hwAES) || (s.cfg.Server && s.kexCipher == cipherAES128GCM)
	need := 1 + len(s.kexPub)
	if wantCipher {
		need += 2
	}
	if !s.kexPending() || len(p)+need > maxLen {
		return p, false
	}
	if !s.cfg.Server {
		if !s.kexSentAt.IsZero() && now.Sub(s.kexSentAt) < time.Second {
			return p, false
		}
		s.kexSentAt = now
	} else {
		s.kexReplyPend = false
	}
	p = append(append(p, frKex), s.kexPub...)
	if wantCipher {
		p = append(p, frCipher, cipherAES128GCM)
	}
	return p, wantCipher
}

// endpointEvery is the frEndpoint re-announce cadence (Bifrost, 3.3.9). The announced port never changes within
// a session (the ":down" kid's socket is bound once), so the repeat is pure loss redundancy; like the boot frame
// it rides packets that go out anyway instead of waking an idle sender (an idle tunnel must not grow a 2 pkt/s
// heartbeat — see the bootEvery comment in build).
const endpointEvery = 500 * time.Millisecond

// appendEndpoint adds one frEndpoint frame per ":down" leg as the LAST frames of an uplink packet, after frKex
// (an older peer stops parsing at either unknown type, which is exactly the wire-safety rule the frame rules
// require; both ends need 3.3.9 for ":up"/":down" to be honored, and a mixed pair degrades gracefully: the old
// server ignores the frame and never sends down the ":down" leg). The announce goes out on the first uplink
// packet and again every endpointEvery while packets flow; it is never the reason a packet goes out. The port
// comes from the leg's own bound socket; no IP is ever written — the server binds the announce to the packet's
// authenticated source address (see appendKex's guards for why the packet may still be emitted without it).
func (s *Session) appendEndpoint(p []byte, now time.Time) []byte {
	if len(s.epLegs) == 0 || (!s.epAt.IsZero() && now.Sub(s.epAt) < endpointEvery) {
		return p
	}
	lp, ok := s.io.(PathEndpoints)
	if !ok {
		return p
	}
	// bound the announce like appendKex bounds the kex: a full-size packet plus one frame per leg would exceed
	// maxPlain, and the oversized datagram rides no sendable path (ip fragmentation on udp, over the route MTU
	// on icmp) — found by the 2026-11-20 review (defect 3); bail without touching epAt, the next packet retries
	total := 0
	for _, i := range s.epLegs {
		port := lp.PathLocalPort(i)
		if port <= 0 || port > 65535 {
			return p // the leg's socket has no port yet (or none at all): retry on a later packet
		}
		total += 1 + uvlen(uint64(i)) + 2
	}
	if len(p)+total > s.maxPlain {
		return p
	}
	q := p
	for _, i := range s.epLegs {
		port := lp.PathLocalPort(i)
		q = append(q, frEndpoint)
		q = appendUv(q, uint64(i))
		var pb [2]byte
		binary.BigEndian.PutUint16(pb[:], uint16(port))
		q = append(q, pb[:]...)
	}
	s.epAt = now
	return q
}

func (s *Session) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	close(s.stop)
	for _, st := range s.streams {
		s.killStream(st, ErrSessionDead)
	}
	for _, b := range s.reasm { // incomplete fragments die with the session: return their bytes to the process cap
		reasmHeld.Add(-int64(b.bytes))
	}
	s.reasm = nil
	s.dropDgrams()
	s.acceptC.Broadcast()
	s.mu.Unlock()
	s.io.Close()
}

// SetMaxBps updates the session's pacing ceiling (bytes/s) live without restarting (4.6.3 hot-reload of max-mbps).
func (s *Session) SetMaxBps(bps float64) {
	if bps <= 0 {
		return
	}
	s.mu.Lock()
	s.cfg.MaxBps = bps
	s.cc.setMaxRate(bps, s.cfg.MinBps)
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *Session) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.stats
	st.RateBps, st.SRTT, st.MinRTT = s.cc.rate, s.cc.srtt, s.cc.minRTT
	st.CeilingBps, st.LossPct = s.cc.ceiling, s.cc.lossPct*100
	st.Streams, st.Inflight = len(s.streams), s.inflight
	st.FecState = "off"
	if s.fec != nil && s.fec.gate.on {
		st.FecState = "on"
	}
	st.CC, st.FloorBps, st.Cwnd = s.cc.diag, s.cc.floor(), s.cc.cwnd()
	st.LossTime, st.PTO, st.RelLossMul = s.cc.lossTime(), s.cc.pto(), s.cc.relLossMul
	for _, x := range s.streams {
		if len(x.retx) == 0 && x.snext < x.sbase+uint64(x.snd.n) && x.snext >= x.peerMax {
			st.WinBlocked++
		}
	}
	return st
}

// Load reports the open streams and the bytes in flight: what a client running several sessions (-sessions N)
// balances new streams on. Cheaper than Stats.
func (s *Session) Load() (streams, inflight int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.streams), s.inflight
}

// OpenStream starts a new stream (client side). Stream id 0 is NEVER handed out here: it is reserved for the
// scepter management stream (3.5.0, plan D2 — nextSID starts at 1, and the wrap guard below keeps it off 0 even
// after 2^64 stream ids). User streams therefore always have id >= 1, and an unpaired session simply never opens
// sid 0, which is the whole wire-compatibility story: an old peer cannot even see the reservation.
func (s *Session) OpenStream() (*Stream, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrSessionDead
	}
	if len(s.streams) >= maxStreams {
		return nil, ErrTooManyConns
	}
	if s.nextSID == 0 { // wrapped past 2^64-1: skip the reserved id instead of colliding with the scepter stream
		s.nextSID = 1
	}
	id := s.nextSID
	s.nextSID++
	return s.newStream(id), nil
}

// ScepterTomb is how long a closed sid-0 stream drops late frames. Every other id is never reused, so its 2-minute
// tombstone costs nothing; sid 0 is reopened by each DialScepter, and the long tombstone swallowed the redial (4.1.2).
const ScepterTomb = 3 * time.Second

// OpenScepter opens the reserved management stream at sid 0 (3.5.0, Scepter phase A). It is an ordinary reliable
// Stream — no new frame type — and only a session built with Config.Pairing may open it, so a mixed-version pair
// (the old end has no pairing material) exchanges zero scepter traffic and keeps today's behavior byte-identical.
func (s *Session) OpenScepter() (*Stream, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrSessionDead
	}
	if s.cfg.Pairing == nil {
		return nil, ErrNoPairing
	}
	if _, exists := s.streams[0]; exists {
		return nil, ErrTooManyConns // one scepter stream per session
	}
	return s.newStream(0), nil
}

// Paired reports whether this session carries a pairing credential (i.e. OpenScepter is allowed).
func (s *Session) Paired() bool { return s.cfg.Pairing != nil }

// CloseScepter kills the reserved sid-0 stream only — the ENGINE half of instant revocation (F8-revoke,
// 2026-11-22): the caller (cmd/wattun's .pairing poller, via ScepterState.ReloadPairing for the streams its
// state serves) tears down the management plane while the session and every user stream keep running, because
// the tunnel PSK is unchanged. The peer's scepter stream dies with the frRst, exactly like a Reset; no sid-0
// stream, nothing to do. Not a wrapper around Stream.Reset: that locks the session itself, and we hold it.
func (s *Session) CloseScepter() {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.streams[0]
	if !ok || st.dead {
		return
	}
	var f []byte
	f = append(f, frRst)
	f = appendUv(f, st.id)
	s.ctrl = append(s.ctrl, f)
	s.kick()
	s.killStream(st, ErrReset)
}

// Accept waits for a stream opened by the peer (server side).
func (s *Session) Accept() (*Stream, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.acceptQ) == 0 && !s.closed {
		s.acceptC.Wait()
	}
	if len(s.acceptQ) == 0 {
		return nil, ErrSessionDead
	}
	st := s.acceptQ[0]
	s.acceptQ = s.acceptQ[1:]
	return st, nil
}

func (s *Session) activate(st *Stream) {
	if st.inActive || st.dead || !st.sendable() {
		return
	}
	st.inActive = true
	s.enqueue(st)
	s.maySend.Store(true)
	s.txFreshBytes = max(s.txFreshBytes, 4096)
	s.kick()
}

// activateWrite queues a stream after Stream.Write and coalesces rapid sub-4 KB trickles across
// multiplexed high-RTT reliable streams instead of firing a futex + TLS write per tiny read (4.6.7).
func (s *Session) activateWrite(st *Stream, n int) {
	s.txFreshBytes += n
	if !st.inActive && !st.dead && st.sendable() {
		st.inActive = true
		s.enqueue(st)
		s.maySend.Store(true)
	}
	cw := s.coalesceWindow()
	if cw == 0 || s.txFreshBytes >= 4096 || s.now.Sub(s.lastSend) >= cw || s.pumpWait > cw {
		s.kick()
	}
}

// coalesceWindow returns a short micro-coalescing window (2–4 ms) for high-RTT reliable pools with
// multiple active streams. First packet after >= cw idle and writes/bursts >= 4 KB flush with 0 ms delay;
// low-RTT, local, single-stream, and datagram paths return 0 (4.6.7).
func (s *Session) coalesceWindow() time.Duration {
	if s.bulk.n == 0 && (s.cc.reliable || s.cc.anyRel) && s.cc.srtt >= 30*time.Millisecond && len(s.streams) >= 4 {
		w := s.cc.srtt / 20
		if w > 4*time.Millisecond {
			return 4 * time.Millisecond
		}
		if w < 2*time.Millisecond {
			return 2 * time.Millisecond
		}
		return w
	}
	return 0
}

func (s *Session) enqueue(st *Stream) {
	if !st.bulky(s.now) {
		s.prio.push(st)
	} else {
		s.bulk.push(st)
	}
}

func (s *Session) pick() *Stream {
	for s.prio.len() > 0 {
		st := s.prio.pop()
		if st.dead || !st.sendable() {
			st.inActive = false
			continue
		}
		if st.bulky(s.now) {
			s.bulk.push(st)
			continue
		}
		return st
	}
	for s.bulk.n > 0 {
		st := s.bulk.pop()
		if st.dead || !st.sendable() {
			st.inActive = false
			continue
		}
		return st
	}
	return nil
}

func (s *Session) requeue(st *Stream) {
	if st.dead || !st.sendable() {
		st.inActive = false
		return
	}
	s.enqueue(st)
}

func (s *Session) hasWork() bool {
	return len(s.dq) > 0 || s.hasStreamWork()
}

// hasQueuedWork is an O(1) check used on the hot ACK path to avoid scanning stream queues on every packet.
func (s *Session) hasQueuedWork() bool {
	return len(s.dq) > 0 || s.prio.len() > 0 || s.bulk.n > 0
}

func (s *Session) hasStreamWork() bool {
	work := func(st *Stream) bool { return !st.dead && st.sendable() }
	return s.prio.any(work) || s.bulk.any(work)
}

// ---- sending ----

// kick wakes the pump now: new data, a window update, or an ack-eliciting packet arrived.
func (s *Session) kick() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// nextWake computes the shortest actual deadline until pump() needs to act on a timer (4.6.4): delayed ACK (2 ms),
// pacer token refill, TCP pool backlog re-check (2 ms), cc.tick (50 ms), pool death repair (25 ms), or oldest unacked
// PTO. Replaces the blind 1 ms busy-loop whenever any packet was in flight, cutting low/moderate-load timer wakeups
// and lock churn by 10-20x without adding latency to active transfers (onAck/activate/handle still kick immediately).
func (s *Session) nextWake(now time.Time, batchFull bool) time.Duration {
	if batchFull {
		return time.Millisecond
	}
	return s.nextWakeWork(now, s.hasWork())
}

// ackDue: enough packets wait for an ack. Above ~12k packets/s an ack every 6 packets is only wakeups and syscalls on
// both ends (13k acks/s for a 110 MB/s download, a sixth of the receiver's CPU), so the acks are then spaced by
// ackGap, or 32 packets. At lower rates, ICMP's default ceiling included, nothing changes. Carriers
// that rotate ports keep every ack: the peer answers to the newest port, so acks are what moves a download on (5.0.0).
func (s *Session) ackDue(now time.Time) bool {
	return s.ackPend >= s.ackEvery && (s.ackPend >= 32 || s.chooser != nil || s.cc.spread || now.Sub(s.ackAt) >= ackGap)
}

const ackGap = 500 * time.Microsecond

// ackDelay bounds how long an unacknowledged packet waits before emitting a pure ACK when no outgoing
// data piggybacks it. On high-RTT reliable pools (>= 30 ms), scaling to min(srtt/6, 15 ms) coalesces bursts
// and eliminates the 2 ms delayed-ACK syscall/TLS storm without inflating measured RTT (wire ACK carries delayUs).
func (s *Session) ackDelay() time.Duration {
	if (s.cc.reliable || s.cc.anyRel) && s.cc.srtt >= 30*time.Millisecond {
		d := s.cc.srtt / 6
		if d > 15*time.Millisecond {
			return 15 * time.Millisecond
		}
		if d > 2*time.Millisecond {
			return d
		}
	}
	return 2 * time.Millisecond
}

func (s *Session) nextWakeWork(now time.Time, work bool) time.Duration {
	next := 100 * time.Millisecond
	if s.sentHead == len(s.sent) && !s.cc.draining && s.pingGap > 0 && (s.cfg.Server || s.kexPriv == nil || s.kexDone) {
		// Truly idle session: wake at the next keepalive/boot deadline (capped at 1 s) instead of 10 Hz (4.6.7).
		next = time.Second
		if rem := s.pingGap - now.Sub(s.lastSend); rem < next {
			if rem < 50*time.Millisecond {
				rem = 50 * time.Millisecond
			}
			next = rem
		}
		if s.cfg.Server && s.cfg.Boot != 0 {
			if rem := max(s.cfg.PingEvery, time.Second) - now.Sub(s.bootAt); rem < next {
				if rem < 50*time.Millisecond {
					rem = 50 * time.Millisecond
				}
				next = rem
			}
		}
	}
	if s.ackPend > 0 {
		d := s.ackDelay() - now.Sub(s.ackSince)
		if d < 200*time.Microsecond {
			d = 200 * time.Microsecond
		}
		if d < next {
			next = d
		}
	}
	if len(s.ctrl) > 0 || s.wantPing || len(s.probeQ) > 0 {
		if s.chooser != nil || len(s.lanes) > 0 {
			if time.Millisecond < next {
				next = time.Millisecond
			}
		}
	}
	if work {
		if s.held {
			if 2*time.Millisecond < next {
				next = 2 * time.Millisecond
			}
		} else if s.inflight >= s.cc.cwnd() {
			// cwnd-limited: onAck calls kick() immediately when inflight drops; PTO & cc.tick below bound recovery.
		} else if s.cc.tokens <= 0 && s.cc.rate > 0 {
			need := -s.cc.tokens + 1
			d := time.Duration(need / s.cc.rate * float64(time.Second))
			if d < time.Millisecond {
				d = time.Millisecond
			}
			if d < next {
				next = d
			}
		} else if cw := s.coalesceWindow(); cw > 0 && s.txFreshBytes > 0 && s.txFreshBytes < 4096 && len(s.dq) == 0 {
			d := cw - now.Sub(s.lastSend)
			if d < 200*time.Microsecond {
				d = 200 * time.Microsecond
			}
			if d < next {
				next = d
			}
		} else if s.chooser != nil || len(s.lanes) > 0 {
			if time.Millisecond < next {
				next = time.Millisecond
			}
		}
	}
	if s.sentHead < len(s.sent) {
		if d := 50*time.Millisecond - now.Sub(s.cc.tickAt); d < next {
			if d < time.Millisecond {
				d = time.Millisecond
			}
			next = d
		}
		if s.backlog != nil && (s.cc.reliable || s.cc.anyRel) && 50*time.Millisecond < next {
			next = 50 * time.Millisecond
		}
		pto := s.cc.pto()
		if s.cc.reliable && s.cc.relLossMul > 1 {
			if pp := s.cc.prioPTO(); pp < pto {
				pto = pp
			}
		}
		for i := s.sentHead; i < len(s.sent); i++ {
			if sp := s.sent[i]; !sp.done {
				d := pto - now.Sub(sp.at)
				if d < time.Millisecond {
					d = time.Millisecond
				}
				if d < next {
					next = d
				}
				break
			}
		}
	} else if s.cc.draining && 50*time.Millisecond < next {
		next = 50 * time.Millisecond
	}
	if s.fec != nil && s.fec.txN > 0 {
		if 2*time.Millisecond < next {
			next = 2 * time.Millisecond
		}
	}
	if s.repair != nil && len(s.repair.queue) > 0 {
		if time.Millisecond < next {
			next = time.Millisecond
		}
	}
	if s.noise != nil { // M14: follow the filler deadline, not the fixed 100 ms idle tick (which capped the rate)
		if d := s.noiseWake(now); d > 0 && d < next {
			next = d
		}
	}
	return next
}

func (s *Session) pump() {
	timer := time.NewTimer(time.Millisecond)
	defer timer.Stop()
	last := time.Now()
	var batch []outPkt
	runNow := false
	for {
		if runNow {
			runNow = false
			select {
			case <-s.stop:
				return
			default:
			}
		} else {
			select {
			case <-s.stop:
				return
			case <-timer.C:
			case <-s.wake:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
			}
		}
		now := time.Now()
		dt := now.Sub(last)
		last = now
		held := s.backlog != nil && s.maySend.Load() && s.backlog.Backlogged() // the carrier's own lock: asked outside ours
		s.mu.Lock()
		s.held = held
		s.now = now
		s.cc.refill(dt)
		s.timers(now)
		batch = batch[:0]
		batchBytes := 0
		batchFull := false
		for len(batch) < 160 && batchBytes < 256<<10 {
			o, ok := s.build(now)
			if !ok {
				break
			}
			batchBytes += len(o.p)
			batch = append(batch, o)
		}
		if len(batch) >= 160 || batchBytes >= 256<<10 {
			batchFull = true
		}
		if s.fec != nil {
			if o, ok := s.fecDue(now); ok {
				batch = append(batch, o)
			}
		}
		if s.repair != nil {
			if o, ok := s.repairDue(now); ok {
				batch = append(batch, o)
			}
		}
		if s.noise != nil {
			if o, ok := s.noiseDue(now); ok {
				batch = append(batch, o)
			}
		}
		work := s.hasWork()
		s.maySend.Store(work)
		var next time.Duration
		if batchFull {
			// Batch hit the L2-cache byte/count cap while more work may be ready: loop immediately without touching the timer heap.
			s.pumpSlow = false
			s.pumpWait = 0
			runNow = true
		} else {
			next = s.nextWakeWork(now, work)
			s.pumpWait = next
			s.pumpSlow = next > s.ackDelay()
		}
		s.mu.Unlock()
		for i := range batch { // AEAD outside the lock, so the receive side is not held up behind up to 160 seals
			s.sealOut(&batch[i])
		}
		if s.masked.Load() {
			for _, o := range batch {
				maskHdrWords(&s.hkWords, o.p)
			}
		}
		if s.batcher != nil && len(batch) > 1 {
			s.sendBatch(batch)
		} else {
			s.sendEach(batch)
		}
		if !runNow {
			timer.Reset(next)
		}
	}
}

func (s *Session) sendEach(batch []outPkt) {
	for _, o := range batch {
		if err := s.io.Send(o.p, o.lane); err != nil {
			s.mu.Lock()
			s.stats.Dropped++
			s.mu.Unlock()
		}
		if o.dupLane >= 0 {
			if err := s.io.Send(o.p, o.dupLane); err != nil { // both lanes' drops must be visible in /stats
				s.mu.Lock()
				s.stats.Dropped++
				s.mu.Unlock()
			}
		}
		s.putOut(o.p)
	}
}

// sendBatch hands everything the pacer released to the carrier in one call (sendmmsg on Linux).
func (s *Session) sendBatch(batch []outPkt) {
	ps, ls := s.bp[:0], s.bl[:0]
	for _, o := range batch {
		ps, ls = append(ps, o.p), append(ls, o.lane)
		if o.dupLane >= 0 {
			ps, ls = append(ps, o.p), append(ls, o.dupLane)
		}
	}
	if err := s.batcher.SendBatch(ps, ls); err != nil {
		s.mu.Lock()
		s.stats.Dropped++
		s.mu.Unlock()
	}
	for i, o := range batch {
		s.putOut(o.p)
		ps[i] = nil
	}
	clear(ps)
	s.bp, s.bl = ps[:0], ls[:0]
}

func (s *Session) nextLane() int {
	if len(s.lanes) == 0 {
		return -1
	}
	s.laneRR++
	return s.lanes[s.laneRR%len(s.lanes)]
}

// repairAfterDeath resends, at once, every unacked packet older than twice the smoothed RTT: when a pool connection
// dies, whatever was queued on it or still in its socket never arrives, and the stream behind each hole would stall
// for the whole loss timer (2 s on a direct carrier). Packets that were on healthy connections are usually acked by
// then; the few still in flight are sent twice, once per death.
func (s *Session) repairAfterDeath(now time.Time) {
	age := 2 * s.cc.srtt
	if age < 150*time.Millisecond {
		age = 150 * time.Millisecond
	}
	for i := s.sentHead; i < len(s.sent); i++ {
		sp := s.sent[i]
		if sp.done {
			continue
		}
		if now.Sub(sp.at) < age {
			break
		}
		s.lose(sp)
	}
	s.compact()
}

// noPin (WAT_NO_PIN=1) stripes direct pools' stream data over every connection again, for an A/B.
var noPin = os.Getenv("WAT_NO_PIN") != ""

// noDirect (WAT_NO_DIRECT=1) ignores Config.Direct, for an A/B.
var noDirect = os.Getenv("WAT_NO_DIRECT") != ""

// noBacklog (WAT_NO_BACKLOG=1) ignores the carrier's Backlogger, the pre-2.4.18 behaviour, for an A/B.
var noBacklog = os.Getenv("WAT_NO_BACKLOG") != ""

// Late ACKs. A reliable pool reorders across its connections: while one connection stalls, every packet it carries
// is a hole between the other connections' packets, and an ACK frame names only the newest 64 ranges (the receiver
// remembers 512). The stalled packets arrive later, below that window, so before this no ACK ever reported them and
// the sender's loss timer resent them all, and the more connections the more resends. Now each ACK first carries a
// frame with the received packets the main frame leaves out. Its delay is lateAckDelay, so a sender of any version
// takes no RTT sample from it and declares nothing lost by it (loss needs age > lossTime + delay); it only marks
// those packets delivered. Needs only the receiving end updated. WAT_NO_LATEACK=1 turns it off for an A/B.
const (
	lateAckDelay = 3600e6 // µs
	lateSinceMax = 16384  // received packet numbers kept between two ACKs
	lateKeep     = 4096   // late ranges waiting for an ACK
)

var noLateAck = os.Getenv("WAT_NO_LATEACK") != ""

// noKex (WAT_NO_KEX=1) turns the forward-secrecy key exchange off, for an A/B (2.10.0).
var noKex = os.Getenv("WAT_NO_KEX") != ""

// appendLateAck moves the packets received since the last ACK that the main frame will not cover into rxLate and
// encodes the newest of them as a late-ACK frame; what does not fit goes out with the next ACK.
func (s *Session) appendLateAck(p []byte, now time.Time) []byte {
	var cut uint64
	if n := len(s.rxRanges); n > s.ackMax {
		cut = s.rxRanges[n-s.ackMax].lo
	}
	for _, pn := range s.rxSince {
		if pn < cut {
			s.rxLate.add(pn, pn+1)
		}
	}
	s.rxSince = s.rxSince[:0]
	if len(s.rxLate) == 0 {
		return p
	}
	s.rxLate.trim(lateKeep)
	n := min(s.ackMax, len(s.rxLate), max(1, (s.maxPlain/4-24)/8))
	p = appendAck(p, s.rxLate, lateAckDelay, n)
	for _, r := range s.rxLate[len(s.rxLate)-n:] {
		s.stats.AckLate += r.hi - r.lo
	}
	s.rxLate = s.rxLate[:len(s.rxLate)-n]
	return p
}

func (s *Session) build(now time.Time) (outPkt, bool) {
	const none = -1
	if len(s.probeQ) > 0 {
		return s.buildProbe(now), true
	}
	if !s.probeUntil.IsZero() && s.kexPriv != nil && now.Sub(s.kexSentAt) >= time.Second {
		if o, ok := s.buildKexProbe(now); ok {
			return o, true
		}
	}
	ad := s.ackDelay()
	needAck := s.ackPend > 0 && (s.ackDue(now) || now.Sub(s.ackSince) >= ad)
	if !s.held && s.bulkHolder != nil && s.bulkHolder.BulkHeld() {
		s.held = true
	}
	canData := s.cc.tokens > 0 && s.inflight < s.cc.cwnd() && !s.held
	// The boot id lets a client notice a server restart; that needs the same cadence as the keepalive, not 1 Hz.
	// At the old fixed 1 s it was over half the idle cost of an otherwise silent tunnel on a billed link
	// (measured 2026-10-29: 8.2 of 15.5 MB/day). A shorter -ping-every keeps the old detection latency.
	bootEvery := max(s.cfg.PingEvery, time.Second)
	needBoot := s.cfg.Server && s.cfg.Boot != 0 && now.Sub(s.bootAt) >= bootEvery
	if !canData && !needAck && !s.wantPing && len(s.ctrl) == 0 && !needBoot && !s.kexPending() {
		if s.hasWork() {
			s.cc.limited = true
			s.noteLimit()
		}
		return outPkt{}, false
	}
	if !needAck && !s.wantPing && len(s.ctrl) == 0 && !needBoot && !s.kexPending() && len(s.dq) == 0 {
		if cw := s.coalesceWindow(); cw > 0 && s.txFreshBytes > 0 && s.txFreshBytes < 4096 && now.Sub(s.lastSend) < cw {
			return outPkt{}, false
		}
	}
	// Piggyback a small pending ACK onto an outgoing packet after 2 ms so light bidirectional flows avoid
	// emitting a separate pure-ACK packet + TLS write later, while heavy bidirectional bulk keeps 1 ACK per
	// ackEvery packets instead of attaching large multi-range SACK frames to every packet (4.6.7).
	piggyAck := !needAck && s.ackPend > 0 && len(s.rxLate) == 0 && len(s.rxRanges) <= 4 &&
		now.Sub(s.ackSince) >= 2*time.Millisecond &&
		(s.wantPing || len(s.ctrl) > 0 || needBoot || s.kexPending() || (canData && s.hasWork()))
	lane := -1
	if s.chooser == nil {
		if lane = s.nextLane(); lane < 0 {
			return outPkt{}, false
		}
	}
	prioSeen, bulkSeen := false, false
	pinSlot, pinned := 0, false
	var raw, p []byte
	if s.copier {
		raw = s.takeNextOut()
		p = raw[hdrLen:hdrLen]
	} else {
		p = s.plainBuf[:0]
	}
	sp := s.newSent()
	if needBoot {
		p = append(p, frBoot)
		p = appendUv(p, s.cfg.Boot)
		s.bootAt = now
	}
	if needAck || piggyAck {
		if s.lateAck {
			p = s.appendLateAck(p, now)
		}
		delay := uint64(now.Sub(s.rxAt) / time.Microsecond)
		p = appendAck(p, s.rxRanges, delay, s.ackMax)
		s.ackPend, s.ackAt = 0, now
		if len(s.rxLate) > 0 { // more than one frame's worth left: the next ACK goes out within 2 ms
			s.ackPend, s.ackSince = 1, now
		}
	}
	for len(s.ctrl) > 0 && len(p)+len(s.ctrl[0]) <= s.maxPlain {
		p = append(p, s.ctrl[0]...)
		sp.ctrl = append(sp.ctrl, s.ctrl[0])
		s.ctrl = s.ctrl[1:]
	}
	if s.wantPing {
		p = append(p, frPing)
		s.wantPing = false
		s.pingGap = s.nextPingGap()
		sp.ctrl = append(sp.ctrl, pingFrame)
	}
	pathMTU := s.maxPlain
	dgramFrag := false
	if canData {
		if nc, ok := s.chooser.(PathNextChooser); ok {
			np := nc.NextPath(false)
			prof := s.chooser.PathProfile(np)
			if prof.MaxMTU > 0 {
				limit := prof.MaxMTU - overhead
				if prof.NoDirect && prof.MTU > 0 && prof.MTU-overhead < limit {
					limit = prof.MTU - overhead
				}
				if !s.explicitMTU {
					if prof.MTU > 0 && prof.MTU-overhead > pathMTU {
						pathMTU = prof.MTU - overhead
					}
					if prof.Reliable && !prof.NoDirect && limit >= directMTU-overhead {
						pathMTU = directMTU - overhead
					}
				}
				if pathMTU > limit {
					pathMTU = limit
				}
			} else if !s.explicitMTU && pathMTU > MaxPayload-overhead {
				pathMTU = MaxPayload - overhead
			}
			// Hornet-MTU (3.3.9, -mtu-adapt): the path whose big packets a filter drops keeps its own sender-side
			// ceiling while the clamp holds; take min with the profile limit. No wire signal — the peer accepts
			// smaller packets without any frame, so a single end may enable it and mixed versions are safe. The
			// clamp auto-expires (hornetClampHold) and the detector re-fires if the losses persist.
			if cl, ok := s.chooser.(PathClamp); ok {
				if c := cl.PathClamp(np); c > 0 && pathMTU > c-overhead {
					pathMTU = c - overhead
				}
			}
		}
		// Datagrams go before stream data (they are interactive), but as the LAST frames of the packet so an old
		// peer that stops at the unknown type still sees everything before it. While streams have work, datagrams
		// take at most half of what is left, so a datagram flood cannot starve a bulk transfer.
		dbuf := s.dbuf[:0]
		if len(s.dq) > 0 && pathMTU > len(p) {
			dbuf = s.takeDgrams(dbuf, pathMTU-len(p), pathMTU, s.hasStreamWork())
			// If NextPath(false) picked a leg too small for an already-fragmented datagram while another live
			// leg fits it, ask the chooser for a fitting interactive path so the queue cannot stall on NextPath.
			if len(dbuf) == 0 && len(s.dq) > 0 && len(p) == 0 && s.chooser != nil {
				fitPath := s.chooser.ChoosePath(len(s.dq[0])+overhead, true)
				if fitMTU := s.pathWireMTU(fitPath) - overhead; fitMTU > pathMTU {
					pathMTU = fitMTU
					dbuf = s.takeDgrams(dbuf, pathMTU, pathMTU, s.hasStreamWork())
				}
			}
			s.dbuf = dbuf[:0]
		}
		room := pathMTU - len(dbuf)
		if kexNeed := s.kexReserve(now); kexNeed > 0 && room-kexNeed > 64 {
			room -= kexNeed
		}
		for room-len(p) > 40 {
			st := s.pick()
			if st == nil {
				break
			}
			isBulk := st.bulky(now)
			if s.pin && prioSeen && isBulk {
				// Keep interactive packets pure on the express lane so pinned bulk streams never split across
				// conns[0] and their pinned bulk slot (eliminates cross-connection reordering, 4.6.7).
				s.requeue(st)
				break
			}
			if isBulk {
				bulkSeen = true
			} else {
				prioSeen = true
			}
			np, sent, fit := st.emit(p, sp, room-len(p))
			if sent && !pinned {
				pinSlot, pinned = st.pin, true
			}
			if isBulk {
				s.bulk.charge(st, len(np)-len(p))
			}
			p = np
			s.requeue(st)
			if !sent {
				if !fit {
					break
				}
				continue
			}
		}
		if len(dbuf) > 0 {
			dgramFrag = dbuf[0] == frDgramFrag
			p = append(p, dbuf...)
			sp.dgram = true
		}
		if len(sp.frames) == 0 && len(p) == 0 && !s.kexPending() {
			if raw != nil {
				s.nextOut = raw[:hdrLen]
			}
			s.freeSent(sp)
			return outPkt{}, false
		}
		if s.cc.tokens <= 0 || s.inflight >= s.cc.cwnd() {
			if s.hasWork() {
				s.cc.limited = true
				s.noteLimit()
			}
		}
	}
	if len(p) == 0 && !s.kexPending() {
		if raw != nil {
			s.nextOut = raw[:hdrLen]
		}
		s.freeSent(sp)
		return outPkt{}, false
	}
	if len(sp.frames) > 0 {
		s.txFreshBytes = 0
	}
	if s.noise != nil && (len(sp.frames) > 0 || sp.dgram) { // L2: user data restarts the idle-noise clock (F13)
		s.lastUser = now
	}
	if s.chooser != nil { // bond: packets that carry young streams, datagrams, acks or are small want the fastest path
		lane = s.chooser.ChoosePath(len(p)+overhead, prioSeen || !bulkSeen || len(p)+overhead <= 330)
		// An ack-only packet is never acked, so a path used only for acks (a download's return path) would give no
		// feedback and a dead one would go unnoticed: every 16th such packet on a path carries a PING.
		if len(sp.frames) == 0 && len(sp.ctrl) == 0 && !sp.dgram && lane >= 0 && lane < len(s.pcc) {
			pc := &s.pcc[lane]
			// 5.0.0: or the second one after ackPingGap, because a stalled transfer brings only a few acks per second. Not the
			// first one: two idle ends would answer each other's PING with a PING forever.
			if pc.ackOnly++; pc.ackOnly >= 16 || pc.ackOnly >= 2 && now.Sub(pc.pingAt) >= ackPingGap {
				pc.ackOnly, pc.pingAt = 0, now
				p = append(p, frPing)
				sp.ctrl = append(sp.ctrl, pingFrame)
			}
		}
	}
	if s.pin && !sp.rtx {
		if pinned && !prioSeen {
			lane = PinLaneBase + pinSlot
		} else if !bulkSeen {
			lane = ExpressLane
		}
	}
	var capped bool
	if !dgramFrag {
		p, capped = s.appendKex(p, now, pathMTU)
	}
	if len(p) > 0 && s.repair != nil {
		n := len(p)
		p = s.repairCapDue(p, now)
		// a 3.3.9-3.4.2 peer stops parsing at frRepairCap and a new one stops after frEndpoint, so the two never
		// share a packet: the endpoint waits for the next packet (it is not marked sent)
		capped = capped || len(p) > n
		// frRepairAsk follows the SAME slot rule (review 999ef51): it is the last frame an old peer could
		// stop at, so when an ask rides this packet the endpoint waits too. The ask may follow the cap in
		// the same packet — an old peer has already stopped at the cap, a new peer reads through it — which
		// is why the ask extends the cap's slot instead of taking its own turn first.
		n = len(p)
		p = s.repairAskDue(p, now)
		capped = capped || len(p) > n
	}
	if len(p) > 0 && !capped {
		p = s.appendEndpoint(p, now) // Bifrost frEndpoint (3.3.9): LAST frames of an uplink packet, after frKex
	}
	if len(p) == 0 {
		if raw != nil {
			s.nextOut = raw[:hdrLen]
		}
		s.freeSent(sp)
		return outPkt{}, false
	}
	if (!s.cfg.NoShape || s.hk != nil) && len(sp.frames) == 0 && !sp.dgram {
		p = s.pad(p) // control-only packets (3.0.0); data packets are shaped by shapeData below, never both
	}
	if s.cfg.ShapeData > 0 && len(sp.frames) > 0 && !sp.dgram { // W7: pad stream-data packets to a realistic size
		n := 0
		for _, f := range sp.frames {
			n += f.n
		}
		p = s.shapeData(n, p)
	}
	var out []byte
	var pn uint64
	if raw != nil && len(p) > 0 && cap(raw) >= hdrLen+len(p)+tagLen && &raw[hdrLen : hdrLen+1][0] == &p[0] {
		pn = s.nextPN
		s.nextPN++
		out = raw[:hdrLen+len(p)]
		binary.BigEndian.PutUint64(out, s.sid)
		binary.BigEndian.PutUint64(out[8:], pn)
	} else {
		if raw != nil {
			s.nextOut = raw[:hdrLen]
		}
		out, pn = s.frame(p)
		if raw == nil && cap(p) > cap(s.plainBuf) {
			s.plainBuf = p[:0]
		}
	}
	size := len(out) + tagLen + ipIcmpHdr
	if len(sp.frames) > 0 || len(sp.ctrl) > 0 || sp.dgram {
		if s.fec != nil && (len(sp.frames) > 0 || sp.dgram) {
			s.fecNoteSent(pn, p)
		}
		if s.repair != nil && (len(sp.frames) > 0 || sp.dgram) {
			s.repairNoteSent(pn, p)
		}
		sp.pn, sp.at, sp.size, sp.lane = pn, now, size, lane
		sp.prio = len(sp.frames) > 0 && prioSeen && !bulkSeen
		s.sent = append(s.sent, sp)
		s.cc.sentN++
		s.inflight += size
		s.cc.tokens -= float64(size)
	} else {
		s.freeSent(sp) // ack-only: nothing to track
	}
	s.lastSend = now
	s.stats.PktsOut++
	n := len(out) + tagLen // the sealed size
	s.stats.BytesOut += uint64(n)
	dup := none
	s.hedgeTok += 0.08 * float64(n)
	if s.hedgeTok > 20000 {
		s.hedgeTok = 20000
	}
	if s.cfg.Hedge && len(sp.frames) > 0 && s.hedgeTok >= float64(n) && s.young(sp) && len(s.lanes) > 1 && s.chooser == nil {
		if l := s.nextLane(); l != lane {
			dup = l
			s.hedgeTok -= float64(n)
			s.cc.tokens -= float64(size)
			s.stats.PktsOut++
			s.stats.BytesOut += uint64(n)
		}
	}
	return outPkt{p: out, lane: lane, dupLane: dup, aead: s.aead}, true
}

// noteLimit records what held the sender back this tick (diagnostics).
func (s *Session) noteLimit() {
	if s.held {
		s.cc.heldLim = true
	} else if s.inflight >= s.cc.cwnd() {
		s.cc.cwndLim = true
	} else if s.cc.tokens <= 0 {
		s.cc.tokLim = true
	}
}

func (s *Session) seal(p []byte) ([]byte, uint64) { return s.sealWith(s.aead, p) }

func (s *Session) sealWith(a cipher.AEAD, p []byte) ([]byte, uint64) {
	pn := s.nextPN
	s.nextPN++
	// Allocate directly instead of borrowing from outStack: outStack is exclusively owned by pump() without s.mu,
	// whereas sealWith is used by cold restart probes and tests under s.mu (avoids a data race with pump/putOut).
	out := make([]byte, hdrLen, hdrLen+len(p)+tagLen)
	binary.BigEndian.PutUint64(out, s.sid)
	binary.BigEndian.PutUint64(out[8:], pn)
	copy(s.txNonce[4:], out[8:16])
	return a.Seal(out, s.txNonce[:], p, out[:8]), pn
}

// frame takes the next packet number and returns header + plaintext in an out buffer with room for the tag; the
// send loop seals it with sealOut once s.mu is released.
func (s *Session) frame(p []byte) ([]byte, uint64) {
	pn := s.nextPN
	s.nextPN++
	out := s.getOut(hdrLen + len(p) + tagLen)
	binary.BigEndian.PutUint64(out, s.sid)
	binary.BigEndian.PutUint64(out[8:], pn)
	return append(out, p...), pn
}

// sealOut encrypts a framed packet in place (the AEAD output exactly overlaps the plaintext, which Seal allows).
func (s *Session) sealOut(o *outPkt) {
	if o.aead == nil {
		return
	}
	copy(s.loopNonce[4:], o.p[8:16])
	o.p = o.aead.Seal(o.p[:hdrLen], s.loopNonce[:], o.p[hdrLen:], o.p[:8])
	o.aead = nil
}

// buildKexProbe sends the restart probe (client, while probeUntil is set): a lone frKex offer sealed with the PSK
// key, at most once a second. Only a restarted peer opens it; a live one drops it and keeps opening the data, which
// stays on the fresh key. Untracked: a live peer never acks it, and that must not count as loss.
func (s *Session) buildKexProbe(now time.Time) (outPkt, bool) {
	lane := -1
	if s.chooser == nil {
		if lane = s.nextLane(); lane < 0 {
			return outPkt{}, false
		}
	}
	s.kexSentAt = now // not lastSend: fresh-key pings must keep eliciting a live peer's answer
	kp := append(append(s.plainBuf[:0], frKex), s.kexPub...)
	if hwAES {
		kp = append(kp, frCipher, cipherAES128GCM)
	}
	out, _ := s.sealWith(s.pskAead, kp)
	s.stats.PktsOut++
	s.stats.BytesOut += uint64(len(out))
	return outPkt{p: out, lane: lane, dupLane: -1}, true
}

// probePath asks for a tiny ack-eliciting packet on one path (how the bond finds a dead carrier alive again).
func (s *Session) probePath(path int) {
	s.mu.Lock()
	if !s.closed && len(s.probeQ) < 16 {
		s.probeQ = append(s.probeQ, path)
	}
	s.mu.Unlock()
	s.kick()
}

// buildProbe sends one PING on the oldest requested path. It is not paced (a handful of bytes) but is tracked, so
// its ack revives the path and its loss is just counted. Uses pooled out buffers + sentPkt (0 allocs, 4.6.7).
func (s *Session) buildProbe(now time.Time) outPkt {
	lane := s.probeQ[0]
	s.probeQ = s.probeQ[1:]
	out, pn := s.frame(pingFrame)
	n := len(out) + tagLen
	size := n + ipIcmpHdr
	sp := s.newSent()
	sp.pn, sp.at, sp.size, sp.lane = pn, now, size, lane
	sp.ctrl = append(sp.ctrl, pingFrame)
	s.sent = append(s.sent, sp)
	s.inflight += size
	s.lastSend = now
	s.stats.PktsOut++
	s.stats.BytesOut += uint64(n)
	return outPkt{p: out, lane: lane, dupLane: -1, aead: s.aead}
}

// pathPTO: a tail packet on a slow path is not lost just because the fast path's timeout passed.
func (s *Session) pathPTO(lane int, pto time.Duration) time.Duration {
	if lane < 0 || lane >= len(s.pcc) {
		return pto
	}
	pc := &s.pcc[lane]
	if x := 3 * pc.srtt; x > pto {
		pto = x
	}
	if pc.srtt == 0 && pto < unsampledRTT {
		pto = unsampledRTT
	}
	if pc.reliable && pto < reliablePTO {
		pto = reliablePTO
	}
	return pto
}

// pathLost is the multipath loss rule: a packet is lost when later packets OF ITS OWN PATH were acked (count),
// or when it is older than that path's own loss time.
func (s *Session) pathLost(sp *sentPkt, delay, lt time.Duration, now time.Time) bool {
	if sp.lane < 0 || sp.lane >= len(s.pcc) {
		return now.Sub(sp.at) > lt+delay
	}
	pc := &s.pcc[sp.lane]
	if !pc.have || sp.pn > pc.largest {
		// Nothing later on ITS OWN path has been acked, so there is no evidence about this packet: the ack that
		// triggered this check came over another path, which may simply be faster. Leave it to the path's PTO.
		return false
	}
	if !pc.reliable && !pc.spread && pc.largest-sp.pn >= 4 {
		return true
	}
	if pc.srtt == 0 && lt < unsampledRTT {
		lt = unsampledRTT
	}
	if pc.srtt > 0 {
		x := pc.srtt + pc.srtt/4 + 3*time.Millisecond
		if pc.reliable && x < reliableLossTime {
			x = reliableLossTime
		}
		if x > lt {
			lt = x
		}
	}
	return now.Sub(sp.at) > lt+delay
}

func (s *Session) pathSample(lane int, r time.Duration, now time.Time) {
	if lane < 0 || lane >= len(s.pcc) || r <= 0 {
		return
	}
	pc := &s.pcc[lane]
	if pc.srtt == 0 {
		pc.srtt = r
	} else {
		pc.srtt = (7*pc.srtt + r) / 8
	}
	// Sliding two-bucket minRTT (matching paths.go): never jump pc.minRTT to a queued sample at 10 s, which
	// inflated pathMinRTT/cwnd and skewed RTT normalization on standing-queue legs.
	if pc.minRTT == 0 || r <= pc.minRTT {
		pc.minRTT, pc.minAt = r, now
		pc.minCand, pc.minCandAt = 0, time.Time{}
	} else {
		age := now.Sub(pc.minAt)
		if age >= pathMinHalf {
			if pc.minCand == 0 || r < pc.minCand {
				pc.minCand, pc.minCandAt = r, now
			}
		}
		if pc.minCand > 0 && ((age >= pathMinWin && pc.minCand <= pc.minRTT+max(25*time.Millisecond, pc.minRTT/2)) || age >= pathMinHard) {
			pc.minRTT, pc.minAt = pc.minCand, pc.minCandAt
			pc.minCand, pc.minCandAt = 0, time.Time{}
		}
	}
	pc.at = now
}

// unsampledRTT is assumed for a path that has not answered yet: far above any sane carrier, so its first packets
// are not declared lost (and the path killed) before the first ack can possibly arrive.
const unsampledRTT = time.Second

// pathAcked updates the per-path state from a batch of newly acked packets (ascending pn) and returns the rtt
// sample for the pacer, normalised so that it measures queueing, not which path the packet happened to take.
func (s *Session) pathAcked(acked []*sentPkt, largest uint64, delay time.Duration, now time.Time, rtt time.Duration) time.Duration {
	for i := range s.smpBuf {
		s.smpBuf[i] = nil
	}
	for _, sp := range acked {
		if sp.lane < 0 || sp.lane >= len(s.pcc) {
			continue
		}
		if pc := &s.pcc[sp.lane]; !pc.have || sp.pn > pc.largest {
			pc.largest, pc.have = sp.pn, true
		}
		s.smpBuf[sp.lane] = sp
	}
	var norm time.Duration
	for _, sp := range acked {
		var r time.Duration
		if sp.lane >= 0 && sp.lane < len(s.pcc) && s.smpBuf[sp.lane] == sp {
			if r = now.Sub(sp.at); sp.pn == largest || delay >= lateAckDelay*time.Microsecond/2 { // a late ACK: no sample
				r -= delay
			}
			if r > 0 {
				s.pathSample(sp.lane, r, now)
			} else {
				r = 0
			}
		}
		if s.fb != nil {
			s.fb.OnAck(sp.lane, r, sp.size)
		}
	}
	if rtt > 0 {
		var floor, ref time.Duration
		for _, sp := range acked {
			if sp.pn == largest && sp.lane >= 0 && sp.lane < len(s.pcc) {
				floor = s.pcc[sp.lane].minRTT
				s.cc.relLeg = s.pcc[sp.lane].reliable && !s.cc.reliable
			}
		}
		for i := range s.pcc {
			pc := &s.pcc[i]
			if m := pc.minRTT; m > 0 && now.Sub(pc.at) < 5*time.Second && (ref == 0 || m < ref) {
				ref = m
			}
		}
		if ref == 0 {
			for i := range s.pcc {
				if m := s.pcc[i].minRTT; m > 0 && (ref == 0 || m < ref) {
					ref = m
				}
			}
		}
		if ref > 0 && s.cc.minRTT > 0 && ref > s.cc.minRTT && now.Sub(s.cc.minRTTAt) > 5*time.Second {
			// A faster leg went silent/dead; raise the normalized baseline to the fastest active leg so PROBE_RTT does not deadlock.
			s.cc.minRTT, s.cc.minRTTAt = ref, now
		}
		if floor > 0 && ref > 0 {
			norm = max(rtt-floor+ref, time.Microsecond)
		} else {
			norm = rtt
		}
	}
	var hi, hiMin time.Duration
	for i := range s.pcc {
		if pc := &s.pcc[i]; now.Sub(pc.at) < 5*time.Second {
			if pc.srtt > hi {
				hi = pc.srtt
			}
			if pc.minRTT > hiMin {
				hiMin = pc.minRTT
			}
		}
	}
	s.cc.pathRTT = hi
	s.cc.pathMinRTT = hiMin
	return norm
}

func (s *Session) syncBondPacer() {
	pm, ok := s.io.(pathPacerModer)
	if !ok {
		return
	}
	rel, dir, anyRel, icmpClamp := pm.PacerMode()
	s.cc.anyRel = anyRel
	if rel && !s.cc.reliable {
		s.cc.reliable = true
		s.cc.resetBW()
		if s.cfg.MinBps == 2e5 && s.cc.minRate < 8e6 {
			s.cc.minRate = min(8e6, s.cfg.MaxBps)
			if s.cc.rate < s.cc.minRate {
				s.cc.rate = s.cc.minRate
			}
		}
	} else if !rel && s.cc.reliable {
		s.cc.reliable = false
		s.cc.draining = false
		s.cc.probeLowAt = time.Time{}
		s.cc.minRate = s.cc.hardMin
		if icmpClamp && s.cc.rate > ICMPPathBps {
			s.cc.rate = min(ICMPPathBps, s.cfg.MaxBps)
		}
	}
	s.cc.direct = dir && !noDirect
}

// timers: loss on tail packets, keepalive, pacing adjustments, tombstone pruning.
func (s *Session) timers(now time.Time) {
	if s.chooser != nil {
		s.syncBondPacer()
	}
	s.cc.inflight = s.inflight // PROBE_RTT drains until this reaches its floor
	s.cc.tick(now)
	if s.backlog != nil && (s.cc.reliable || s.cc.anyRel) { // a pool connection died: what it held is gone, resend old packets now
		var d uint64
		if s.deathIO != nil {
			d = s.deathIO.ConnDeaths() // only this carrier's churn wakes the repair
		} else {
			d = poolConnDeaths.Load()
		}
		if d != s.deaths {
			s.deaths = d
			s.repairAfterDeath(now)
		}
	}
	if s.sentHead < len(s.sent) {
		pto := s.cc.pto()
		prioPTO := pto
		if s.cc.reliable && s.cc.relLossMul > 1 {
			if pp := s.cc.prioPTO(); pp < prioPTO {
				prioPTO = pp
			}
		}
		for i := s.sentHead; i < len(s.sent); i++ {
			sp := s.sent[i]
			if sp.done {
				continue
			}
			age := now.Sub(sp.at)
			if age < prioPTO {
				break
			}
			lim := pto
			if sp.prio && prioPTO < lim {
				lim = prioPTO
			}
			if age < lim {
				continue
			}
			if s.chooser != nil && age < s.pathPTO(sp.lane, lim) {
				continue
			}
			s.lose(sp)
		}
		s.compact()
	}
	if now.Sub(s.lastSend) > s.pingGap {
		s.wantPing = true
	}
	if s.hk != nil && s.cfg.LegacyMaskFlip && !s.cfg.Server && s.lastAuth.IsZero() && now.Sub(s.maskFlip) > 3*time.Second {
		s.masked.Store(!s.masked.Load()) // -legacy-mask-flip: the peer may speak only the other header form
		s.maskFlip = now
	}
	// Silence this long means the session is dead: reset it and let it rebuild. A raised -ping-every means longer
	// legitimate silences (both ends ping on their own value), so scale with it like Server.IdleTimeout does -
	// otherwise -ping-every 40/60 killed every open stream every 30 s (2026-10-29).
	if !s.lastRecv.IsZero() && now.Sub(s.lastRecv) > max(30*time.Second, 3*s.cfg.PingEvery) {
		if s.hk != nil && s.cfg.LegacyMaskFlip && !s.cfg.Server {
			s.masked.Store(!s.masked.Load()) // -legacy-mask-flip: a peer downgraded or upgraded while we were silent
			s.peerMaskOK.Store(false)
			s.maskFlip = now
		}
		s.resetAll(ErrSessionDead)
		// Re-arm with now, not zero: zeroing lastRecv disarmed the watchdog permanently (audit
		// 2026-10-22), so a client session that never recovered kept streams opened after the
		// reset blocked forever. Alive() now blips true for <=10 s per 30 s cycle; LastRecv()
		// and monitors read lastAuth, which stays honest.
		s.lastRecv = now
	}
	if len(s.tomb) > 0 && now.Sub(s.lastTombPrune) >= 5*time.Second {
		s.lastTombPrune = now
		nowNS := monoNS(now)
		const tombKeepNS = int64(2 * time.Minute)
		for id, t := range s.tomb {
			if nowNS-t > tombKeepNS {
				delete(s.tomb, id)
			}
		}
		if len(s.tomb) == 0 {
			s.tomb = map[uint64]int64{} // release map buckets after heavy stream churn
		}
	}
	// Reclaim cached per-session buffers when quiet so idle sessions sit near zero RAM (4.6.5).
	if s.sentHead == len(s.sent) && now.Sub(s.lastSend) > 10*time.Second && now.Sub(s.lastIdleTrim) > 10*time.Second {
		s.lastIdleTrim = now
		if len(s.outStack) > 0 {
			clear(s.outStack)
			s.outStack = nil
		}
		s.nextOut = nil
		if len(s.spFree) > 16 {
			clear(s.spFree[16:])
			s.spFree = s.spFree[:16]
		}
		if cap(s.sent) > 256 && len(s.sent) == 0 {
			s.sent = nil
			s.sentHead = 0
		}
		if cap(s.rxSince) > 256 && len(s.rxSince) == 0 {
			s.rxSince = nil
		}
		if len(s.dq) == 0 && cap(s.dq) > 0 {
			s.dq = nil
		}
	}
	if len(s.reasm) > 0 && now.Sub(s.lastReasmPrune) >= fragKeep {
		s.lastReasmPrune = now
		s.pruneReasm(now)
	}
	if len(s.laneSeen) > 0 && now.Sub(s.lastLanePrune) >= 5*time.Second {
		s.lastLanePrune = now
		for l, t := range s.laneSeen {
			if now.Sub(t) > 20*time.Second {
				delete(s.laneSeen, l)
				s.rebuildLanes()
			}
		}
	}
	if s.oldAead != nil && now.Sub(s.kexAt) > s.kexGrace {
		s.oldAead = nil // long past the switch: in-flight old-key packets are gone, and the PSK must not authenticate anything again
		s.pubRxKeys()
	}
	if !s.cfg.Server && s.kexPriv != nil && !s.kexDone && now.Sub(s.kexStart) > s.kexGiveUp {
		// no reply within the window: re-arm with FRESH keys instead of giving up forever, so an
		// exchange whose replies were lost still completes once the path recovers (a new pub makes the
		// server re-engage). An older peer just keeps ignoring the frame; the offer rides existing
		// packets at most once a second (audit 2026-10-21).
		priv := make([]byte, 32)
		if _, err := crand.Read(priv); err != nil {
			s.kexPriv = nil
			return
		}
		pub, err := curve25519.X25519(priv, curve25519.Basepoint)
		if err != nil {
			s.kexPriv = nil
			return
		}
		s.kexPriv, s.kexPub, s.kexStart = priv, pub, now
		clear(s.kexShared)
		s.kexShared, s.kexServerPub, s.kexCipher = nil, nil, 0
	}
	if !s.probeUntil.IsZero() && now.After(s.probeUntil) {
		s.probeUntil = time.Time{} // no restarted peer answered: back to the fresh key alone (re-probes if still silent)
		s.pubRxKeys()
	}
	if !s.cfg.Server && s.kexDone && s.probeUntil.IsZero() && !s.lastRecv.IsZero() && s.lastSend.Sub(s.lastRecv) > s.probeAfter {
		// we switched keys but the peer went silent while we keep sending: either the path died, or
		// the peer RESTARTED and can no longer open the fresh key (2.10.0 regression the frBoot frame
		// used to cover: a restarted server could never authenticate the switched client, so the boot
		// id never reached it and every stream hung). Probe: send lone PSK-sealed offers (buildKexProbe)
		// and accept PSK packets for a while, so a restarted peer re-authenticates us and re-runs the kex.
		// "Silent" means we sent probeAfter past the last packet we heard: an idle session whose keepalives
		// are rarer than probeAfter (-ping-every) is not probed forever.
		// Data stays on the fresh key: a peer that is alive, only cut off, keeps opening it (sealing the
		// data with the PSK blackholed it at a live peer past kexGrace and gave it no forward secrecy),
		// and kexDone stays set so a later real restart is still detected.
		s.probeUntil = now.Add(s.probeFor)
		s.oldAead = nil // the PSK key takes over as the receive fallback while probing
		s.pubRxKeys()
	}
	if s.cfg.Server && !s.kexDone && s.kexAead != nil && now.Sub(s.kexOfferAt) > s.kexGrace {
		// the client never switched: stop paying one failed fresh-key open per packet for the rest of
		// the session. A live client offers until its reply lands, refreshing kexOfferAt (audit 2026-10-21).
		s.kexAead, s.kexPeerPub = nil, nil
		clear(s.kexShared)
		s.kexShared, s.kexCipher = nil, 0
	}
}

func (s *Session) rebuildLanes() {
	if !s.cfg.Server {
		return
	}
	// Keep the last known set when every lane has aged out. A client quiet for longer than the laneSeen prune
	// (20 s, see timers) used to leave a server with no lane at all, and build() then sent nothing - not even the
	// boot frame - until the client spoke again. Never observed at the default 2 s ping, but it muted a server
	// whose -ping-every was raised (2026-10-29).
	if len(s.laneSeen) == 0 && len(s.lanes) > 0 {
		return
	}
	s.lanes = s.lanes[:0]
	for l := range s.laneSeen {
		s.lanes = append(s.lanes, l)
	}
}

func (s *Session) resetAll(err error) {
	for _, st := range s.streams {
		s.killStream(st, err)
	}
	s.prio, s.ctrl = streamQ{}, nil
	s.bulk.reset()
	s.sent, s.sentHead, s.inflight = nil, 0, 0
	s.lastRxSt, s.lastAckSt = nil, nil
	s.dropDgrams()
}

func (s *Session) lose(sp *sentPkt) {
	sp.done, sp.lost = true, true
	s.cc.lostN++
	s.cc.diag.Lost++
	relLane := s.chooser == nil || (sp.lane >= 0 && sp.lane < len(s.pcc) && s.pcc[sp.lane].reliable)
	if s.cc.reliable && relLane && (len(sp.frames) > 0 || len(sp.ctrl) > 0) {
		// Remember it: the packet is the oldest in flight, so compact frees it at once, and a late ack (TCP delivered
		// it after all) could otherwise never be matched (2.4.9 missed most of them).
		if len(s.lostRing) >= lostRingMax {
			s.lostRing = append(s.lostRing[:0], s.lostRing[len(s.lostRing)-lostRingMax/2:]...)
		}
		s.lostRing = append(s.lostRing, lostRec{sp.pn, sp.at, sp.lane})
	}
	s.inflight -= sp.size
	if s.fb != nil {
		// Hornet-MTU (3.3.9, -mtu-adapt): when the io carries the sized feedback (the bond ios), the loss also
		// feeds its big-packet detector — the plain OnLoss stays for ios that only implement PathFeedback.
		if ls, ok := s.fb.(PathLossSizer); ok {
			ls.OnLossSized(sp.lane, sp.size)
		} else {
			s.fb.OnLoss(sp.lane)
		}
	}
	if s.fec != nil && len(sp.frames) > 0 {
		s.fec.onLoss()
	}
	if s.repair != nil && len(sp.frames) > 0 {
		s.repair.onLoss()
	}
	if len(sp.frames) > 0 || len(sp.ctrl) > 0 { // a lost datagram-only packet repairs nothing: it only frees its bytes
		s.stats.Retrans++
	}
	for _, f := range sp.frames {
		if st := s.streams[f.sid]; st != nil {
			st.onLost(f)
		}
	}
	s.ctrl = append(s.ctrl, sp.ctrl...)
	// a lost PING needs no resend: the next keepalive tick covers it
	if len(s.ctrl) > 0 {
		keep := s.ctrl[:0]
		for _, c := range s.ctrl {
			if len(c) == 1 && c[0] == frPing {
				continue
			}
			keep = append(keep, c)
		}
		s.ctrl = keep
	}
}

func (s *Session) compact() {
	for s.sentHead < len(s.sent) && s.sent[s.sentHead].done {
		s.freeSent(s.sent[s.sentHead])
		s.sent[s.sentHead] = nil
		s.sentHead++
	}
	if s.sentHead > 2048 {
		s.sent = append(s.sent[:0], s.sent[s.sentHead:]...)
		s.sentHead = 0
	}
}

// ---- receiving ----

type maskedReceiver interface {
	recvMasked() (p []byte, lane int, src net.Addr, masked bool, err error)
}

// rxItem is one received datagram drained by a batch-capable PacketIO (subIO, TCPPoolClient, ReverseListenIO).
type rxItem struct {
	p      []byte
	lane   int
	src    net.Addr
	masked bool
}

type batchReceiver interface {
	recvBatch(dst []rxItem) (int, error)
}

// batchReleaser lets Session.recvLoop return refcounted receive slabs immediately after a batch is handled,
// so idle sessions pin zero 64 KB slabs between bursts.
type batchReleaser interface {
	releaseBatch()
}

type decPkt struct {
	pn         uint64
	lane       int
	src        net.Addr
	rawLen     int
	start, end int
	peerMasked bool
	bootReset  bool
}

func (s *Session) recvLoop() {
	var bo recvBackoff
	if br, ok := s.io.(batchReceiver); ok {
		rel, _ := s.io.(batchReleaser)
		var rawBatch [16]rxItem
		var decBatch [16]decPkt
		var lastBatchAt time.Time
		singleStreak := 0
		for {
			n, err := br.recvBatch(rawBatch[:])
			if err != nil {
				select {
				case <-s.stop:
					return
				default:
					bo.fail(err, s.cfg.Logf, "session receive")
					continue
				}
			}
			bo.ok()
			if n == 1 {
				it := rawBatch[0]
				s.handlePacket(it.p, it.lane, it.src, it.masked)
				if cap(s.openBatchBuf) > 0 {
					if singleStreak++; singleStreak >= 64 {
						singleStreak = 0
						if time.Since(lastBatchAt) > 2*time.Second {
							s.openBatchBuf = nil
						}
					}
				}
			} else {
				singleStreak = 0
				lastBatchAt = time.Now()
				s.handleBatch(rawBatch[:n], decBatch[:0])
			}
			if rel != nil {
				rel.releaseBatch()
			}
		}
	}
	mr, hasMasked := s.io.(maskedReceiver)
	for {
		var (
			raw       []byte
			lane      int
			src       net.Addr
			preMasked bool
			err       error
		)
		if hasMasked {
			raw, lane, src, preMasked, err = mr.recvMasked()
		} else {
			raw, lane, src, err = s.io.Recv()
		}
		if err != nil {
			select {
			case <-s.stop:
				return
			default:
				bo.fail(err, s.cfg.Logf, "session receive")
				continue
			}
		}
		bo.ok()
		s.handlePacket(raw, lane, src, preMasked)
	}
}

// handleBatch decrypts a burst of ready datagrams outside s.mu and applies all of them under a single s.mu lock,
// amortizing mutex contention, time.Now(), and reader wakeups under heavy load (4.6.5).
func (s *Session) handleBatch(items []rxItem, dec []decPkt) {
	k := s.rxKeys.Load()
	if k == nil { // still in initial kex handshake: process sequentially
		for _, it := range items {
			s.handlePacket(it.p, it.lane, it.src, it.masked)
		}
		return
	}
	first, fall := k[0], k[1]
	s.openBatchBuf = s.openBatchBuf[:0]
	for _, it := range items {
		raw := it.p
		if len(raw) < hdrLen+tagLen+1 {
			continue
		}
		peerMasked := it.masked
		if it.masked {
			if binary.BigEndian.Uint64(raw) != s.sid {
				continue
			}
		} else if binary.BigEndian.Uint64(raw) != s.sid {
			if s.hk == nil {
				continue
			}
			maskHdrWords(&s.hkWords, raw)
			if binary.BigEndian.Uint64(raw) != s.sid {
				continue
			}
			peerMasked = true
		}
		pn := binary.BigEndian.Uint64(raw[8:])
		if (pn&dirServerBit != 0) == s.cfg.Server {
			continue
		}
		dup := s.rxDup(pn)
		var dupNow time.Time
		if dup {
			dupNow = time.Now()
			if s.cfg.Server || s.peerBoot == 0 || dupNow.Sub(s.dupCheckAt) < 50*time.Millisecond {
				continue
			}
		}
		copy(s.rxNonce[4:], raw[8:16])
		start := len(s.openBatchBuf)
		out, err := first.Open(s.openBatchBuf, s.rxNonce[:], raw[hdrLen:], raw[:8])
		if err != nil && fall != nil {
			out, err = fall.Open(s.openBatchBuf[:start], s.rxNonce[:], raw[hdrLen:], raw[:8])
		}
		if err != nil {
			if dup {
				s.dupCheckAt = dupNow
			}
			continue
		}
		s.openBatchBuf = out
		end := len(s.openBatchBuf)
		bootReset := dup && hasNewBoot(s.openBatchBuf[start:end], s.peerBoot)
		if dup && !bootReset {
			s.openBatchBuf = s.openBatchBuf[:start]
			s.dupCheckAt = dupNow
			continue
		}
		if s.hk != nil && s.masked.Load() != peerMasked && (s.cfg.Server || !s.peerMaskOK.Load()) {
			s.masked.Store(peerMasked)
		}
		dec = append(dec, decPkt{
			pn: pn, lane: it.lane, src: it.src, rawLen: len(raw),
			start: start, end: end, peerMasked: peerMasked, bootReset: bootReset,
		})
	}
	if len(dec) == 0 {
		return
	}
	now := time.Now()
	s.mu.Lock()
	s.now = now
	s.deferWake = true
	for _, d := range dec {
		s.applyDecryptedLocked(d.pn, d.lane, d.src, d.rawLen, s.openBatchBuf[d.start:d.end], d.bootReset, now)
	}
	s.deferWake = false
	for i, st := range s.wakeList {
		st.wakePending = false
		if st.rcWait > 0 {
			st.rc.Broadcast()
		}
		s.wakeList[i] = nil
	}
	s.wakeList = s.wakeList[:0]
	s.mu.Unlock()
}

func hasNewBoot(plain []byte, cur uint64) bool {
	if len(plain) < 2 || plain[0] != frBoot {
		return false
	}
	r := &reader{b: plain[1:]}
	boot := r.uv()
	return r.err == nil && boot != cur
}

func (s *Session) handle(raw []byte, lane int, src net.Addr) {
	s.handlePacket(raw, lane, src, false)
}

func (s *Session) handlePacket(raw []byte, lane int, src net.Addr, preMasked bool) {
	if len(raw) < hdrLen+tagLen+1 {
		return
	}
	peerMasked := preMasked
	if preMasked {
		if binary.BigEndian.Uint64(raw) != s.sid {
			return
		}
	} else if binary.BigEndian.Uint64(raw) != s.sid {
		if s.hk == nil {
			return
		}
		maskHdrWords(&s.hkWords, raw)
		if binary.BigEndian.Uint64(raw) != s.sid {
			return
		}
		peerMasked = true
	}
	pn := binary.BigEndian.Uint64(raw[8:])
	if (pn&dirServerBit != 0) == s.cfg.Server { // our own direction: reflected or foreign
		return
	}
	dup := s.rxDup(pn) // fast path: rxBits and rxLargest are owned by recvLoop; checked with 0 locks
	var dupNow time.Time
	if dup {
		dupNow = time.Now()
		if s.cfg.Server || s.peerBoot == 0 || dupNow.Sub(s.dupCheckAt) < 50*time.Millisecond {
			return // not counted: unauthenticated junk with a known sid/pn must not pollute the loss stats
		}
	}
	var first, fall cipher.AEAD
	var freshRx cipher.AEAD
	if k := s.rxKeys.Load(); k != nil {
		// steady state: the kex is done; timers() (pump goroutine) changes these keys under s.mu, so they are
		// published atomically instead of read as plain fields here
		first, fall = k[0], k[1]
	} else {
		// Handshake phase: snapshot under lock
		s.mu.Lock()
		first, fall = s.aead, s.oldAead
		freshRx = s.kexAead
		if freshRx != nil {
			first, fall = freshRx, s.aead
		}
		s.mu.Unlock()
	}
	copy(s.rxNonce[4:], raw[8:16])
	plain, err := first.Open(s.openBuf[:0], s.rxNonce[:], raw[hdrLen:], raw[:8])
	if err != nil && fall != nil {
		plain, err = fall.Open(s.openBuf[:0], s.rxNonce[:], raw[hdrLen:], raw[:8])
		freshRx = nil
	}
	if err != nil {
		if dup {
			s.dupCheckAt = dupNow
		}
		return // not ours: stay silent
	}
	bootReset := dup && hasNewBoot(plain, s.peerBoot)
	if dup && !bootReset {
		s.dupCheckAt = dupNow
		return
	}
	if s.hk != nil && s.masked.Load() != peerMasked && (s.cfg.Server || !s.peerMaskOK.Load()) { // answer in the header form the peer spoke
		s.masked.Store(peerMasked)
	}
	s.openBuf = plain[:0]
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now = now
	if freshRx != nil { // a packet only the fresh key opens: the peer has switched, so we seal our own packets with it too
		s.oldAead, s.aead, s.kexAead, s.kexAt, s.kexDone = fall, first, nil, now, true
		clear(s.kexShared)
		s.kexShared = nil
		s.pubRxKeys()
	}
	s.applyDecryptedLocked(pn, lane, src, len(raw), plain, bootReset, now)
}

func (s *Session) applyDecryptedLocked(pn uint64, lane int, src net.Addr, rawLen int, plain []byte, bootReset bool, now time.Time) {
	if !bootReset && s.rxDup(pn) { // re-check under the lock: only authenticated duplicates count (audit 2026-10-22)
		if s.rxLargest-pn >= s.replayWin {
			s.stats.RxTooOld++
		} else {
			s.stats.RxDup++
		}
		return
	}
	s.curRxPN = pn
	s.rxMark(pn, now)
	s.rxRanges.add(pn, pn+1)
	s.rxRanges.trim(s.rxKeep)
	if s.lateAck && len(s.rxSince) < lateSinceMax {
		s.rxSince = append(s.rxSince, pn)
	}
	if s.fec != nil {
		s.fecKeep(pn, plain, now)
	}
	if s.repair != nil {
		s.repairKeep(pn, plain)
	}
	firstContact := s.lastAuth.IsZero()
	s.lastRecv, s.lastAuth = now, now
	s.lastAuthNS.Store(now.UnixNano())
	s.stats.PktsIn++
	s.stats.BytesIn += uint64(rawLen)
	if s.cfg.Server {
		s.noteSrcPort(src)
		s.io.SetPeer(src)
		if _, ok := s.laneSeen[lane]; !ok {
			s.laneSeen[lane] = now
			s.rebuildLanes()
		}
		s.laneSeen[lane] = now
	} else if pa, ok := s.io.(interface{ PeerAuthenticated(net.Addr) }); ok {
		// Reverse pools: tell the carrier which source addresses proved they hold the session key, so a stranger's
		// connection cannot be chosen to receive the tunnel's packets. Cache the last authenticated peer so steady-state
		// traffic skips the interface dispatch / kid fan-out on every packet (4.6.7).
		if a, ok := src.(poolAddr); ok {
			if a.ip != "" && a.ip != s.lastAuthIP {
				s.lastAuthIP = a.ip
				pa.PeerAuthenticated(src)
			}
		} else if src != nil && !addrsEqual(src, s.lastAuthAddr) {
			s.lastAuthAddr = src
			pa.PeerAuthenticated(src)
		}
	}
	eliciting := s.parse(plain, now, src)
	if firstContact && !s.cfg.Server && !s.kexDone && s.kexPriv != nil {
		// If the initial frKex offer was dropped while the pool was still dialing, clear the 1 s rate limit
		// once on first server contact so KEX + hardware AES-128-GCM complete in the very next RTT instead of 1 s later.
		s.kexSentAt = time.Time{}
		s.kick()
	}
	if eliciting {
		if s.ackPend == 0 {
			s.ackSince = now
		}
		s.ackPend++
		// Only wake pump when an ACK is immediately due (ackEvery reached) or when pump is sleeping past ackDelay
		// (so it switches to the delayed-ACK deadline). Waking pump on every packet 1..ackEvery-1 caused pointless
		// lock contention and timer resets with nothing to emit.
		if ad := s.ackDelay(); s.ackDue(now) || (s.ackPend == 1 && s.pumpSlow) || now.Sub(s.ackSince) >= ad {
			s.kick()
		}
	}
}

// pubRxKeys publishes the receive keys for handle's lock-free path (s.mu held); call after every change to
// aead, oldAead or kexDone.
func (s *Session) pubRxKeys() {
	if s.kexDone {
		fall := s.oldAead
		if !s.probeUntil.IsZero() {
			fall = s.pskAead // restart probe: a restarted peer answers with the PSK key (oldAead is nil while probing)
		}
		s.rxKeys.Store(&[2]cipher.AEAD{s.aead, fall})
	} else {
		s.rxKeys.Store(nil)
	}
}

func (s *Session) rxDup(pn uint64) bool {
	if !s.rxAny || pn > s.rxLargest {
		return false
	}
	if s.rxLargest-pn >= s.replayWin {
		return true
	}
	idx := pn & (s.replayWin - 1)
	return s.rxBits[idx>>6]&(1<<(idx&63)) != 0
}

func (s *Session) rxMark(pn uint64, now time.Time) {
	mask := s.replayWin - 1
	if !s.rxAny {
		s.rxLargest, s.rxAny, s.rxAt = pn, true, now
	} else if pn > s.rxLargest {
		if pn-s.rxLargest >= s.replayWin {
			clear(s.rxBits)
		} else {
			for x := s.rxLargest + 1; x < pn; x++ {
				idx := x & mask
				s.rxBits[idx>>6] &^= 1 << (idx & 63)
			}
		}
		s.rxLargest, s.rxAt = pn, now
	} else if s.rxLargest-pn >= s.replayWin {
		return
	}
	idx := pn & mask
	s.rxBits[idx>>6] |= 1 << (idx & 63)
}

func (s *Session) parse(b []byte, now time.Time, src net.Addr) (eliciting bool) {
	r := &reader{b: b}
	for len(r.b) > 0 && r.err == nil {
		switch t := r.byte(); t {
		case frStream, frStreamFin:
			sid, off, n := r.uv(), r.uv(), r.uv()
			data := r.take(n)
			if r.err != nil {
				return
			}
			if s.noise != nil { // L2: only the noise feature reads the idle clock
				s.lastUser = now
			}
			eliciting = true
			s.onStream(sid, off, data, t == frStreamFin)
		case frAck:
			largest, delayUs, rs := parseAckInto(r, s.ackRs)
			if r.err != nil {
				return
			}
			if s.fec == nil || !s.fec.inRec { // a rebuilt packet's ack is stale: it would skew the RTT sample
				s.onAck(largest, ackDelay(delayUs), rangeSet(rs), now)
			}
			s.ackRs = rs[:0]
		case frWindow:
			sid, max := r.uv(), r.uv()
			if r.err != nil {
				return
			}
			eliciting = true
			if st := s.streams[sid]; st != nil && max > st.peerMax {
				st.peerMax = max
				st.wakeWriters() // Write may buffer more now
				s.activate(st)
			}
		case frRst:
			sid := r.uv()
			if r.err != nil {
				return
			}
			eliciting = true
			if st := s.streams[sid]; st != nil {
				s.killStream(st, ErrReset)
			} else if sid != 0 { // sid 0 is reused by every DialScepter: a retry's RST must not extend its tombstone
				s.tomb[sid] = monoNS(now)
			}
		case frBoot:
			boot := r.uv()
			if r.err != nil {
				return
			}
			if s.peerBoot != 0 && boot != s.peerBoot { // the server restarted: our streams exist only on our side now
				s.cfg.Logf("server restarted, resetting %d streams", len(s.streams))
				s.resetAll(ErrReset)
				// Accept the new run's packet numbers even if its wall clock is behind the old run's. Without
				// this, every packet below the old replay watermark was dropped and the tunnel stayed dead
				// until the client process restarted (audit 2026-11-03). The nonce-uniqueness caveat stays
				// operator-side: keep NTP on (docs/TECHNICAL.md, security model).
				s.rxAny, s.rxLargest = false, 0
				clear(s.rxBits)
				s.rxRanges = s.rxRanges[:0]
				s.rxLate = s.rxLate[:0]
				s.rxSince = s.rxSince[:0]
				s.repairReset() // the old run's repair symbols describe a dead pn space (3.4.3)
				s.ackPend = 0
				s.ackSince = time.Time{}
				// Re-record the current packet so the new server run's first packet stays ACKed and guarded against replay.
				s.rxMark(s.curRxPN, now)
				s.rxRanges.add(s.curRxPN, s.curRxPN+1)
				if s.lateAck && len(s.rxSince) < lateSinceMax {
					s.rxSince = append(s.rxSince, s.curRxPN)
				}
			}
			s.peerBoot = boot
		case frPing:
			eliciting = true
		case frDgram:
			flow, port, n := r.uv(), r.uv(), r.uv()
			data := r.take(n)
			if r.err != nil || port > 65535 {
				return
			}
			if s.noise != nil {
				s.lastUser = now // F13: datagram traffic is user data too
			}
			eliciting = true // acked, so the sender's pacing/inflight accounting releases the packet
			s.onDgram(flow, int(port), data)
		case frDgramFrag:
			flow, port, id, idx, cnt, n := r.uv(), r.uv(), r.uv(), r.uv(), r.uv(), r.uv()
			data := r.take(n)
			if r.err != nil || port > 65535 || cnt < 2 || cnt > dgramFragMax || idx >= cnt {
				return
			}
			if s.noise != nil {
				s.lastUser = now
			}
			eliciting = true
			s.onDgramFrag(flow, int(port), id, int(idx), int(cnt), data, now)
		case frFec:
			if s.onFec(r, now, src) {
				eliciting = true
			}
		case frRepair:
			if s.onRepair(r, now, src) {
				eliciting = true
			}
		case frRepairCap:
			// 3.4.3 coded repair: the peer announces it understands frRepair. Parsing CONTINUES — only
			// frames an old peer ignores (frPad) may follow; frEndpoint never shares its packet (build).
			if v := r.byte(); r.err != nil || v != 1 {
				return
			}
			if s.repair != nil {
				s.repair.peerOK = true
			}
		case frRepairAsk:
			// 3.4.3 repair v2: the peer's missing pns, up to 8, oldest first. Always the LAST frame of its
			// packet (build), so parsing stops here. Not ack-eliciting: the answer is a repair symbol, which
			// like frRepair is never acked or retransmitted.
			pns := parseRepairAsk(r)
			if r.err != nil {
				return
			}
			if s.repair != nil {
				s.repairOnAsk(pns)
			}
			return
		case frKex:
			pub := r.take(32)
			if r.err != nil {
				return
			}
			eliciting = true
			s.onKex(pub, now)
		case frCipher:
			id := r.byte()
			if r.err != nil {
				return
			}
			s.onCipher(id)
		case frEndpoint: // Bifrost (3.3.9): leg_idx uvarint, port 2B BE — a ":down" leg's receive endpoint. Always
			// the LAST frame of an uplink packet (an older peer stops at the unknown type byte), so parsing stops
			// here like it does at frPad2. Security invariant: the frame carries NO IP — the announced port is
			// bound to src, the packet's authenticated source address, and to nothing else; extra bytes after the
			// port (a hostile sender's) are simply never read.
			leg := r.uv()
			pb := r.take(2)
			if r.err != nil {
				return
			}
			if es, ok := s.io.(PathEndpointSignaler); ok {
				es.SetPathEndpoint(int(leg), int(binary.BigEndian.Uint16(pb)), src)
			}
			return
		case frPad:
			if b := r.take(r.uv()); len(b) > 0 && b[0] == padCapMask && s.hk != nil && !s.cfg.Server {
				s.peerMaskOK.Store(true)
				s.masked.Store(true) // the first exchange may have settled on plain only because the server was not up yet
			}
		case frPad2: // 3.3.0: data-shaping padding or idle noise, always the LAST frame of its packet
			r.take(r.uv())
			return // an older peer stops at the type byte; a 3.3.0 peer reads the filler and stops here too
		default:
			return
		}
	}
	return
}

// rxRoom reports whether n more received stream bytes fit the process memory budget. rxHeld counts only bytes
// actually buffered for readers, never the 4 MB base windows, so ordinary stream concurrency does not trip it
// (stream.go holdRx/dropRxBuffers).
func rxRoom(n int) bool { return rxHeld.Load()+int64(n) <= memBudget.Load() }

func (s *Session) onStream(sid, off uint64, data []byte, fin bool) {
	st := s.lastRxSt
	if st == nil || s.lastRxSID != sid {
		st = s.streams[sid]
		if st == nil {
			if !s.cfg.Server || len(s.streams) >= maxStreams {
				return
			}
			if t, gone := s.tomb[sid]; gone && (sid != 0 || time.Duration(monoNS(s.now)-t) < ScepterTomb) {
				return
			}
			st = s.newStream(sid)
			s.acceptQ = append(s.acceptQ, st)
			s.acceptC.Signal()
		}
		s.lastRxSID, s.lastRxSt = sid, st
	}
	end := off + uint64(len(data))
	if end < off { // offset+len wrapped: an authenticated but hostile peer must not bypass the window check
		return
	}
	if end > max(st.advMax, st.consumed+streamWindow)+s.winSlack { // slack for the largest datagram any peer may send
		return // beyond the advertised window
	}
	if !rxRoom(len(data)) {
		// The process receive budget is full: a key-holding peer can send window-clipped data that this end buffers
		// for a reader that is gone or slow. Reset the stream rather than allocate past memBudget; the sender learns
		// from the RST and its client connection ends, while its other streams keep running.
		var f []byte
		f = append(f, frRst)
		f = appendUv(f, st.id)
		s.ctrl = append(s.ctrl, f)
		s.kick()
		s.killStream(st, ErrReset)
		return
	}
	if fin {
		st.peerFin, st.peerFinO = true, end
	}
	st.insert(off, data)
}

func (s *Session) onAck(largest uint64, delay time.Duration, rs rangeSet, now time.Time) {
	var newly int
	var rtt time.Duration
	acked := s.ackBuf[:0]
	// Visit only the packets the ack covers: s.sent is in packet-number order, so each range is a binary search and a
	// short walk. Walking everything in flight on every ack cost O(inflight) per ack, which at a second of delivery
	// in flight (a direct pool) capped one session near 50-60 MB/s on one core while 4 sessions together moved 140+
	// (field 2026-10-16).
	live := s.sent[s.sentHead:]
	j := 0
	for _, r := range rs {
		if j < len(live) && live[j].pn < r.lo {
			// Inline binary search in live[j:]: avoids sort.Search closure overhead and advances monotonically across sorted rs.
			lo, hi := j, len(live)
			for lo < hi {
				mid := int(uint(lo+hi) >> 1)
				if live[mid].pn < r.lo {
					lo = mid + 1
				} else {
					hi = mid
				}
			}
			j = lo
		}
		for ; j < len(live) && live[j].pn < r.hi; j++ {
			s.ackOne(live[j], largest, delay, now, &newly, &rtt, &acked)
		}
	}
	if len(s.lostRing) > 0 {
		s.matchLost(rs, largest, now)
	}
	if s.chooser != nil {
		rtt = s.pathAcked(acked, largest, delay, now, rtt)
		for i := range acked {
			acked[i] = nil
		}
		s.ackBuf = acked[:0]
	}
	s.afterAck(largest, delay, newly, rtt, now)
}

// ackSpurious handles a late ACK on a multipath packet that was previously declared lost.
// Outlined from ackOne so the common ackOne path stays small and inlines cleanly into onAck.
func (s *Session) ackSpurious(sp *sentPkt, now time.Time) {
	sp.lost = false // declared lost too early (a slow path): the ack still tells the path is alive and how slow
	s.pathSample(sp.lane, now.Sub(sp.at), now)
	if s.fb != nil {
		if ps, ok := s.fb.(PathSpurious); ok {
			ps.OnSpurious(sp.lane)
		}
		s.fb.OnAck(sp.lane, now.Sub(sp.at), 0)
	}
}

// ackOne marks one packet an ack covers as delivered.
func (s *Session) ackOne(sp *sentPkt, largest uint64, delay time.Duration, now time.Time, newly *int, rtt *time.Duration, acked *[]*sentPkt) {
	if sp.done {
		if sp.lost && s.chooser != nil {
			s.ackSpurious(sp, now)
		}
		return
	}
	sp.done = true
	if s.cc.spread && (s.chooser == nil || (sp.lane >= 0 && sp.lane < len(s.pcc) && s.pcc[sp.lane].spread)) {
		s.cc.ackAge = max(s.cc.ackAge, now.Sub(sp.at)-delay)
	}
	if s.fec != nil && len(sp.frames) > 0 {
		s.fec.onAck()
	}
	if s.repair != nil && len(sp.frames) > 0 {
		s.repair.onAck()
	}
	if s.chooser != nil {
		*acked = append(*acked, sp)
	}
	s.inflight -= sp.size
	*newly += sp.size
	for _, f := range sp.frames {
		st := s.lastAckSt
		if st == nil || s.lastAckSID != f.sid {
			st = s.streams[f.sid]
			if st != nil {
				s.lastAckSID, s.lastAckSt = f.sid, st
			}
		}
		if st != nil {
			st.onAcked(f)
		}
	}
	if sp.pn == largest {
		*rtt = now.Sub(sp.at) - delay
	}
}

// noteSrcPort: a udp-hop client (3.3.9) sends from a new source port every few packets, so its packets and acks take
// paths of different delay; after spreadHops changes the server judges delay and loss like the client does
// (Profile.Spread). A NAT rebinding changes the port once or twice and never gets there.
func (s *Session) noteSrcPort(src net.Addr) {
	port, hops := &s.srcPort, &s.srcHops
	var leg *pathCC
	if t, ok := src.(*TaggedAddr); ok { // a bond: count per leg, two udp legs are two fixed ports (5.0.0)
		if t.Idx < 0 || t.Idx >= len(s.pcc) || s.pcc[t.Idx].spread {
			return
		}
		leg = &s.pcc[t.Idx]
		port, hops, src = &leg.srcPort, &leg.srcHops, t.Addr
	} else if s.cc.spread {
		return
	}
	ua, ok := src.(*net.UDPAddr)
	if !ok {
		return
	}
	if *port != 0 && ua.Port != *port {
		if *hops++; *hops >= spreadHops {
			s.cc.spread = true
			if leg != nil {
				leg.spread = true
			}
			s.trackSpread()
			s.growReplay()
		}
	}
	*port = ua.Port
}

const spreadHops = 8

// trackSpread (5.0.0): packets on routes of different delay leave more holes than the 20 ranges a plain datagram
// carrier reports and the 64 it remembers. What an ack leaves out is resent although it arrived.
func (s *Session) trackSpread() {
	s.ackMax, s.rxKeep, s.lateAck = 64, 512, !noLateAck
}

// growReplay widens the replay window of a running session. Numbers older than the old window stay refused.
func (s *Session) growReplay() {
	if s.replayWin >= reliableReplayWin {
		return
	}
	bits := make([]uint64, reliableReplayWin/64)
	for i := range bits {
		bits[i] = ^uint64(0)
	}
	for i := uint64(0); i < s.replayWin && i <= s.rxLargest; i++ {
		pn := s.rxLargest - i
		if old := pn & (s.replayWin - 1); s.rxBits[old/64]&(1<<(old%64)) == 0 {
			idx := pn & (reliableReplayWin - 1)
			bits[idx/64] &^= 1 << (idx % 64)
		}
	}
	s.rxBits, s.replayWin = bits, reliableReplayWin
}

// fastRtxGaps: how many consecutive ACKs must skip an unacked packet before -fast-rtx declares it lost early.
const fastRtxGaps = 3

// afterAck feeds the pacer and declares losses once an ack's packets are marked.
func (s *Session) afterAck(largest uint64, delay time.Duration, newly int, rtt time.Duration, now time.Time) {
	s.cc.inflight = s.inflight // post-ack, so the PROBE_RTT drain-floor guard in sample() sees the current queue
	if s.cc.draining && s.cc.probeLowAt.IsZero() && s.inflight <= s.cc.drainFloor() {
		// Latch the drain-floor hit right as ACKs empty the pipe: afterAck wakes pump() immediately now, so
		// build() can emit the next 16 KB packet before the 50 ms cc.tick() runs and hide the dip above drainFloor().
		s.cc.probeLowAt = now
	}
	s.cc.onDelivered(newly)
	if rtt > 0 {
		s.cc.sample(rtt, now)
	}
	// loss: a packet three or more behind the largest acked, or older than one RTT plus a quarter
	lt := s.cc.lossTime()
	for i := s.sentHead; i < len(s.sent); i++ {
		sp := s.sent[i]
		if sp.pn >= largest {
			break
		}
		if sp.done {
			continue
		}
		sp.gaps++ // this ack names a larger pn while sp is unacked: sp is a gap in it
		if s.cfg.FastRtx && !s.cc.reliable && sp.gaps >= fastRtxGaps {
			// Fast retransmit (3.4.3, -fast-rtx): fastRtxGaps consecutive acks have skipped the oldest
			// unacked packets, so the hole is real, not reorder — declare it lost now instead of waiting out
			// lossTime. Sender-local policy over ack info that already exists, no wire change. Never on a
			// reliable/direct carrier: spurious retransmits were costly there (cc.go relLossMul history).
			s.lose(sp)
			continue
		}
		if s.chooser != nil {
			if s.pathLost(sp, delay, lt, now) {
				s.lose(sp)
			}
			continue
		}
		if (largest-sp.pn >= 4 && !s.cc.reliable && !s.cc.spread) || now.Sub(sp.at) > lt+delay {
			s.lose(sp)
		} else if s.cc.reliable {
			break // reliable loss is by age only, and s.sent is in send order: everything after is younger
		}
	}
	s.compact()
	if newly > 0 && s.hasQueuedWork() && s.inflight < s.cc.cwnd() && (s.held || s.pumpSlow || s.cc.tokens > 0) {
		s.kick()
	}
}

// lostRec is a packet a reliable session declared lost, kept so a late ack can prove it spurious.
type lostRec struct {
	pn   uint64
	at   time.Time
	lane int
}

const (
	lostRingMax = 8192
	lostKeep    = 5 * time.Second
)

// matchLost finds packets declared lost that this ack covers after all: TCP delivered them late, so the resend was
// spurious. Each is counted once (the pacer discounts it from congestion loss and stretches its loss timer), and
// records older than lostKeep are dropped.
func (s *Session) matchLost(rs rangeSet, largest uint64, now time.Time) {
	// Fast O(1) skip when the oldest entry hasn't expired and the ACK's lowest range sits past the newest lost pn.
	if len(rs) > 0 && now.Sub(s.lostRing[0].at) <= lostKeep {
		if rs[0].lo > s.lostRing[len(s.lostRing)-1].pn || largest < s.lostRing[0].pn {
			return
		}
	}
	keep := s.lostRing[:0]
	for _, r := range s.lostRing {
		if now.Sub(r.at) > lostKeep {
			continue
		}
		if r.pn <= largest && rs.contains(r.pn) {
			s.cc.spuriousN++
			s.cc.diag.Spurious++
			if s.fb != nil {
				if ps, ok := s.fb.(PathSpurious); ok {
					ps.OnSpurious(r.lane)
				}
			}
			continue
		}
		keep = append(keep, r)
	}
	s.lostRing = keep
}

// Alive reports whether authenticated packets arrived from the peer in the last 10 seconds.
// CarrierStats is the per-carrier view of a bonded session (nil for a single-carrier one).
func (s *Session) CarrierStats() []CarrierStat {
	if ps, ok := s.io.(PathStatser); ok {
		return ps.PathStats()
	}
	return nil
}

// IO returns the underlying PacketIO of the session.
func (s *Session) IO() PacketIO { return s.io }

// Alive reports whether an authenticated packet from the peer arrived recently. Lock-free via lastAuthNS so
// high-rate UDP forwarding and /stats polling never contend on s.mu (4.6.5).
func (s *Session) Alive() bool {
	lim := max(10*time.Second, 3*s.cfg.PingEvery)
	if ns := s.lastAuthNS.Load(); ns != 0 {
		return time.Now().UnixNano()-ns < lim.Nanoseconds()
	}
	s.mu.Lock()
	t := s.lastAuth
	s.mu.Unlock()
	return !t.IsZero() && time.Since(t) < lim
}

// LastRecv is when the last authenticated packet from the peer arrived (zero: none yet). Unlike Alive's clock it is
// never reset, so a monitor can see how long the link has been silent.
func (s *Session) LastRecv() time.Time {
	if ns := s.lastAuthNS.Load(); ns != 0 {
		return time.Unix(0, ns)
	}
	s.mu.Lock()
	t := s.lastAuth
	s.mu.Unlock()
	return t
}

// LastPN is the highest packet number this session authenticated, used as the replay watermark when it closes.
func (s *Session) LastPN() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rxLargest
}

// pnFloor is the lowest packet number a new server session may start from (SetPNFloor).
var pnFloor atomic.Uint64

// SetPNFloor raises the start of new server sessions' packet numbers to at least floor (microseconds, like the wall
// clock base). The binary persists a high-water mark across runs, so a clock stepped back never reuses a nonce.
// It only ever rises: several server tunnels in one process share it, and one with a lower mark must not undo another's.
func SetPNFloor(floor uint64) {
	for old := pnFloor.Load(); floor > old && !pnFloor.CompareAndSwap(old, floor); old = pnFloor.Load() {
	}
}

// young: the packet is small, or carries only the first bytes of its streams (handshakes, requests, replies):
// those are the ones a single random loss would hurt most, so they are sent twice on different lanes.
func (s *Session) young(sp *sentPkt) bool {
	n, old := 0, false
	for _, f := range sp.frames {
		n += f.n
		if s.streams[f.sid] == nil {
			return false
		}
		old = old || f.off > 32<<10
	}
	return n <= 330 || !old
}
