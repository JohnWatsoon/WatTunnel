// wattun: TCP port forwarding over ICMP echo with its own transport (see ../../README.md).
//
//	server:  wattun -mode server -key SECRET -allow-ports 20030
//	client:    wattun -mode client -key SECRET -peer 203.0.113.10 -map 20030:20030
//
// -map is listenPort:serverPort[,...]; the server connects each stream to 127.0.0.1:serverPort.
// -config FILE.yml supplies flags (command-line flags win) and a hot-reloaded `ports:` list; -reverse swaps which
// side dials the pool carriers (see config.go and wat/carrier_reverse.go) and which side sends the ICMP requests.
package main

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/pprof"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	rdebug "runtime/debug"
	rmetrics "runtime/metrics"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/JohnWatsoon/WatTunnel/internal/sysutil"
	"github.com/JohnWatsoon/WatTunnel/wat"
)

// nameSet turns a carrier name list into the lookup maps below.
func nameSet(names []string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// carrierNames is every -carrier name in a stable order (base carriers first, then the F19 shaped tables). The shaped
// names come from wat, not a copy, so a shape the engine ships cannot stay rejected here (audit L6/F15).
var carrierNames = append(append([]string{
	"icmp", "udp", "tcp", "tls", "ws", "wss", "h2", "h2c", "grpc", "gre", "gre-plain", "ipip", "gre-tcp", "gre-tcp-plain", "ipip-tcp", "ptcp", "spray",
	"tcp-rev", "tls-rev", "ws-rev", "wss-rev", "h2-rev", "h2c-rev", "grpc-rev",
}, wat.RawShapedCarrierNames()...), wat.UDPShapedCarrierNames()...)

// revLeg splits a reverse pool leg (4.1.2, issue #9): "tls-rev" is the tls carrier with this one leg's dial
// direction swapped, as -reverse swaps it for the whole tunnel, so direct and reverse legs can share one bond
// ("tls+tls-rev"). It has its own -peer-tls-rev / -listen-tls-rev (the client listens, the server dials the
// client). Both ends need 4.1.2: an older end exits 2 on the unknown carrier name.
func revLeg(n string) (base string, rev bool) {
	if b, ok := strings.CutSuffix(n, "-rev"); ok && poolCarriers[b] {
		return b, true
	}
	return n, false
}

// hopCarrier: the 3.4.3 raw-socket carriers that hop their 5-tuple (ptcp, spray). Linux + root, single carrier
// only, and unlike the raw IP tier they do take -listen (a TCP port, a UDP port range). They were left out of
// carrierNames when they landed, so the leg check refused them at start and Kharej refused to create them.
var hopCarrier = nameSet([]string{"ptcp", "spray"})

// rawIPCarrier: the carriers on a raw IP socket, which take a bare IP and run one session.
var rawIPCarrier = nameSet(append([]string{"icmp", "gre", "gre-plain", "ipip"}, wat.RawShapedCarrierNames()...))

// kernTunCarrier (5.0.0): the tcp pool inside a GRE or IPIP device built by Linux (wat/kerntun.go). They take a bare IP like
// the raw IP carriers and pool connections like tcp; single carrier only, not reverse.
var kernTunCarrier = nameSet([]string{"gre-tcp", "gre-tcp-plain", "ipip-tcp"})

// shapedUDPCarrier: F19 phase-2 (3.3.0) wattun-internal UDP shapes: the udp carrier with a fixed per-protocol header
// and conventional port. Both ends must run 3.3.0 and pick the same name; they do not talk to the real protocol.
var shapedUDPCarrier = nameSet(wat.UDPShapedCarrierNames())

// shapedRawCarrier: F19 phase-1 raw-tier shaped carriers (Linux + CAP_NET_RAW). D7: shaped carriers, raw or UDP tier,
// are single-carrier in 3.3.0 and are rejected inside a '+' bond.
var shapedRawCarrier = nameSet(wat.RawShapedCarrierNames())

// validCarrier is every -carrier name the leg loop accepts. The manager's fortress alias is deliberately NOT
// here: the exact-match expansion at flag parsing turns "fortress" into its 5-carrier bond before any name
// check runs, and a bare fortress entry would admit "fortress+udp" as a leg that build() has no case for —
// nil carriers, panic at startup (found by the 2026-11-20 project-wide review; fortress-as-a-leg now gets
// the standard "unknown -carrier" exit 2).
var validCarrier = nameSet(carrierNames)

var poolCarriers = map[string]bool{"tcp": true, "tls": true, "ws": true, "wss": true, "h2": true, "h2c": true, "grpc": true}

// httpCarrier: the pool carriers served by an HTTP server (the ones -decoy applies to).
var httpCarrier = nameSet([]string{"ws", "wss", "h2", "h2c", "grpc"})

// carrierNoListen: carriers with no -listen / -listen-NAME (raw sockets bind the whole protocol; icmp is a raw socket
// that only answers; gre-tcp and ipip-tcp listen inside their own device).
var carrierNoListen = nameSet(append([]string{"icmp", "gre", "gre-plain", "ipip", "gre-tcp", "gre-tcp-plain", "ipip-tcp"}, wat.RawShapedCarrierNames()...))

type tunnelExitError struct {
	code int
	msg  string
}

func (e tunnelExitError) Error() string { return e.msg }

func main() {
	runManager()
	for _, a := range os.Args[1:] {
		if a == "-version" || a == "--version" {
			fmt.Println("wattun " + wat.Version)
			return
		}
		if a == "-daemon" || a == "--daemon" {
			if err := runDaemon(os.Args[1:]); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			return
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := runTunnel(ctx, os.Args[1:], tunnelRunOpts{}); err != nil {
		var te tunnelExitError
		if errors.As(err, &te) {
			if te.msg != "" {
				fmt.Fprintln(os.Stderr, te.msg)
			}
			os.Exit(te.code)
		}
		log.Fatal(err)
	}
}

func runTunnel(ctx context.Context, args []string, opts tunnelRunOpts) error {
	logf := opts.logf
	if logf == nil {
		logf = log.Printf
	}
	fs := flag.NewFlagSet("wattun", flag.ContinueOnError)
	// GOGC 200 (2.4.0-2.4.5) saved little CPU but let a busy CDN tunnel's heap reach ~1.75x its live size: Iran sat at
	// 1 GB Sys for ~400 MB live, with GC at under 0.1 % CPU (field 2026-10-12). The Go default (100) is used again;
	// GOGC / GOMEMLIMIT still override it.
	mode := fs.String("mode", "", "client|server")
	key := fs.String("key", "", "pre-shared key")
	keyFile := fs.String("key-file", "", "read the key from a file")
	peer := fs.String("peer", "", "client: server IP; the pool carriers (tcp|tls|ws|wss|h2|h2c|grpc) take host:port and may list several, comma separated, which the pool connections spread over (client only, 2.2.0); the F19 shaped carriers take the same host:port form, with a bare host using the carrier's conventional port")
	maps := fs.String("map", "", "client: listenPort:serverPort[,...]")
	udpMaps := fs.String("udp", "", "client: UDP forwarding, PORT or listenPort:serverPort[@bind][,...] (both ends need wattun >= 1.2.0)")
	udpIdle := fs.Duration("udp-idle", 180*time.Second, "UDP flows with no traffic for this long are closed (180s covers WireGuard's 120s rekey window without keepalive)")
	bind := fs.String("bind", "0.0.0.0", "client: listen address")
	offset := fs.Int("port-offset", 0, "client: add this to every listen port (second slot)")
	lanes := fs.Int("lanes", 4, "client: ICMP identifiers to stripe over")
	keepSlow := fs.String("keep-slow", "", "pool carriers: on = never close a pool connection for delivering below its share, off = always run that check, empty = the default (on for reverse and direct tcp|tls, off for ws|wss|h2|h2c|grpc through a CDN); on suits a direct HTTP carrier on a route that cuts flows, where the check can retire the connection that was about to recover (3.0.0)")
	batch := fs.String("batch", "", "icmp, udp and raw carriers: recvmmsg/sendmmsg batching, on|off (empty = on since 5.0.0; before, off for everything but icmp); the same switch as WAT_BATCH, which this flag overrides (3.0.0)")
	maxMB := fs.Float64("max-mbps", 0, "pace ceiling, MB/s per direction, per session (0 = the carrier default: 16 for a lone icmp carrier, 1250 (10 Gbit, i.e. no practical cap) otherwise; in a bond only the icmp path is held to 16 (3.2.0, before: the whole bond); 2.4.18, before: 200; 2.3.0, before: 16 for all)")
	slackMs := fs.Int("slack-ms", 8, "tolerated RTT growth before slowing down, ms")
	metrics := fs.String("metrics", "", "serve JSON stats on this address (e.g. 127.0.0.1:19700)")
	enablePprof := fs.Bool("pprof", false, "expose /debug/pprof/ on the loopback -metrics server (diagnostic use only)")
	allowLo := fs.Int("allow-min", 1, "server: lowest target port a client may ask for")
	allowHi := fs.Int("allow-max", 65535, "server: highest target port")
	allowList := fs.String("allow-ports", "", "server: comma list of target ports clients may reach (overrides allow-min/max)")
	allowFile := fs.String("allow-file", "", "server: file with the allowed target ports (comma/space/newline separated), re-read when it changes; overrides -allow-ports")
	allowClients := fs.String("allow-clients", "", "server: comma/space separated IPv4/IPv6 addresses or CIDR prefixes that may open a session; every other source is dropped before admission (empty = every source). Direct carriers only: behind a CDN the source is the proxy, and -reverse is not filtered (3.3.0)")
	allowClientsFile := fs.String("allow-clients-file", "", "server: file with the -allow-clients list (comma/space/newline separated), read at startup; replaces -allow-clients (3.3.0)")
	debug := fs.Bool("debug", false, "log every stream open/close")
	version := fs.Bool("version", false, "print the version and exit")
	fecMode := fs.String("fec", "off", "off|auto: adaptive XOR parity after bursts of small packets, sent only while the measured loss is above -fec-on-loss (cuts tail latency on lossy links; both ends need 1.7.0 and -fec auto; loss gate since 3.3.0)")
	fecOnLoss := fs.Float64("fec-on-loss", 2, "fec auto: start sending parity once the sender's measured loss is above this percent (0.01 = 1 %, at most 50; must be above -fec-off-loss; 3.3.0)")
	fecOffLoss := fs.Float64("fec-off-loss", 0.5, "fec auto: stop sending parity once the measured loss falls below this percent (0 = once open it never closes; below -fec-on-loss; 3.3.0)")
	repair := fs.Bool("repair", false, "sliding-window coded repair: a repair symbol every few data packets so the receiver rebuilds lost packets locally instead of waiting for the sender's loss timer and a retransmit round trip (cuts the loss-tail latency of a lossy downlink; both ends need 3.4.3 with -repair; off by default)")
	fastRtx := fs.Bool("fast-rtx", false, "fast retransmit: a packet that 3 consecutive peer ACKs have skipped (a larger packet number acked while it is not) is resent at once instead of waiting out the loss timer (experimental loss-tail latency tool, 3.4.3; sender-local, an older peer needs nothing; inactive on reliable/direct carriers; off by default)")
	burstCap := fs.Int("burst-cap", 0, "pacer: cap the token bucket in KB (0 = the dynamic default, rate*50ms + 64 KB). The bucket ceiling is how much a late pump tick can dump onto the link in one wakeup - the queueing an interactive echo meets behind a bulk sender (measured ~94 KB per late tick, 3.4.3); a cap below one packet is raised to one packet, so steady bulk keeps its rate. Sender-local, an older peer needs nothing; off by default")
	rateTune := fs.Bool("rate-tune", false, "pacer: retune the delay AIMD for throughput - the rate cut becomes gentler (x0.97 instead of x0.93) and fires only while the tick-avg RTT is still growing, so a standing queue at a stable size stops triggering cuts and bulk settles near link rate instead of sawing (measured 19-44 cuts per 16-32 MB, 5.3-7.3 of a ~9.4-9.7 MB/s ceiling, 3.4.3). The trade is a standing queue (higher srtt). Still delay-based only - loss never cuts. Sender-local, an older peer needs nothing; off by default")
	shapeData := fs.Float64("shape-data", 0, "pad packets that carry stream data to randomized realistic sizes, spending at most this percent of the stream bytes sent (0 = off, at most 25; 3.3.0)")
	noiseMode := fs.String("noise", "off", "idle traffic, off|low|med|custom: while the session has no user data for ~2 keepalives, send non-ack-eliciting filler packets at the matching byte budget (low 128 B/s, med 1024 B/s; custom uses -noise-bps; 3.3.0)")
	noiseBps := fs.Int("noise-bps", 0, "noise, with -noise custom: filler byte budget in bytes/second (64..1000000; 3.3.0)")
	noiseWindow := fs.String("noise-window", "", `noise: local-clock window "HH:MM-HH:MM" (e.g. 02:00-06:00) during which filler may be sent; empty = all day (3.3.0)`)
	hedge := fs.Bool("hedge", false, "send small young packets twice (extra packets, helps lossy tails)")
	lossCeil := fs.Bool("loss-ceiling", false, "pacer: also cut the rate when loss jumps far above its learned baseline (opt-in; default: delay only)")
	governor := fs.Bool("governor", false, "pacer, ICMP paths: learn the path's volume ceiling from the reroute signature (a sudden base-RTT jump after sustained bulk) and hold the rate under it (opt-in; replaces hand-tuned max-mbps on routes where ICMP above ~30 MB/s total triggers a reroute inside Iran; 2.9.0)")
	tlsSmallCH := fs.Bool("tls-small-ch", false, "client, tls|wss|h2|grpc: keep the ClientHello small (skip the post-quantum hybrid key share; ~250 B instead of ~1.5 KB). Some DPIs drop large hellos outright (measured 2026-10-22 on a live Iranian path)")
	hdrMask := fs.Bool("hdr-mask", true, "mask the session id and packet number at the start of every packet, so no byte of a packet is constant or counts up (3.0.0; false sends the plain header)")
	legacyMaskFlip := fs.Bool("legacy-mask-flip", false, "client: restore the pre-3.0 masked/plain guessing - flip the header form after 3 s of silence (and again on a mid-session reset) so an old peer that only speaks plain can be joined. 3.3.8: default OFF; the automatic flip was a cleartext downgrade (a filter only had to drop packets for ~3 s at flow start), so joining a peer older than 3.0.0 is an explicit opt-in now")
	tcpMimic := fs.Bool("tcp-mimic", true, "tcp carrier: open every connection with a TLS ClientHello-shaped hello (SNI -fake-sni, default www.cloudflare.com) that carries the authentication, and mask the 2-byte frame lengths, so the stream starts like TLS and has no plain structure (3.0.0; both ends; an older peer is detected and answered with the plain 8-byte pool id after a few seconds; false sends the plain id)")
	udpDNS := fs.Bool("udp-dns", false, "udp carrier: start every datagram with a DNS message header and question, so a filter that lets only DNS-looking UDP through (measured: UDP to port 53 passes, everything else is cut after 3 datagrams) passes the tunnel; use with port 53 on the server. Both ends must set it; an older peer cannot read it (3.0.0)")
	udpHop := fs.Int("udp-hop", 0, "udp carrier, client only (Wraith, 3.3.9): send from a new UDP source port every N to 1.5N packets (0 = off; 12 suits a path that cuts each flow after ~30 packets). Any udp server connects (it follows the newest source port); a 3.3.9 server also detects the hopping and paces the downlink for it")
	ptcpHop := fs.Int("ptcp-hop", 12, "ptcp carrier, client only (Phantom, 3.4.3): open a new fake-TCP flow (fresh source port, SYN, ClientHello) every N to 1.5N packets (the 2026-11-14 field run measured a ~30-packet cut per 5-tuple; 12 keeps a margin)")
	sprayHop := fs.Int("spray-hop", 16, "spray carrier, client only (3.4.3): rotate the UDP 5-tuple (fresh source AND destination port) every N to 1.5N packets; 16 keeps every tuple under the ~30-packet cut measured in the field (2026-11-20: no tuple over 20 packets at 98.7% delivery)")
	udpDNSEdns := fs.Bool("udp-dns-edns", false, "udp carrier with udp-dns: make the frames structurally complete DNS (3.3.8; both ends) - queries add an EDNS0 OPT record (ARCOUNT=1, size 1232) and the server replies as real answers that echo the query's id and question and carry the tunnel packet as TXT RDATA, instead of ANCOUNT=0 ciphertext after the question. A legacy query still gets the legacy reply, so the server can enable this while clients upgrade; a legacy server cannot parse the OPT")
	probeGuard := fs.Bool("probe-guard", false, "ws|wss|h2|h2c|grpc carriers: the server answers a tunnel request only when it carries the key-derived X-Request-Id token, so an active prober gets the decoy/nginx pages instead of a real 101/200 (3.3.8; both ends; default off keeps older peers interoperable)")
	shape := fs.Bool("shape", true, "randomize idle traffic: pad small packets (acks, keepalives, key exchange) to random sizes and jitter the keepalive interval around -ping-every (3.0.0; wire-compatible with older peers)")
	pingEvery := fs.Int("ping-every", 2, "idle keepalive interval, seconds (raise on paths whose filter rate-limits steady periodic packets into a penalty box: live 2026-10-22 saw 30 echo req/min collapse to 95% loss until a ~5 min cooldown; both ends use their own value)")
	dnsUpstream := fs.String("dns-relay-upstream", "8.8.8.8:53", "The exit server recursive resolver used by the internal DNS relay (port 53, -ech ladder); empty = 8.8.8.8:53")
	icmpType := fs.String("icmp-type", "echo", "icmp carrier: echo|timestamp - the ICMP request type the client sends (the server answers with the matching reply: 8/0, 13/14); both ends must use the same. info|mask are accepted, but the Linux kernel does not answer them")
	carrier := fs.String("carrier", "icmp", "icmp|udp|tcp|tls|ws|wss|h2|h2c|grpc|gre|ipip|gre-tcp|ipip-tcp|sit|6to4|xfrm-ipsec|etherip|l2tpv3|fou-gre|gue-ipip|vxlan|geneve|dnscrypt-udp|ntp-direct|openvpn-dco|srtp-direct (gre-tcp/ipip-tcp: the tcp pool inside a GRE/IPIP device that Linux builds, 5.0.0 both ends; gre/ipip: IP protocol 47/4 on a raw socket, root and Linux, -peer is a bare IP like icmp, 3.2.0 on both ends; sit/6to4/xfrm-ipsec/etherip/l2tpv3: F19 raw-tier shaped carriers, IP protocol 41/41/50/97/115 on a raw socket, root and Linux, bare-IP -peer, 3.3.0 on both ends; fou-gre/gue-ipip/vxlan/geneve/dnscrypt-udp/ntp-direct/openvpn-dco/srtp-direct: F19 UDP-shaped carriers, the udp carrier with a fixed per-protocol header and conventional port (5555/6080/4789/6081/443/123/1194/5004, an explicit port wins), client dials -peer host:port, server listens on -listen, 3.3.0 on both ends; F19 shapes are wattun-internal: both ends must use the same name, they do not talk to the real protocol; all but icmp/gre/ipip and the F19 raw shapes: client dials -peer host:port, server listens on -listen; h2 through Cloudflare: not supported, use grpc or wss); join several with '+' (icmp+udp+tcp) to bond them into ONE session that survives any one being blocked; then -peer / -listen are the defaults and -peer-NAME / -listen-NAME (e.g. -peer-udp, -listen-tcp, also keys in the config file) override them per carrier; fortress = alias the manager writes for blackout mode (icmp+tcp+tls+wss+udp on ports 80/443/8443/53)")
	udpListen := fs.String("listen", ":4443", "server, udp carrier: address to listen on (the F19 UDP-shaped carriers listen on their conventional port when this is not set)")
	conns := fs.Int("conns", 0, "client, tcp/tls carrier: connections in each session's pool (0 = auto-tuned from host hardware: 8 on lean VPS, 16 on 2-CPU/2GB+, 24-32 on 4+ cores; 64 at most over all sessions)")
	poolRotate := fs.String("pool-rotate", "0", "client, pool carriers (tcp|tls|ws|wss|h2|grpc): recycle each healthy pool connection after this long, so no flow shows a months-stable lifetime; accepts 30m, 4h or seconds; jittered +/-40% per connection so the redials never line up; 0 = off (2.8.0; a -reverse server dials too, so it honours it since 3.0.2)")
	poolRotateBytes := fs.String("pool-rotate-bytes", "0", "client, pool carriers, with -pool-rotate or alone: also recycle each healthy pool connection after this many bytes handed to its socket (500MB, 4GB, 300k; 1MB = 1e6); jittered +/-25% like the time axis; whichever limit hits first recycles (2.8.1; a -reverse server honours it since 3.0.2)")
	tcpCC := fs.String("tcp-cc", wat.DefaultTCPCC, "tcp|tls|ws|wss|h2|h2c|grpc: TCP congestion control set on every pool socket, Linux (bbr ignores random loss, the kernel default cubic halves the window on it; 'system' keeps the kernel default; 2.4.18, before: system)")
	nSess := fs.Int("sessions", 0, "client: independent sessions to the server (0 = auto-tuned from host CPU, 1-16), each with its own -conns pool, pacer and session id; new TCP streams go to the least loaded live one, UDP flows stick to one, /speedtest uses all; udp|tcp|tls|ws|wss|h2|h2c|grpc only (not icmp, bonded carriers or -reverse); each counts against the server's -max-sessions limit (client only, 2.3.0; server unchanged)")
	maxSess := fs.Int("max-sessions", 128, "server: sessions admitted at once, 1-4096; every client -sessions slot counts one, and a handover runs two clients (3.3.5, before: fixed 32)")
	maxConns := fs.Int("max-conns", maxPublicConns, "public TCP listeners: connections held at once in total, 1-1000000; one source IP holds at most 1024 or this, whichever is lower (3.3.5, before: fixed 4096)")
	tlsCert := fs.String("tls-cert", "", "server, tls carrier: certificate file (empty = self-signed in memory)")
	tlsKey := fs.String("tls-key", "", "server, tls carrier: private key file")
	sni := fs.String("sni", "", "client, tls carrier: server name sent in the ClientHello")
	tlsPin := fs.String("tls-pin", "", "client, tls carrier: hex sha256 of the server certificate to require")
	mtu := fs.Int("mtu", 0, "datagram size cap incl. header/tag, 256-1400 (tcp|tls|ws|wss|h2|h2c|grpc: up to 16384) (0 = the carrier default: 640 icmp, 1400 udp, 4096 tcp-based)")
	memBudget := fs.Int("mem-budget", 0, "MB of stream buffers (send data and grown receive windows) the whole process may hold before every stream shrinks to small buffers (0 = an eighth of the RAM, divided by the number of *.yml configs in the -config directory since 3.3.6, at least 64 MB) (3.2.0: one fast client took a server to 2 GB)")
	winMax := fs.Int("win-max", 0, "both ends: cap the per-stream receive window in MB, clamped to 4-64 (0 = auto-tuned from host RAM: 4 on lean VPS, 16 on 2-4GB, 32-64 on high-perf VPS) (3.0.3). Windows are receiver-driven, so this bounds what the PEER's sender buffers per stream. Set it explicitly to override auto-tuning")
	path := fs.String("path", "/wat", "client/server, ws|wss|h2|h2c|grpc carrier: URL path (grpc: service name, requests go to <path>/Tun)")
	decoy := fs.String("decoy", "", "listening side, ws|wss|h2|h2c|grpc carrier: reverse-proxy every request that is not a tunnel request to this http(s) URL instead of the built-in nginx pages (3.3.6; empty = off)")
	tlsFP := fs.String("fp", "go", "client (also a -reverse server), tls|wss|h2|grpc carriers: TLS ClientHello fingerprint go|chrome|firefox|safari|edge|random; go is the standard library's (client only, 2.2.0; server unchanged)")
	echMode := fs.String("ech", "off", "client, tls|wss|h2|grpc carriers: Encrypted Client Hello: off|auto|ladder|<base64 ECHConfigList>; auto reads the HTTPS DNS record of the SNI/host name over DNS-over-HTTPS (1.1.1.1, 1.0.0.1, 8.8.8.8, 9.9.9.9 raced in parallel; the last good config is kept if they all fail); ladder = auto plus a second rung for hijacked networks (2.9.0): when every direct DoH server fails, the query goes through the tunnel's built-in DNS relay (server target port 53, the speed-test pattern), so a wss+ECH tunnel bootstraps on an ICMP-only route; both ends need 2.9.0 (old server: the relay port is just a failed local dial, the ladder falls back to no ECH)")
	echCache := fs.String("ech-cache", "", "client, with -ech auto: file keeping the last good ECH config across restarts, used at once on start while DoH refreshes in the background (2.2.3; empty = off)")
	tlsFrag := fs.Int("tls-frag", 0, "client, tls|wss|h2|grpc carriers: split the TLS ClientHello into N-byte TCP segments, 0 = off, -1 = mid-SNI split (client only, 2.2.0; server unchanged)")
	fakeSNI := fs.String("fake-sni", "", "dialer (client, or server when -reverse), tcp|tls|wss|h2|grpc carriers: track every outgoing TCP handshake on the wire and inject a fake TLS ClientHello carrying this allowlisted SNI right after it, so the DPI classifies the flow as TLS to an allowed site; the peer never sees the fake (raw socket, Linux, like the ICMP carrier; 2.6.0; server when -reverse 2.10.12)")
	fakeMode := fs.String("fake-mode", "seq", "client, with -fake-sni: seq = wrong sequence number, the server drops the fake as an old duplicate (default); ttl = small TTL, the fake dies at the censor's hop (needs -fake-ttl N or 0 = calibrate it from the server's replies); sum = valid window, bad TCP checksum, the server's kernel drops the fake (fails behind NATs that validate checksums); seqsum = both markers per connection, ~1 ms apart (experimental, 2.8.0); rst = in-window RST with a damaged TCP checksum: stateful middleboxes clear the flow, the server kernel drops the packet before reading the flags (2.9.0); split = the fake hello cut across -fake-split segments so no single packet carries the SNI (2.10.5); hlen0 = F&F-style empty TLS record (length 0) that makes a stateful parser latch and stop reading the flow (2.10.5); fakeip = a checksum-valid SYN + hello to -fake-ip (a whitelisted CDN edge) so destination-IP allowlists classify the flow as CDN traffic (2.10.5); synrst = in-window SYN|RST with a damaged checksum, clears flow tables harder than rst (2.10.5); paws = in-window fake hello with a valid checksum and a TCP timestamp 2^30 behind the real one: the server kernel drops it (RFC 7323 PAWS) while DPIs that verify checksums and windows accept it; needs timestamps on the connection, otherwise it sends the seq marker (3.0.2); all = seq + sum + hlen0 markers ~1 ms apart (2.10.5); ff = the Irancell F&F record plan for the fake hello (a zero-length record + 104-byte record + 1-byte records, cut across -fake-split (default 11) segments), the shape the owner's channel reports working at full speed (2.10.6); auto = run a one-time startup probe (2.9.0): two throwaway markers next to a throwaway connection tell which marker class the filter tolerates, and the mode is picked from that (logs the verdict; also in /stats as filter_profile)")
	fakeIP := fs.String("fake-ip", "", "client, -fake-mode fakeip: IPv4 or IPv6 address the fake SYN+hello is addressed to, so a destination-IP allowlist files the flow as CDN traffic; must match -peer's family, else the default for that family is used instead (empty = 104.16.0.1 for an IPv4 peer, 2606:4700::6810:1 for an IPv6 one, both Cloudflare edges; IPv6 support since 2.10.9)")
	fakeSplit := fs.Int("fake-split", 0, "client, -fake-mode split: how many TCP segments the fake ClientHello is cut into (0 = 3, or 2..16)")
	fakeTTL := fs.Int("fake-ttl", 0, "client, with -fake-sni -fake-mode ttl: hop count of the fake packet, 1 more than the distance to the censor's DPI box, 1 less than the distance to the server; 0 = calibrate from the server's replies (unused by the seq, sum and seqsum modes)")
	host := fs.String("host", "", "client, ws|wss|h2|h2c|grpc carrier: Host header / authority (default: -peer)")
	plain := fs.Bool("plain", false, "grpc carrier: cleartext h2c instead of TLS (behind a proxy that terminates TLS)")
	reverse := fs.Bool("reverse", false, "tcp|tls|ws|wss|h2|h2c|grpc carriers: the client listens on -listen and the server dials -peer; icmp carrier: the server sends the requests to -peer (the client's IP) and the client answers with replies (both ends need wattun >= 2.0.0 and -reverse); udp carrier: the client binds -listen and never sends first, the server punches datagrams to -peer (the client's address) and the client answers to the source of the latest one (3.0.0, both ends)")
	srcIP := fs.String("src-ip", "", "client: outbound source IP address for carriers (or per-carrier -src-ip-NAME)")
	dnsListen := fs.String("dns-listen", "", "client: local address to listen for DNS queries (e.g. 127.0.0.1:53 or 127.0.0.1:5353) and forward them via the tunnel's DNS relay (2.9.0)")
	pathProbeMax := fs.Duration("path-probe-max", 0, "client, bonded carriers: maximum probe backoff for dead paths (default 30s; blackout mode: 6s)")
	bondMode := fs.String("bond-mode", "balanced", "client/server, bonded carriers: balanced|active-backup|replicate|adaptive (default: balanced). adaptive (4.1.2): one active leg, a better leg takes over after -bond-switch-after and at most once per -bond-cooldown, a dead leg fails over at once; each end picks its own sending leg, an older peer reads it as balanced")
	bondSwitchAfter := fs.Duration("bond-switch-after", 5*time.Minute, "bonded carriers, -bond-mode adaptive: how long a leg must score at least 20% better than the active leg, without a break, before it takes over")
	bondCooldown := fs.Duration("bond-cooldown", 30*time.Minute, "bonded carriers, -bond-mode adaptive: least time between two quality switches (a failover of a dead leg ignores it)")
	kernelForward := fs.String("kernel-forward", "", "entry server, true: Linux carries the TCP connections of the ports: list itself through an encrypted device (GRE in ESP, IP protocol 50), which saves CPU; the normal tunnel stays up for the rest and takes over when that path fails. Exit server, false: refuse it (default: allowed). 5.0.0 and a pairing on both ends, Linux with iptables, a direct tunnel, no max-mbps")
	mtuAdapt := fs.Bool("mtu-adapt", false, "bonded carriers, both ends independently: sender-side adaptive payload clamp for paths whose large packets are dropped while small ones pass (the measured ICMP-clamp signature: after 8 consecutive losses of >512 B packets a path's datagrams are capped at 640 B for 30 s, then retried at full size and re-clamped if the pattern persists); no wire signal, single-ended, safe with mixed versions; default off (3.3.9)")
	peerBy, listenBy, srcIPBy := map[string]*string{}, map[string]*string{}, map[string]*string{}
	for _, c := range carrierNames {
		peerBy[c] = fs.String("peer-"+c, "", "client, bonded carriers: server address of the "+c+" carrier (default: -peer)")
		srcIPBy[c] = fs.String("src-ip-"+c, "", "client, bonded carriers: source IP address of the "+c+" carrier (default: -src-ip)")
		if !carrierNoListen[c] {
			listenBy[c] = fs.String("listen-"+c, "", "server (or -reverse client), bonded carriers: listen address of the "+c+" carrier (default: -listen)")
		}
	}
	stateDir := fs.String("state-dir", "", "directory for the quota-usage and lifetime-totals state files (<config>.quota.json, <config>.totals.json); created 0700 when missing, an existing wider mode is tightened; needs -config. Empty = next to the config, the 2.5.0-3.2.x location (3.3.0). Point it at tmpfs (e.g. /run/wattun) to spare the disk: tmpfs loses the counters on reboot")
	stateSave := fs.Int("state-save", 30, "seconds between state-file saves (quota usage and lifetime totals); 0 = only on shutdown, at most 2592000 (30 days; 3.3.0)")
	cfgPath := fs.String("config", "", "YAML-subset config file: keys are flag names, plus a ports: list (hot-reloaded); command-line flags win")
	// Scepter (3.5.0, phase A): -pair stores a pairing credential on Kharej, -pair-to attaches one on Iran.
	// Both are opt-in; without them nothing changes (no pairing file, no reserved-stream traffic).
	pair := fs.String("pair", "", "accept a watp1: pairing line (version|UUID|key|capability, printed by install.sh next to the first token), store it as this host's Scepter pairing and exit — both roles (server and client) attach the stored credential at start; the file is .pairing in the config dir (/etc/wattun/.pairing on Linux), mode 0600; the management channel serves after the next restart (both ends need 3.5.0)")
	pairTo := fs.String("pair-to", "", "client, standalone: attach this watp1: pairing line to the tunnel — stores the credential (.pairing next to the config, mode 0600), marks the tunnel config `pairing: true` (only when the key is not already there) and exits; the next tunnel start opens the reserved management stream (sid 0) toward the paired server and the cockpit channel runs alongside normal forwarding (3.5.0)")
	pairingKey := fs.String("pairing", "", "config-file key: `pairing: true` opens the management stream with the pairing stored by -pair-to; the value may also be a full watp1: line (3.5.0)")
	latchPort := fs.Int("latch-port", 0, "server, Scepter (3.5.0): port of the scepter latch — a shaped wss listener (key-derived path) that arms while every unit of the pairing is inactive, so the cockpit can revive the pair; the first contact must prove the pairing key and the listener stands down on it. 0 = off (the default; the latch never exists without a pairing). Client, 3.5.0 (owner directive 2026-11-22): the latch is at peerhost:N — while the tunnel is down the client contacts it automatically (one attempt per 30 s) to revive the cockpit channel; -latch-dial stays the manual one-shot drill")
	latchDial := fs.String("latch-dial", "", "client, standalone: contact the scepter latch on the exit server at host:port with the pairing from -pair-to (or the stored pairing file), prove the key, run the pairing hello and one ping, then exit — the cockpit revival primitive and the drill tool (3.5.0)")
	scepterDenyPorts := fs.String("scepter-deny-ports", "", "server (3.5.0, Handoff 4): extra local ports, comma-separated, that a remote tunnel.create/edit may never forward to (sshd, every tunnel's metrics and latch port and the probe range are always refused); the exit server-local, the cockpit cannot set it")
	scepterCall := fs.String("scepter-call", "", "client, standalone one-shot (3.5.0 phase B): run ONE Scepter command on the paired exit server through this tunnel's reserved stream (same -config/-pair-to context as the run itself), print every response line as JSONL on stdout (chunk pieces included) and exit; exit 0 once answered — the machine code rides the JSON — exit 1 on a transport failure. This is what the Go manager shells out to (its scepterDial seam)")
	scepterArgs := fs.String("scepter-args", "", "with -scepter-call: the command's args as a JSON object (e.g. '{\"name\":\"t1\",\"carrier\":\"udp\",\"ports\":\"20030\"}'); a top-level \"id\" is lifted as the command id, so a retried call reuses it and the server journal answers at-most-once (3.5.0)")
	updateJob := fs.String("update-job", "", "internal, standalone (3.5.0 phase D): run one Scepter update job from a staged dir (job.json) — backup the running binary to wattun.prev, install the staged one, restart the recorded units, watch them stay up and roll back to wattun.prev when the new engine does not; the scepter update.run launches this through systemd-run so the watchdog outlives the engine restart it performs. Not a human entry point")
	var hdrs []string
	fs.Func("header", "client, ws|wss|h2|h2c|grpc carrier: extra request header 'Name: value' (repeatable)", func(v string) error {
		if !strings.Contains(v, ":") {
			return fmt.Errorf("want 'Name: value'")
		}
		hdrs = append(hdrs, v)
		return nil
	})
	panelFile := fs.String("panel", "", "run the web panel from this config (written by `wattun panel on`); a separate process from any tunnel (3.6.0)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *version {
		fmt.Println("wattun " + wat.Version)
		return nil
	}
	if *panelFile != "" {
		return runPanel(ctx, *panelFile)
	}
	var fileCfg *fileConfig
	explicit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	known := func(k string) bool { return k != "config" && k != "version" && fs.Lookup(k) != nil }
	if *cfgPath != "" {
		if !opts.daemonMode {
			setEngineTunnel(sysutil.TunnelOfConfig(*cfgPath))
		}
		b, err := os.ReadFile(*cfgPath)
		if err != nil {
			return err
		}
		if fileCfg, err = parseConfig(string(b), known); err != nil {
			return fmt.Errorf("config %s: %v", *cfgPath, err)
		}
		for _, e := range fileCfg.KVs {
			if explicit[e.Key] {
				continue
			}
			if err := fs.Set(e.Key, e.Val); err != nil {
				return fmt.Errorf("config %s: %s: %v", *cfgPath, e.Key, err)
			}
		}
	}
	// F19 (3.3.0): which keys the config file set, so a shaped carrier can tell its -listen default (:4443, the udp
	// carrier's) from an operator's explicit choice.
	cfgKeys := map[string]bool{}
	if fileCfg != nil {
		for _, e := range fileCfg.KVs {
			cfgKeys[e.Key] = true
		}
	}
	switch *keepSlow {
	case "", "on", "true", "off", "false":
	default:
		return fmt.Errorf("-keep-slow must be on or off, got %q", *keepSlow)
	}
	batchMode := 0
	switch *batch { // per-session Config.Batch override; zero global env mutation in daemon mode (4.7.0)
	case "":
	case "on", "true", "1":
		batchMode = 1
		if !opts.daemonMode {
			os.Setenv("WAT_BATCH", "1")
		}
	case "off", "false", "0":
		batchMode = -1
		if !opts.daemonMode {
			os.Setenv("WAT_BATCH", "0")
		}
	default:
		return fmt.Errorf("-batch must be on or off, got %q", *batch)
	}
	cc := wat.NewTCPCC(*tcpCC)
	lossCeilMode := 0
	if *lossCeil {
		lossCeilMode = 1
	} else if explicit["loss-ceiling"] || cfgKeys["loss-ceiling"] {
		lossCeilMode = -1
	}
	governorMode := 0
	if *governor {
		governorMode = 1
	} else if explicit["governor"] || cfgKeys["governor"] {
		governorMode = -1
	}
	if !opts.daemonMode {
		wat.SetLossCeiling(*lossCeil)
		wat.SetGovernor(*governor)
	}
	localDNSUpstream := ""
	if *dnsUpstream != "" {
		localDNSUpstream = withDefaultPort(*dnsUpstream, 53)
	}
	if *allowList != "" {
		if _, _, err := parseAllowList(*allowList); err != nil {
			return fmt.Errorf("-allow-ports: %v", err)
		}
	}
	if _, _, ok := wat.ICMPTypes(*icmpType); !ok {
		return fmt.Errorf("-icmp-type must be echo, timestamp, info or mask, got %q", *icmpType)
	}
	if *fecMode != "off" && *fecMode != "auto" {
		return fmt.Errorf("-fec must be off or auto, got %q", *fecMode)
	}
	if *udpIdle < time.Second { // a shorter idle makes the janitor reap flows mid-burst and UDP silently dies (audit 2026-10-22)
		return fmt.Errorf("-udp-idle must be at least 1s, got %v", *udpIdle)
	}
	// F8 (3.3.0): the state files stay named after the config; -state-dir only moves them, -state-save sets the
	// periodic write interval (0 = shutdown only).
	stateEvery, err := stateSaveInterval(*stateSave)
	if err != nil {
		return err
	}
	quotaPath, totalsPath := statePaths(*cfgPath, *stateDir)
	if *stateDir != "" {
		if *cfgPath == "" {
			return errors.New("-state-dir needs -config: the state files are named after the config file")
		}
		if err := prepareStateDir(*stateDir); err != nil {
			return fmt.Errorf("-state-dir: %v", err)
		}
		logf("state files in %s", *stateDir)
	}
	fecOn, fecOff, err := fecGatePct(*fecOnLoss, *fecOffLoss)
	if err != nil {
		return err
	}
	// -pair (3.5.0): store the credential and exit — a setup action, like -version, not a run mode. The stored
	// file is picked up by every later start (server and client alike, see the attach block below).
	if *pair != "" {
		if *pairTo != "" || *pairingKey != "" {
			return errors.New("-pair is a standalone setup action: it cannot be combined with -pair-to / pairing:")
		}
		p, perr := wat.ParsePairingLine(*pair)
		if perr != nil {
			return fmt.Errorf("-pair: %v", perr)
		}
		ppath := pairingFilePath(*cfgPath)
		if werr := writePairingFile(ppath, p); werr != nil {
			return fmt.Errorf("-pair: %v", werr)
		}
		logf("pairing %s stored in %s (capability %s); the management channel serves after the next restart", p.UUIDString(), ppath, wat.CapName(p.Caps))
		return nil
	}
	if *updateJob != "" { // the systemd-run update job body (3.5.0 phase D): runs unsandboxed by design —
		return tunnelExitError{code: runUpdateJobMain(*updateJob)} // it must swap /usr/local/bin/wattun, which the engine unit cannot
	}
	// -latch-dial (3.5.0): standalone cockpit contact, like -pair a setup/drill action, not a run mode.
	if *latchDial != "" {
		var pairing *wat.PairingConfig
		var perr error
		if *pairTo != "" {
			if pairing, perr = wat.ParsePairingLine(*pairTo); perr != nil {
				return fmt.Errorf("-pair-to: %v", perr)
			}
		} else if pairing, perr = readPairingFile(pairingFilePath(*cfgPath)); perr != nil {
			return fmt.Errorf("-latch-dial: no pairing (store one with -pair-to first): %v", perr)
		}
		if err := contactLatch(*latchDial, pairing); err != nil {
			return fmt.Errorf("-latch-dial %s: %v", *latchDial, err)
		}
		return nil
	}
	// -pair-to (F2, 2026-11-22): the standalone attach action, like -pair — validate, store the credential,
	// mark the tunnel yml `pairing: true`, EXIT. It used to store the file and then fall through into the run
	// mode: the Go manager's attach flow (exec + CombinedOutput) hung forever, and the stored file was never
	// re-read at start (the default branch attached only on the server). After the -latch-dial block on
	// purpose: that drill takes -pair-to as its pairing-line source.
	if *pairTo != "" && *latchDial == "" {
		if *cfgPath == "" {
			return errors.New("-pair-to needs -config: it attaches the pairing to a tunnel config")
		}
		if *scepterCall != "" {
			return errors.New("-pair-to is a standalone attach action: it cannot be combined with -scepter-call (attach first, then call)")
		}
		if err := attachPairing(*cfgPath, *pairTo, logf); err != nil {
			return fmt.Errorf("-pair-to: %v", err)
		}
		return nil
	}
	// -scepter-call (3.5.0 phase B): a client-side one-shot like -latch-dial; validated here, run after the
	// tunnel is built below (it dials the live session's reserved stream).
	if *scepterCall != "" {
		if *mode != "client" {
			return errors.New("-scepter-call is a client action: it dials the paired exit server through this tunnel")
		}
		args, id, err := parseScepterCallArgs(*scepterArgs)
		if err != nil {
			return fmt.Errorf("-scepter-args: %v", err)
		}
		// Handoff 4 R1: a running unit answers over its control socket, through the session it already has.
		// Only when no unit listens does this fall back to its own one-shot tunnel below — never on a reverse
		// tunnel, whose one-shot would have to bind the listen port the unit holds.
		if *cfgPath != "" {
			err := scepterCallSock(scepterSockPath(*cfgPath), *scepterCall, args, id, os.Stdout)
			if err == nil {
				return nil
			}
			if !errors.Is(err, errNoSock) {
				return tunnelExitError{code: 1, msg: "scepter-call: " + err.Error()}
			}
		}
		if *reverse {
			return tunnelExitError{code: 1, msg: "scepter-call: the tunnel unit is not running (a reverse tunnel reaches the exit server only through its running unit)"}
		}
	}

	k := []byte(*key)
	if *keyFile != "" {
		b, err := os.ReadFile(*keyFile)
		if err != nil {
			return err
		}
		k = []byte(strings.TrimSpace(string(b)))
	}
	// D5 token bootstrap (owner directive 2026-11-22: the setup is fully automated — the credential the
	// user already pastes sets everything up): the tunnel's key may BE the classic wat1: token. Field 3
	// becomes the PSK the tunnel runs on; field 10 (`pair[=<tier>]`) is kept and turned into the pairing
	// credential at the attach switch below, on both roles. A plain PSK passes through untouched.
	k, tokPair, terr := parseTokenKey(k)
	if terr != nil {
		return terr
	}
	if *cfgPath != "" { // only a configured unit: a throw-away probe (auto-test, matrix) must never claim Kharej's pairing
		tokPair = legacyPair(tokPair, k)
	}
	if len(k) == 0 || (*mode != "client" && *mode != "server") {
		return tunnelExitError{code: 2, msg: "usage: wattun -mode client|server -key SECRET [-peer IP -map l:s,...]"}
	}
	server := *mode == "server"
	// -probe-guard (3.3.8): one derived key shared by the client (stamps X-Request-Id) and the server (demands it).
	var pgKey []byte
	if *probeGuard {
		pgKey = wat.ProbeGuardKey(k)
	}
	if *carrier == "fortress" {
		*carrier = "icmp+tcp+tls+wss+udp"
		if v := listenBy["tcp"]; v != nil && *v == "" {
			*v = ":80"
		}
		if v := listenBy["tls"]; v != nil && *v == "" {
			*v = ":443"
		}
		if v := listenBy["wss"]; v != nil && *v == "" {
			*v = ":8443"
		}
		if v := listenBy["udp"]; v != nil && *v == "" {
			*v = ":53"
		}
	}
	// Bifrost directional legs (3.3.9): a bond leg may be "carrier:up" / "carrier:down" — the SAME suffix appears
	// in both ends' configs, and each end applies its own side's meaning. names keeps the suffixed legs as the
	// bond's leg labels (pathSet names, /stats, the mute API); bases strips the suffix for every carrier-table
	// lookup and for building the carriers themselves (-peer-NAME / -listen-NAME stay keyed on the base name).
	// Both ends need this release for the suffixes to be honored: the client announces ":down" legs' receive
	// ports with frEndpoint (0x0e), which an older server ignores, so the pair degrades to uplink-only on ":up"
	// and bidirectional legs (validated above; refusals exit 2).
	names := strings.Split(*carrier, "+")
	bases := make([]string, len(names))
	seen := map[string]bool{}
	anyPool := false
	anyRev := *reverse // the whole tunnel or at least one -rev leg dials from the server
	for i, n := range names {
		base, _ := wat.LegDirection(n)
		if !validCarrier[base] || seen[base] {
			return tunnelExitError{code: 2, msg: "unknown -carrier (icmp|udp|tcp|tls|ws|wss|h2|h2c|grpc|gre|ipip|gre-tcp|ipip-tcp|ptcp|spray|sit|6to4|xfrm-ipsec|etherip|l2tpv3|fou-gre|gue-ipip|vxlan|geneve|dnscrypt-udp|ntp-direct|openvpn-dco|srtp-direct, joined with + to bond; each at most once; a bond leg may carry an :up/:down suffix)"}
		}
		seen[base] = true
		bases[i] = base
		rb, r := revLeg(base)
		anyPool = anyPool || poolCarriers[rb]
		anyRev = anyRev || r
	}
	if reason := wat.ValidateBondLegs(names); reason != "" {
		return tunnelExitError{code: 2, msg: fmt.Sprintf("-carrier %q: %s", *carrier, reason)}
	}
	// D7 (3.3.0): shaped carriers are single-carrier. A bond sizes each packet for the path it takes, and each shaped
	// carrier derives its own header (the UDP tier also its own conventional port), so a shaped leg in a bond was
	// untested and could silently use mismatched ports; refuse it here (the manager refuses it too).
	if bad := shapedBondCarrier(bases); bad != "" {
		return tunnelExitError{code: 2, msg: fmt.Sprintf("-carrier %q: %s is a shaped carrier and works as a single carrier only in 3.3.0; bond udp|tcp|tls|ws|wss|h2|h2c|grpc or use it alone", *carrier, bad)}
	}
	if *winMax < 0 || *winMax > 64 {
		return fmt.Errorf("-win-max must be 0 (auto) or 4..64 MB, got %d", *winMax)
	}
	if *pingEvery < 0 || *pingEvery > 60 { // Alive and the server IdleTimeout are 3x this value
		return fmt.Errorf("-ping-every must be 0..60 seconds, got %d", *pingEvery)
	}
	if *metrics != "" {
		fixed, changed := loopbackMetricsAddr(*metrics)
		if changed {
			logf("metrics: %s is not a loopback address; serving on %s instead (it exposes stats, pprof and /speedtest)", *metrics, fixed)
		}
		*metrics = fixed
	}
	if *decoy != "" {
		if u, err := url.Parse(*decoy); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("-decoy must be an http:// or https:// URL with a host, got %q", *decoy)
		} else if loopbackHost(u.Hostname()) {
			// the proxy rewrites Host to the decoy's, so a loopback service sees a local request from anyone who
			// reaches the tunnel port: the metrics server (stats, pprof, /quota/reset) must never be the decoy
			dp := u.Port()
			if dp == "" {
				if u.Scheme == "https" {
					dp = "443"
				} else {
					dp = "80"
				}
			}
			if _, mp, _ := net.SplitHostPort(*metrics); mp != "" && mp == dp {
				return fmt.Errorf("-decoy %s is this tunnel's own metrics address; point it at a public web server", *decoy)
			}
			logf("warning: -decoy %s is a loopback service: everyone who reaches the tunnel port can reach it; never point it at a wattun metrics port", *decoy)
		}
		httpLis := false
		for _, n := range bases {
			b, r := revLeg(n)
			httpLis = httpLis || httpCarrier[b] && server != (*reverse || r)
		}
		if !httpLis {
			logf("warning: -decoy is ignored: this side does not listen with a ws|wss|h2|h2c|grpc carrier")
		}
	}
	hp := wat.HostProfile()
	nTun := tunnelCount(*cfgPath)
	memLim, memBud := memDefaults(hp.TotalRAMMB, nTun)
	if hp.TotalRAMMB > 0 && hp.TotalRAMMB <= 2560 && nTun > 4 {
		ram := int64(hp.TotalRAMMB) << 20
		memLim = max(ram/3/int64(nTun), 48<<20)
		memBud = max(ram/8/int64(nTun), 16<<20)
	}
	bud := int64(*memBudget) << 20
	if bud <= 0 && hp.TotalRAMMB > 0 {
		bud = memBud
	}
	if !opts.daemonMode {
		wat.SetMemBudget(bud)
		if os.Getenv("GOMEMLIMIT") == "" && hp.TotalRAMMB > 0 { // the GC works harder near a third of the RAM instead of letting garbage double the heap (1024 streams: 1.8 GB peak at RAM/2)
			rdebug.SetMemoryLimit(memLim)
		}
		if os.Getenv("GOGC") == "" { // with pooled hot paths, GOGC=60 trims steady-state RSS ~25% at negligible CPU cost (4.6.5)
			rdebug.SetGCPercent(60)
		}
	}
	if !opts.daemonMode && nTun > 1 && hp.TotalRAMMB > 0 && (*memBudget <= 0 || os.Getenv("GOMEMLIMIT") == "") {
		logf("%d tunnel configs in %s: memory defaults split %d ways (limit %d MB, mem-budget %d MB unless set)", nTun, filepath.Dir(*cfgPath), nTun, memLim>>20, memBud>>20)
	}
	autoConns := *conns <= 0
	if autoConns {
		*conns = hp.DefaultPoolConns
		nPool := 0
		for _, b := range bases {
			if poolCarriers[b] {
				nPool++
			}
		}
		if nPool > 1 {
			// Split the host's auto connection budget across bonded pool carriers instead of multiplying
			// DefaultPoolConns by nPool (e.g. 24 x 3 = 72 conns on a 2-CPU box, or 24 x 7 = 168 dial loops
			// on auto-reverse Kharej; field profile 4.6.6). Explicit -conns always overrides.
			floor := 8
			if hp.Tier == wat.TierLean {
				floor = 4
			}
			*conns = min(hp.DefaultPoolConns, max(floor, hp.DefaultPoolConns/nPool))
		}
	}
	if *nSess <= 0 {
		// only the carriers the -sessions clone loop below supports; ptcp and spray got 2+ here and exited (4.0.6)
		if !server && !*reverse && len(names) == 1 && (poolCarriers[bases[0]] || kernTunCarrier[bases[0]] || bases[0] == "udp") {
			*nSess = hp.DefaultSessions
		} else {
			*nSess = 1
		}
	}
	if autoConns && *nSess > 1 { // every session has its own pool, and the server counts them all against one address
		*conns = hp.ConnsFor(*nSess)
	}
	if *reverse && !anyPool && !seen["icmp"] && !seen["udp"] {
		return tunnelExitError{code: 2, msg: fmt.Sprintf("-reverse needs icmp, udp or a connection-pool carrier (tcp|tls|ws|wss|h2|h2c|grpc), not %q", *carrier)}
	}
	if *nSess != 1 && !server {
		switch {
		case *nSess < 1 || *nSess > maxSessions:
			return tunnelExitError{code: 2, msg: fmt.Sprintf("-sessions must be 1..%d, got %d", maxSessions, *nSess)}
		case len(names) > 1 || rawIPCarrier[names[0]] || shapedUDPCarrier[names[0]]:
			return tunnelExitError{code: 2, msg: fmt.Sprintf("-sessions > 1 works with one udp|tcp|tls|ws|wss|h2|h2c|grpc|gre-tcp|ipip-tcp carrier, not %q", *carrier)}
		case anyRev:
			return tunnelExitError{code: 2, msg: "-sessions > 1 does not work with -reverse or a -rev carrier (the server dials one pool)"}
		}
	}
	if *maxSess < 1 || *maxSess > 4096 {
		return tunnelExitError{code: 2, msg: fmt.Sprintf("-max-sessions must be 1..4096, got %d", *maxSess)}
	}
	if *maxConns < 1 || *maxConns > 1000000 {
		return tunnelExitError{code: 2, msg: fmt.Sprintf("-max-conns must be 1..1000000, got %d", *maxConns)}
	}
	lim := newConnLimiter(*maxConns, min(max(maxPublicPerIP, *maxConns/4), *maxConns))
	if !opts.daemonMode {
		publicConns = lim
	}
	if anyRev && *fakeSNI != "" && (*fakeMode == "sum" || *fakeMode == "seqsum") { // 3.0.0; -rev legs 4.1.2
		return tunnelExitError{code: 2, msg: fmt.Sprintf("-fake-mode %s does not work with -reverse: checksum markers need a middlebox that drops the damaged segment; on an open reverse path the peer can take it and the tunnel dies. Use rst or synrst.", *fakeMode)}
	}
	// W10 (3.3.0): server-side client allowlist. The check runs before a session is admitted, on the source address the
	// carrier reports, so it only makes sense where that is the client's own IP. M4: it restricts holders of the
	// PSK/token to these source IPs (AEAD-before-admission already keeps every other source out); the file variant must
	// live under /etc/wattun because the unit runs with ProtectHome=yes. M11: with a CDN/proxy carrier or -sni the
	// server sees the edge's address, so the list would reject every real client: that combination is a startup error.
	// -reverse has no client source to compare, so it is ignored with a warning (the server dials the client).
	var allowClientPrefixes []netip.Prefix
	if *allowClients != "" || *allowClientsFile != "" {
		if !server {
			return errors.New("-allow-clients is a server option: it filters which clients may open a session")
		}
		// M4 (3.3.0): the unit runs with ProtectHome=yes, so a list under /root or /home would pass manager validation
		// and then fail at startup; require the file under /etc/wattun (the unit's readable tree).
		if *allowClientsFile != "" && !allowClientsFileUnderEtc(*allowClientsFile) {
			return fmt.Errorf("-allow-clients-file must be under /etc/wattun (the service unit runs with ProtectHome=yes, so a list under /root or /home is not readable); got %q", *allowClientsFile)
		}
		ps, err := clientAllowList(*allowClients, *allowClientsFile)
		if err != nil {
			return err
		}
		if anyRev {
			logf("warning: -allow-clients is ignored with -reverse or a -rev carrier: the server dials the client, so a session's source address is not the client's")
		} else if cdn := allowClientsCDN(bases, *sni); cdn != "" {
			// M11 (3.3.0): with a CDN/proxy carrier the source the server sees is the edge's address, so a list would
			// reject every real client. That is a guaranteed lock-out, not a warning: refuse it at startup.
			return fmt.Errorf("-allow-clients cannot be used with %s: the server sees the CDN/proxy address, not the client's, so every real client would be rejected; filter at the proxy or use a direct carrier", cdn)
		} else {
			allowClientPrefixes = ps
			logf("clients allowed from %d prefix(es) (-allow-clients restricts holders of the PSK/token to these source IPs)", len(ps))
		}
	}
	// W7/F13 (3.3.0): opt-in traffic shaping. Both are off by default and validate their own bounds here; nothing is
	// added to the packet path unless the parsed value is non-zero.
	shapeFrac, err := shapeDataPct(*shapeData)
	if err != nil {
		return err
	}
	noiseBpsVal, err := noiseBudget(*noiseMode, *noiseBps)
	if err != nil {
		return err
	}
	noiseFrom, noiseTo, err := parseNoiseWindow(*noiseWindow)
	if err != nil {
		return err
	}
	if noiseBpsVal == 0 && *noiseWindow != "" {
		logf("warning: -noise-window is ignored without -noise")
	}
	if shapeFrac > 0 && len(names) > 1 {
		logf("warning: -shape-data is ignored on bonded carriers: a bond sizes each packet for the path it takes")
	}
	if shapeFrac > 0 {
		logf("shape-data: padding stream-data packets with up to %.0f%% extra bytes", shapeFrac*100)
	}
	if noiseBpsVal > 0 {
		if noiseFrom == 0 && noiseTo == 0 {
			logf("noise: up to %.0f B/s of filler while idle (all day)", noiseBpsVal)
		} else {
			logf("noise: up to %.0f B/s of filler while idle (window %02d:%02d-%02d:%02d)", noiseBpsVal, noiseFrom/60, noiseFrom%60, noiseTo/60, noiseTo%60)
		}
	}
	// -fake-sni implies -tls-small-ch (2.10.11: large post-quantum hellos were dropped on a live path), unless the
	// operator set -tls-small-ch explicitly, so -tls-small-ch=false now turns the full hello back on (3.0.0).
	smallCHSet := false
	fs.Visit(func(f *flag.Flag) { smallCHSet = smallCHSet || f.Name == "tls-small-ch" })
	smallCH := *tlsSmallCH || *fakeSNI != "" && !smallCHSet
	defaultMaxMB := 1250.0 // 10 Gbit: no practical cap (2.4.18, before: 200)
	if len(names) == 1 && seen["icmp"] {
		defaultMaxMB = 16 // in a bond only the icmp path is capped (wat.ICMPPathBps), not the session (3.2.0)
	}
	userCap := *maxMB > 0
	if *maxMB <= 0 { // carrier default: the ICMP path keeps its measured 16 MB/s, the others are not capped by it
		*maxMB = defaultMaxMB
	}
	// -ech ladder (2.9.0): the DoH-through-the-tunnel hook needs the sessions, which are built after the
	// pools; the hook reads through a pointer that newTunnel sets (a nil/nil'd tunnel errors per query).
	var tunRef atomic.Pointer[tunnel]
	ladderHook := func(query []byte) ([]byte, error) { return dialDNSRelay(tunRef.Load(), query) }
	if _, err := wat.NormFingerprint(*tlsFP); err != nil {
		return err
	}
	if _, _, err := wat.ParseECHFlag(*echMode); err != nil {
		return err
	}
	if *tlsFrag < -1 || *tlsFrag > 1<<14 {
		return fmt.Errorf("-tls-frag must be -1..16384 (-1 = mid-SNI split), got %d", *tlsFrag)
	}
	rotateD, err := time.ParseDuration(*poolRotate)
	if err != nil || rotateD < 0 {
		return fmt.Errorf("-pool-rotate must be a duration (30m, 4h, 90s) or 0, got %q", *poolRotate)
	}
	rotateB, err := parseSize(*poolRotateBytes)
	if err != nil {
		return fmt.Errorf("-pool-rotate-bytes must be a byte count (500MB, 4G) or 0, got %q", *poolRotateBytes)
	}
	// getDesync returns or lazily creates the fake-SNI layer for a peer.
	var desyncMu sync.Mutex
	desyncByPeer := map[string]*wat.Desync{}
	desyncNone := map[string]bool{} // peers the probe found unfiltered: no fake-SNI at all
	// a stopped tunnel must not leave its packet sniffers in the daemon
	defer func() {
		desyncMu.Lock()
		defer desyncMu.Unlock()
		for _, d := range desyncByPeer {
			d.Close()
		}
	}()
	var filterProfile atomic.Pointer[wat.FilterProfile] // fake-mode auto's startup verdict (2.9.0)
	filterProfile.Store(&wat.FilterProfile{})
	var rawSendFails atomic.Uint64 // fake-SNI fires that never left the host (2.10.9)
	getDesync := func(peer, carrier string) (*wat.Desync, error) {
		if *fakeSNI == "" {
			return nil, nil
		}
		desyncMu.Lock()
		defer desyncMu.Unlock()
		if d := desyncByPeer[peer]; d != nil || desyncNone[peer] {
			return d, nil
		}
		dc := wat.DesyncConfig{SNI: *fakeSNI, Mode: *fakeMode, TTL: *fakeTTL, FakeIP: *fakeIP, Split: *fakeSplit, Logf: logf, SendFails: &rawSendFails}
		if dc.Mode == "auto" { // measure the route once at startup, pick the mode from the verdict (3.0.0: by acked bytes)
			fp := wat.ProbeFakeMode(dc, peer, carrier, wat.ProbeName(carrier, *sni, *host, peer), *path)
			filterProfile.Store(&fp)
			if dc.Mode = fp.Mode; dc.Mode == "none" {
				desyncNone[peer] = true
				return nil, nil
			}
		}
		d, err := wat.NewDesync(dc, peer)
		if err != nil {
			return nil, err
		}
		desyncByPeer[peer] = d
		return d, nil
	}
	pick := func(by map[string]*string, def, c string) string {
		if v := by[c]; v != nil && *v != "" {
			return *v
		}
		return def
	}
	var tlsPools []*wat.TCPPoolClient // dialing pool clients, for the tls_fp / ech stats
	var pools []*wat.PoolMeter        // every pool of this tunnel, for its connection counts in /stats
	// build opens one carrier; the single-carrier case is exactly the old code path.
	build := func(leg string) (pio wat.PacketIO, raw wat.RawIO, buildErr error) {
		peer, listen := pick(peerBy, *peer, leg), pick(listenBy, *udpListen, leg)
		src := pick(srcIPBy, *srcIP, leg)
		carrier, rev := revLeg(leg) // a -rev leg is its pool carrier with the dial direction swapped (4.1.2)
		rev = rev || *reverse
		var srcNetIP net.IP
		if src != "" {
			srcNetIP = net.ParseIP(src)
			if srcNetIP == nil {
				return nil, nil, fmt.Errorf("%s carrier: invalid -src-ip %q", carrier, src)
			}
		}
		if (rawIPCarrier[carrier] || kernTunCarrier[carrier] || carrier == "udp" || shapedUDPCarrier[carrier]) && strings.Contains(peer, ",") {
			return nil, nil, fmt.Errorf("%s carrier: -peer takes exactly one address, got %q (several comma separated addresses work with tcp|tls|ws|wss|h2|h2c|grpc)", carrier, peer)
		}
		lis := server != (rev && poolCarriers[carrier]) // which side listens: the server, or the client when -reverse
		var ps *wat.TCPPoolServer
		var pc *wat.TCPPoolClient
		var err error
		switch carrier {
		case "icmp":
			var ic *wat.ICMPIO
			if srcNetIP != nil {
				ic, err = wat.NewICMPIOSource(server, rev, peer, srcNetIP.String(), k, *icmpType)
			} else if !rev {
				ic, err = wat.NewICMPIOType(server, peer, k, *icmpType)
			} else if ic, err = wat.NewICMPIOReverse(server, true, peer, k, *icmpType); err == nil && server {
				if peer == "" {
					logf("reverse icmp: no -peer (the client's IP) set, so this server only answers; set it so the client's replies are always solicited")
				}
				ic.Knock(*lanes, 5*time.Second)
			}
			if err != nil {
				return nil, nil, fmt.Errorf("icmp socket: %v", err)
			}
			pio, raw = ic, ic
		case "gre", "gre-plain", "ipip":
			if rev {
				return nil, nil, fmt.Errorf("%s carrier: -reverse is not supported (use icmp, udp or a pool carrier)", carrier)
			}
			var (
				r   *wat.RawIPIO
				err error
			)
			if carrier == "gre-plain" {
				r, err = wat.NewRawIPIOUnkeyed(server, peer, src, k)
			} else {
				r, err = wat.NewRawIPIO(carrier == "gre", server, peer, src, k)
			}
			if err != nil {
				return nil, nil, fmt.Errorf("%s socket: %v", carrier, err)
			}
			pio, raw = r, r
		case "gre-tcp", "gre-tcp-plain", "ipip-tcp":
			if carrier == "gre-tcp-plain" {
				if server {
					ps, err = wat.NewKernTunServerUnkeyed(src, k, allowClientPrefixes, cc)
				} else {
					pc, err = wat.NewKernTunClientUnkeyed(peer, src, k, *conns, cc)
				}
			} else {
				gre := carrier == "gre-tcp"
				if server {
					ps, err = wat.NewKernTunServer(gre, src, k, allowClientPrefixes, cc)
				} else {
					pc, err = wat.NewKernTunClient(gre, peer, src, k, *conns, cc)
				}
			}
			if err != nil {
				return nil, nil, fmt.Errorf("%s carrier: %v", carrier, err)
			}
		case "ptcp":
			// Phantom (3.4.3): the engine's datagrams as fake-TCP segments on a raw socket, hopping the source
			// port and handshake every -ptcp-hop packets. Linux + root, IPv4, both ends 3.4.3. Not reverse: the
			// field run (2026-11-14) showed Kharej->Iran cuts nothing, so the reverse direction gains nothing
			// over a plain tcp carrier. Not field-measured as a carrier yet; only the probe shape is.
			if rev {
				return nil, nil, errors.New("ptcp carrier: -reverse is not supported (the exit server->the entry server direction is unfiltered; use tcp there)")
			}
			if server {
				lport := listen // ":443" like every other carrier's -listen, or a bare "443"
				if _, p, err := net.SplitHostPort(listen); err == nil {
					lport = p
				}
				lp, err := net.LookupPort("tcp", lport)
				if err != nil || lp < 1 {
					return nil, nil, fmt.Errorf("ptcp carrier: -listen %q is not a TCP port", listen)
				}
				r, err := wat.NewPTCPServer(lp)
				if err != nil {
					return nil, nil, fmt.Errorf("ptcp socket: %v", err)
				}
				raw = r
			} else {
				if peer == "" {
					return nil, nil, errors.New("ptcp carrier: -peer is empty (want the server's IP[:port], default port 443)")
				}
				r, err := wat.NewPTCPClient(peer, src, *fakeSNI, *ptcpHop)
				if err != nil {
					return nil, nil, fmt.Errorf("ptcp socket: %v", err)
				}
				pio = r
			}
			logf("ptcp carrier: Phantom fake-TCP shape (probe-proven 2026-11-14, not field-measured as a carrier); both ends need 3.4.3")
		case "spray":
			// spray (3.4.3): raw-UDP 5-tuple rotation, the field-proven rotation (2026-11-20: 98.7% delivery,
			// no tuple over 20 packets, 15k tuples, no block) as a carrier. One raw socket per end, no iptables,
			// no handshake; the server's -listen names the dport range (a single port means port..port+999,
			// default base 41000 = 41000-41999) and the client's -peer host[:port|lo-hi] must derive the same
			// range. Not reverse: the downlink's rotation rides the client's hops. Not field-measured as a
			// carrier yet; only the rotation is.
			if rev {
				return nil, nil, errors.New("spray carrier: -reverse is not supported (the downlink's rotation rides the client's hops; the field run measured no cut on the exit server->the entry server, use udp there)")
			}
			if server {
				r, err := wat.NewSprayServer(listen)
				if err != nil {
					return nil, nil, fmt.Errorf("spray carrier: -listen %q: %v", listen, err)
				}
				raw = r
			} else {
				if peer == "" {
					return nil, nil, errors.New("spray carrier: -peer is empty (want the server's host[:port or lo-hi], default port 41000 spanning 41000-41999)")
				}
				r, err := wat.NewSprayClient(peer, src, *sprayHop)
				if err != nil {
					return nil, nil, fmt.Errorf("spray socket: %v", err)
				}
				pio = r
			}
			logf("spray carrier: raw-UDP 5-tuple rotation (rotation field-proven 2026-11-20, the carrier itself not field-measured yet); both ends need 3.4.3 and the same port range")
		case "sit", "6to4", "xfrm-ipsec", "etherip", "l2tpv3":
			// F19 phase 1 (3.3.0): raw-tier shaped carriers. wattun-internal wire shapes between two 3.3.0 peers
			// (both ends need the same carrier name), not real 6in4/IPsec/EtherIP/L2TPv3; raw sockets are Linux+root.
			if rev {
				return nil, nil, fmt.Errorf("%s carrier: -reverse is not supported (use icmp, udp or a pool carrier)", carrier)
			}
			if !server && peer == "" {
				return nil, nil, fmt.Errorf("%s carrier: -peer is empty (want the server's bare IP)", carrier)
			}
			r, err := wat.NewShapedRaw(carrier, server, peer, src, k)
			if err != nil {
				return nil, nil, fmt.Errorf("%s socket: %v", carrier, err)
			}
			pio, raw = r, r
			logf("%s carrier: wattun-internal F19 shape between two 3.3.0 wattun peers, not real %s", carrier, carrierRealName[carrier])
		case "udp":
			if rev && server { // 3.0.0: the server punches towards the client, which never sends first
				raw, err = wat.NewUDPReverseServer(listen, peer, k)
			} else if rev {
				pio, err = wat.NewUDPReverseListener(listen, k)
			} else if server {
				raw, err = wat.NewUDPServer(listen)
			} else if srcNetIP != nil {
				pio, err = wat.NewUDPClientAddr(peer, &net.UDPAddr{IP: srcNetIP})
			} else {
				pio, err = wat.NewUDPClient(peer)
			}
			if err != nil {
				return nil, nil, fmt.Errorf("udp socket: %v", err)
			}
			if uc, ok := pio.(*wat.UDPClient); ok {
				uc.SetHop(*udpHop)
			}
			if *udpDNS {
				for _, x := range []any{pio, raw} {
					if d, ok := x.(interface{ SetDNS(bool) }); ok {
						d.SetDNS(true)
					}
					if d, ok := x.(interface{ SetDNSEdns(bool) }); ok {
						d.SetDNSEdns(*udpDNSEdns)
					}
				}
			}
		case "fou-gre", "gue-ipip", "vxlan", "geneve", "dnscrypt-udp", "ntp-direct", "openvpn-dco", "srtp-direct":
			// F19 phase 2 (3.3.0): the udp carrier with a fixed per-protocol header in front of every datagram and the
			// protocol's conventional port by default. wattun-internal shapes between two 3.3.0 peers (same name), not
			// real VXLAN/Geneve/GUE/FOu/DNSCrypt/NTP/OpenVPN/SRTP.
			if rev {
				return nil, nil, fmt.Errorf("%s carrier: -reverse is not supported (use udp or icmp for reverse)", carrier)
			}
			shapePort := wat.UDPShapePort(carrier)
			if !server && peer == "" {
				return nil, nil, fmt.Errorf("%s carrier: -peer is empty (want host[:port])", carrier)
			}
			if peer != "" {
				peer = withDefaultPort(peer, shapePort)
			}
			// -listen defaults to the udp carrier's :4443; a shaped carrier that was not given an explicit address
			// uses its protocol's conventional port instead.
			if !explicit["listen"] && !explicit["listen-"+carrier] && !cfgKeys["listen"] && !cfgKeys["listen-"+carrier] {
				listen = withDefaultPort("", shapePort)
			} else {
				listen = withDefaultPort(listen, shapePort)
			}
			if server {
				raw, err = wat.NewShapedUDPServer(carrier, listen, k)
			} else if srcNetIP != nil {
				pio, err = wat.NewShapedUDPClientAddr(carrier, peer, &net.UDPAddr{IP: srcNetIP}, k)
			} else {
				pio, err = wat.NewShapedUDPClient(carrier, peer, k)
			}
			if err != nil {
				return nil, nil, fmt.Errorf("%s socket: %v", carrier, err)
			}
			logf("%s carrier: wattun-internal F19 shape between two 3.3.0 wattun peers, not real %s", carrier, carrierRealName[carrier])
		case "tcp":
			if lis {
				ps, err = wat.NewTCPPoolServer(listen, cc)
			} else {
				opt := wat.TCPClientOptions{CC: cc}
				if srcNetIP != nil {
					opt.LocalAddr = &net.TCPAddr{IP: srcNetIP}
				}
				d, derr := getDesync(peer, carrier)
				if derr != nil {
					return nil, nil, fmt.Errorf("fake-sni: %v", derr)
				}
				if d != nil {
					opt.DialHook = func(ctx context.Context, slot int, inner func(context.Context, int) (net.Conn, error)) (net.Conn, error) {
						c, err := inner(ctx, slot)
						if err != nil {
							return nil, err
						}
						return d.Wrap(c)
					}
				}
				pc, err = wat.NewTCPPoolClientOptions(peer, *conns, opt)
			}
			if err != nil {
				return nil, nil, fmt.Errorf("tcp carrier: %v", err)
			}
		case "tls":
			if lis {
				ps, err = wat.NewTLSPoolServer(listen, *tlsCert, *tlsKey, cc)
			} else {
				var pin []byte
				if *tlsPin != "" {
					if pin, err = hex.DecodeString(strings.ReplaceAll(*tlsPin, ":", "")); err != nil || len(pin) != 32 {
						return nil, nil, errors.New("-tls-pin must be 64 hex chars (sha256)")
					}
				}
				d, derr := getDesync(peer, carrier)
				if derr != nil {
					return nil, nil, fmt.Errorf("fake-sni: %v", derr)
				}
				tlsOpts := wat.TLSClientOptions{ServerName: *sni, PinSHA256: pin, NoPQ: smallCH,
					Fingerprint: *tlsFP, ECH: *echMode, ECHCache: *echCache, Frag: *tlsFrag, Logf: logf,
					ECHLadder: ladderHook, CC: cc}
				if srcNetIP != nil {
					tlsOpts.LocalAddr = &net.TCPAddr{IP: srcNetIP}
				}
				if d != nil {
					tlsOpts.DialHook = d.Wrap
				}
				pc, err = wat.NewTLSPoolClient(peer, *conns, tlsOpts)
			}
			if err != nil {
				return nil, nil, fmt.Errorf("tls carrier: %v", err)
			}
		case "ws", "wss", "h2", "h2c", "grpc":
			secure := carrier == "wss" || carrier == "h2" || carrier == "grpc" && !*plain
			if lis {
				so := wat.HTTPServerOptions{Path: *path, Secure: secure, CertFile: *tlsCert, KeyFile: *tlsKey, Decoy: *decoy, CC: cc, ProbeGuard: pgKey}
				switch carrier {
				case "ws", "wss":
					ps, err = wat.NewWSPoolServer(listen, so)
				case "grpc":
					ps, err = wat.NewGRPCPoolServer(listen, so)
				default:
					ps, err = wat.NewH2PoolServer(listen, so)
				}
			} else {
				co := wat.HTTPClientOptions{Path: *path, Host: *host, Secure: secure, Headers: map[string]string{}, ProbeGuard: pgKey}
				co.TLS.ServerName = *sni
				co.TLS.NoPQ = smallCH
				co.TLS.Fingerprint, co.TLS.ECH, co.TLS.Frag, co.TLS.Logf = *tlsFP, *echMode, *tlsFrag, logf
				co.TLS.ECHCache = *echCache
				co.TLS.ECHLadder, co.TLS.CC = ladderHook, cc
				if srcNetIP != nil {
					co.TLS.LocalAddr = &net.TCPAddr{IP: srcNetIP}
				}
				d, derr := getDesync(peer, carrier)
				if derr != nil {
					return nil, nil, fmt.Errorf("fake-sni: %v", derr)
				}
				if d != nil {
					co.DialHook = d.Wrap
					co.TLS.DialHook = d.Wrap
				}
				if *tlsPin != "" {
					if co.TLS.PinSHA256, err = hex.DecodeString(strings.ReplaceAll(*tlsPin, ":", "")); err != nil || len(co.TLS.PinSHA256) != 32 {
						return nil, nil, errors.New("-tls-pin must be 64 hex chars (sha256)")
					}
				}
				for _, h := range hdrs {
					k, v, _ := strings.Cut(h, ":")
					co.Headers[strings.TrimSpace(k)] = strings.TrimSpace(v)
				}
				switch carrier {
				case "ws", "wss":
					pc, err = wat.NewWSPoolClient(peer, *conns, co)
				case "grpc":
					pc, err = wat.NewGRPCPoolClient(peer, *conns, co)
				default:
					pc, err = wat.NewH2PoolClient(peer, *conns, co)
				}
			}
			if err != nil {
				return nil, nil, fmt.Errorf("%s carrier: %v", carrier, err)
			}
		}
		if ps != nil {
			pools = append(pools, &ps.PoolMeter)
		}
		if pc != nil {
			tlsPools = append(tlsPools, pc)
			pools = append(pools, &pc.PoolMeter)
			if rotateD > 0 || rotateB > 0 { // churn (2.8.0/2.8.1, 3.0.2): any dialer pool (normal client or reverse server)
				pc.SetRotate(rotateD, rotateB)
			}
		}
		if carrier == "tcp" && *tcpMimic { // 3.0.0: TLS-shaped hello and masked frame lengths on a raw tcp pool
			if ps != nil {
				ps.SetObfs(k)
			}
			if pc != nil {
				pc.SetObfs(k, *fakeSNI)
			}
		}
		// 3.3.8: bonded direct/reverse pool legs keep slow connections too; tearing them down mid-transfer stalls the bond.
		keep := rev || carrier == "tcp" || carrier == "tls" || kernTunCarrier[carrier] // direct path (Config.Direct)
		switch *keepSlow {
		case "on", "true":
			keep = true
		case "off", "false":
			keep = false
		}
		if keep {
			if pc != nil {
				pc.SetKeepSlow(true)
			}
			if ps != nil {
				ps.SetKeepSlow(true)
			}
		}
		switch { // pool carriers: who listens and who dials is independent of the session role
		case ps != nil && server:
			raw = ps
		case ps != nil:
			pio = wat.NewReverseListenIO(ps)
		case pc != nil && !server:
			pio = pc
		case pc != nil:
			// 4.6.3: cap reverse dial backoff at 8 s (was 30 s, which plus TLS/H2/gRPC handshake missed
			// Iran's 32 s reverse-test probe / 25 s waitLink windows on existing *-r companions).
			pc.SetMaxBackoff(8 * time.Second) // the client may be listening on another carrier only
			pc.SetDialLog(carrier+" reverse dial", logf)
			raw = wat.NewReverseDialRaw(pc)
		}
		return
	}
	var pio wat.PacketIO
	var raw wat.RawIO
	var tm wat.PathTimings
	if *pathProbeMax > 0 {
		tm.ProbeMax = *pathProbeMax
	}
	tm.Mode = *bondMode
	tm.SwitchAfter, tm.Cooldown = *bondSwitchAfter, *bondCooldown
	tm.MtuAdapt = *mtuAdapt // Hornet-MTU (3.3.9): each end clamps its own send paths; off keeps every path as before
	if len(names) == 1 {
		var berr error
		pio, raw, berr = build(bases[0])
		if berr != nil {
			return berr
		}
	} else { // bonded: one session over all of them
		var kids []wat.PacketIO
		var raws []wat.RawIO
		var lanesPer []int
		for _, n := range bases { // bases: build() switches on the carrier name; the suffixed names slice is the leg label
			p, r, berr := build(n)
			if berr != nil {
				return berr
			}
			kids, raws = append(kids, p), append(raws, r)
			lanesPer = append(lanesPer, 1)
			if n == "icmp" {
				lanesPer[len(lanesPer)-1] = *lanes
			}
		}
		var err error
		if server {
			raw = wat.NewMultiRaw(names, raws)
		} else if pio, err = wat.NewBondIO(kids, wat.BondOptions{Names: names, Lanes: lanesPer, Timings: tm, Mode: *bondMode}); err != nil {
			return err
		}
	}
	// M1/M15 (3.3.0): an explicit -mtu may not exceed the carrier's own payload ceiling (a shaped carrier adds its header
	// inside the 1400 B datagram; NewSession clamps too, for the server's admitted sessions). A profile without a ceiling
	// (icmp) keeps the operator's value.
	maxPayload := *mtu
	if maxPayload > 0 {
		var prof wat.Profile
		if pr, ok := pio.(wat.Profiled); ok {
			prof = pr.Profile()
		} else if pr, ok := raw.(wat.Profiled); ok {
			prof = pr.Profile()
		}
		if v, clamped := clampMaxPayload(maxPayload, prof); clamped {
			logf("-mtu %d is above the payload ceiling of carrier %q (%d B); using %d B", maxPayload, *carrier, v, v)
			maxPayload = v
		}
	}
	cfg := wat.Config{
		Server: server, Key: k, Paths: *lanes, MaxBps: *maxMB * 1e6, Slack: time.Duration(*slackMs) * time.Millisecond,
		PingEvery: time.Duration(*pingEvery) * time.Second, NoMask: !*hdrMask, NoShape: !*shape,
		LegacyMaskFlip: *legacyMaskFlip,
		Logf:           logf, Hedge: *hedge, FEC: *fecMode == "auto", FECOnLoss: fecOn, FECOffLoss: fecOff, Repair: *repair, FastRtx: *fastRtx,
		BurstCap: float64(*burstCap) * 1024, RateTune: *rateTune,
		MaxPayload: maxPayload, Bond: tm, AllowClients: allowClientPrefixes,
		ShapeData: shapeFrac, NoiseBps: noiseBpsVal, NoiseFrom: noiseFrom, NoiseTo: noiseTo,
		WinMax: uint64(*winMax) << 20,
		// no CDN can sit in a reverse pool (Kharej dials Iran's IP) or in front of raw tcp/tls: TCP paces (2.4.18)
		Direct:      allReliableDirect(bases, *reverse),
		Batch:       batchMode,
		LossCeiling: lossCeilMode,
		Governor:    governorMode,
	}
	// Scepter attach (3.5.0): the client opens the reserved management stream with the config key `pairing:`
	// (a full watp1: line as the value, `true` for the stored file, or an explicit `false` opting out —
	// round-2 F11, 2026-11-22); the server arms it whenever a pairing exists. -pair-to LINE is the
	// standalone attach action above (it stores, marks and exits). Since the D5 bootstrap (owner directive
	// 2026-11-22) the tunnel token's field 10 arms BOTH roles with no `pairing:` key at all. No credential
	// anywhere = exactly the pre-3.5 behavior: sid 0 is never opened, never accepted. The origin decides
	// the revocation surface: a file-backed credential is the only kind the F8-revoke poller watches as its
	// requirement — a config-key watp1: line is static by definition (revoking it means restarting the unit
	// without the key), and a token-derived one polls the store in override mode.
	pairPath := pairingFilePath(*cfgPath)
	pairing, pairingOrigin, perr := scepterAttach(*pairingKey, pairPath, tokPair, logf)
	if perr != nil {
		return fmt.Errorf("pairing: %v", perr) // an explicitly provided invalid watp1: value stays fatal
	}
	pairingFromFile := pairingOrigin == scepterFromFile
	cfg.Pairing = pairing
	// round-2 F13 (2026-11-22): capture the store's state right after the attach read — the poller is
	// started only further down, and a rotation in that startup gap must count as a change on its first
	// check, not be armed over. Unset when the stat fails: the poller then falls back to its own stat.
	var pairSeedMt time.Time
	var pairSeedSz int64
	pairSeeded := false
	if pairingFromFile {
		if st, serr := os.Stat(pairPath); serr == nil {
			pairSeedMt, pairSeedSz, pairSeeded = st.ModTime(), st.Size(), true
		}
	}
	// Scepter's tunnel.logs reads the process log (pairing.go logRing); installed only when paired, so the
	// default run keeps its exact today log path.
	unitLogs := opts.logRing
	if unitLogs == nil {
		unitLogs = &logRing{}
		if !opts.daemonMode && cfg.Pairing != nil {
			log.SetOutput(io.MultiWriter(os.Stderr, unitLogs))
		}
	}
	var kfCall func(string, map[string]any) (map[string]any, int, error) // kernel-forward's way to the exit server
	var tun *tunnel
	var srv *wat.Server
	var scepter *wat.ScepterState // the Scepter management state, armed below with a stored pairing (3.5.0)
	if server {
		if *nSess != 1 {
			logf("-sessions is a client option, ignored on the server")
		}
		if totalsPath != "" { // needs -config, like the other state files: <config>.pn
			keepPNFloor(ctx, strings.TrimSuffix(totalsPath, ".totals.json")+".pn", logf)
		}
		cfg.MaxSessions = *maxSess // before NewServer: its receive loop starts at once
		srv = wat.NewServer(cfg, raw)
	} else {
		pios := []wat.PacketIO{pio}
		for k := 1; k < *nSess; k++ { // -sessions: more independent carriers to the same peer(s)
			var p wat.PacketIO
			var err error
			switch c := pio.(type) {
			case *wat.TCPPoolClient: // same TLS engine and edge health, own connections; the next slots continue the edge rotation
				var pc *wat.TCPPoolClient
				if pc, err = c.Clone(k * max(*conns, 1)); err == nil {
					pools = append(pools, &pc.PoolMeter)
					p = pc
				}
			case *wat.UDPClient:
				var uc *wat.UDPClient
				udpPeer := pick(peerBy, *peer, "udp")
				if src := pick(srcIPBy, *srcIP, "udp"); src != "" {
					uc, err = wat.NewUDPClientAddr(udpPeer, &net.UDPAddr{IP: net.ParseIP(src)})
				} else {
					uc, err = wat.NewUDPClient(udpPeer)
				}
				if err == nil {
					uc.SetDNS(*udpDNS)
					uc.SetDNSEdns(*udpDNSEdns)
					uc.SetHop(*udpHop)
					p = uc
				}
			default:
				err = fmt.Errorf("-sessions > 1 is not supported on this carrier")
			}
			if err != nil {
				return fmt.Errorf("session %d: %v", k+1, err)
			}
			pios = append(pios, p)
		}
		var list []*wat.Session
		for _, p := range pios {
			s, err := wat.NewSession(cfg, p)
			if err != nil {
				return err
			}
			list = append(list, s)
		}
		tun = newTunnel(list)
		tunRef.Store(tun) // -ech ladder's DoH hook (2.9.0)
		// 4.6.3: on a client (entry server), a stale /etc/wattun/.pairing from another exit server must not hide
		// this tunnel's own token bootstrap; also pass the token-derived credential as an extra proof.
		var tokBoot *wat.PairingConfig
		if tokPair != nil && pairingOrigin == scepterFromFile {
			tokBoot, _ = wat.ParsePairingTokenField(tokPair.field10, []byte(tokPair.key))
		}
		if *scepterCall != "" { // one-shot cockpit command (3.5.0 phase B): dial, run, print, exit
			return tunnelExitError{code: runScepterCall(tun, *scepterCall, *scepterArgs, claimsPath(*cfgPath), tokBoot)}
		}
		if cfg.Pairing != nil {
			hub, scepterSock := startScepterClientCtx(ctx, tun, *cfgPath, tokBoot, logf)
			kfCall = hubCall(hub)
			if scepterSock != nil {
				defer scepterSock.Close()
			}
			// The latch's client side (owner directive 2026-11-22): `latch-port: N` on a client run means
			// "the peer's latch is at peerhost:N" — while the tunnel is down, contact it automatically
			// (proof + hello + ping, one attempt per latchRetryEvery) and keep the revived channel warm;
			// -latch-dial stays the manual one-shot. Without a peer address there is nothing to dial.
			if *latchPort > 0 && *reverse {
				logf("scepter latch: latch-port %d ignored on a reverse tunnel (the exit server's own re-dial revives it)", *latchPort)
			} else if *latchPort > 0 {
				host := latchPeerHost(pick(peerBy, *peer, bases[0]))
				if host == "" {
					logf("scepter latch: latch-port %d set but the tunnel has no peer address; automatic revival off", *latchPort)
				} else {
					startLatchReviveCtx(ctx, &latchRevive{
						alive: tun.alive, pair: cfg.Pairing, cc: cc,
						claims: func() []*wat.PairingConfig { return clientExtraProofs(claimsPath(*cfgPath), tokBoot) },
						addr:   net.JoinHostPort(host, strconv.Itoa(*latchPort)),
						logf:   logf,
						inband: func() { go hub.callRaw("scepter.ping", nil, "", io.Discard) },
					})
				}
			}
		}
		if *dnsListen != "" {
			if h, _, err := net.SplitHostPort(*dnsListen); err == nil && !loopbackHost(h) {
				logf("dns-listen %s is not a loopback address: anyone who can reach it can resolve names through the tunnel (an open resolver); bind it to 127.0.0.1 unless that is intended", *dnsListen)
			}
			dnsCloser, err := startDNSListener(*dnsListen, func() *tunnel { return tunRef.Load() }, logf)
			if err != nil {
				return fmt.Errorf("dns-listen %s: %v", *dnsListen, err)
			}
			defer dnsCloser.Close()
		}
	}
	kfOn, kfOff, err := parseKernelForward(*kernelForward)
	if err != nil {
		return err
	}
	kf := &kernFwd{server: server, logf: logf, capped: userCap}
	kfRunner := func(context.Context) { kfSweep(false) }
	stats := func() (st wat.Stats) {
		if srv != nil {
			st = srv.Stats()
			st.BytesIn, st.BytesOut = st.BytesIn+uint64(kf.up.Load()), st.BytesOut+uint64(kf.down.Load())
			return st
		}
		st = tun.stats() // what Linux carries is this tunnel's traffic too
		st.BytesIn, st.BytesOut = st.BytesIn+uint64(kf.down.Load()), st.BytesOut+uint64(kf.up.Load())
		return st
	}
	// A server counts as alive only while a client was heard recently (10 s default, scaled with -ping-every):
	// a session that is still in the table but silent (every pool conn blackholed) is not alive (3.0.1).
	aliveWin := 10 * time.Second
	if w := 3 * time.Duration(*pingEvery) * time.Second; w > aliveWin {
		aliveWin = w
	}
	alive := func() bool {
		return srv != nil && srv.Sessions() > 0 && time.Since(srv.LastRecv()) < aliveWin || tun != nil && tun.alive()
	}
	// rxAge: ms since the last authenticated packet from the peer (server: from any client), -1 if none yet.
	rxAge := func() int64 {
		var t time.Time
		if srv != nil {
			t = srv.LastRecv()
		} else {
			t = tun.lastRecv()
		}
		if t.IsZero() {
			return -1
		}
		return time.Since(t).Milliseconds()
	}
	carrierStats := func() []wat.CarrierStat {
		if srv != nil {
			return srv.CarrierStats()
		}
		return tun.list[0].CarrierStats() // bonded carriers run one session
	}
	// /stats/history's ring (P4) also feeds Scepter's `history` command (3.5.0); only sample every 5 s when a
	// loopback metrics endpoint or an armed Scepter server management channel can read it.
	localScepterNow := &scepterNow
	localLatchNow := &latchNow
	if opts.daemonMode {
		localScepterNow = &atomic.Pointer[wat.ScepterState]{}
		localLatchNow = &atomic.Pointer[latchMonitor]{}
	}
	reg := newRegistry()
	reg.logf, reg.debug = logf, *debug
	if !opts.daemonMode {
		portReg = reg
	}
	hist := newStatsHistory()
	if *metrics != "" || (server && cfg.Pairing != nil) {
		go func() {
			tk := time.NewTicker(5 * time.Second)
			defer tk.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-tk.C:
					st := stats()
					s := historySample{T: time.Now().Unix(), RateBps: st.RateBps,
						SrttMs: float64(st.SRTT) / 1e6, Streams: st.Streams, Alive: alive(),
						BytesIn: uint64(st.BytesIn), BytesOut: uint64(st.BytesOut), PktsOut: uint64(st.PktsOut), Retrans: uint64(st.Retrans)}
					if st.LossPct > 0 { // 0 = not measured yet (cc's last judged interval); omit the key then
						lp := st.LossPct
						s.LossPct = &lp
					}
					hist.add(s)
				}
			}
		}()
	}
	localSide := "c"
	if server {
		localSide = "s"
	}
	if quotaPath != "" { // F8: -state-dir/-state-save only move and time these files; their names stay <config>.*
		reg.loadQuota(quotaPath)
		reg.loadTotals(totalsPath, func() (uint64, uint64) { st := stats(); return st.BytesIn, st.BytesOut })
	}
	if fileCfg != nil {
		reg.applyLimits(fileCfg.Limits)
		reg.rollPeriods(time.Now())
	}
	go reg.runCtx(ctx, stateEvery)
	logf("wattun %s up (ident base %d, lanes %d, max %.0f MB/s; host: %d CPU, %d MB RAM, %s tier, conns %d, sessions %d)",
		*mode, wat.IdentBase(k), *lanes, *maxMB, hp.NumCPU, hp.TotalRAMMB, hp.Tier, *conns, *nSess)
	if tun != nil && len(tun.list) > 1 {
		logf("%d sessions (new streams go to the least loaded live one)", len(tun.list))
	}
	if len(names) > 1 {
		logf("bonded carriers: %s", strings.Join(names, " + "))
	}

	if *metrics != "" {
		// listen + publish the port SYNCHRONOUSLY, before the session pump can admit anything: isMetricsPort
		// guards "never forward to the metrics server", and an async store left a millisecond-scale startup
		// window where a tunneled stream could dial straight into /stats or pprof (2026-11-20 review, S1)
		var mln net.Listener
		mln, err := net.Listen("tcp", *metrics)
		if err != nil {
			logf("metrics %s: %v", *metrics, err)
		} else if ta, ok := mln.Addr().(*net.TCPAddr); ok && ta.Port > 0 {
			mp := ta.Port
			registerMetricsPort(mp)
			defer unregisterMetricsPort(mp)
		}
		if mln != nil {
			mux := http.NewServeMux()
			mSrv := &http.Server{Handler: mux}
			defer mSrv.Close()
			defer mln.Close()
			go func() {
				if err := mSrv.Serve(mln); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
					logf("metrics server: %v", err)
				}
			}()
			if *enablePprof {
				mux.HandleFunc("/debug/pprof/", guard(pprof.Index))
				mux.HandleFunc("/debug/pprof/profile", guard(pprof.Profile))
			}
			// /stats/history (P4, 2026-11-21): 5 s samples of the same totals /stats computes, 60-entry ring
			mux.HandleFunc("/stats/history", guard(hist.serveHTTP))
			// /scepter (3.5.0): the doctor's ONLY view of the management plane (plan D2/A.3) — pairing UUID,
			// caps, latch state, last commands. Loopback like /stats (guard) and never forwarded to (isMetricsPort),
			// and deliberately NOT part of /stats so no dashboard or listing picks it up.
			mux.HandleFunc("/scepter", guard(scepterServeHTTPFor(localScepterNow, localLatchNow)))
			mux.HandleFunc("/ports", guard(func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(reg.snapshot(localSide))
			}))
			mux.HandleFunc("/quota/reset", func(w http.ResponseWriter, r *http.Request) {
				if crossSiteRequest(r) {
					http.Error(w, "cross-site request refused", http.StatusForbidden)
					return
				}
				quotaResetHandlerFor(reg)(w, r) // keeps its own loopback + POST checks
			})
			mux.HandleFunc("/carrier/toggle", func(w http.ResponseWriter, r *http.Request) {
				if crossSiteRequest(r) {
					http.Error(w, "cross-site request refused", http.StatusForbidden)
					return
				}
				if r.Method != http.MethodPost { // it changes state: a GET (a link, a prefetch) must not
					w.Header().Set("Allow", http.MethodPost)
					http.Error(w, "POST only", http.StatusMethodNotAllowed)
					return
				}
				pStr := r.URL.Query().Get("path")
				cName := r.URL.Query().Get("carrier")
				idx := -1
				if pStr != "" {
					if n, err := strconv.Atoi(pStr); err == nil {
						idx = n
					}
				} else if cName != "" {
					for i, n := range names {
						if n == cName {
							idx = i
							break
						}
					}
				}
				if idx < 0 || idx >= len(names) {
					http.Error(w, "invalid path or carrier", http.StatusBadRequest)
					return
				}
				muted := false
				if pm, ok := pio.(wat.PathMuter); ok {
					muted = pm.ToggleMute(idx)
				} else if srv != nil {
					muted = srv.ToggleMute(idx)
				} else {
					http.Error(w, "carrier muting not supported on this tunnel", http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"path":%d,"carrier":%q,"muted":%t}`+"\n", idx, names[idx], muted)
			})
			if tun != nil {
				speedH := speedTestHandler(tun)
				mux.HandleFunc("/speedtest", func(w http.ResponseWriter, r *http.Request) {
					if crossSiteRequest(r) {
						http.Error(w, "cross-site request refused", http.StatusForbidden)
						return
					}
					speedH(w, r)
				})
			}
			mux.HandleFunc("/stats", guard(func(w http.ResponseWriter, r *http.Request) {
				st := stats()
				inTot, outTot := reg.sessionTotals(st.BytesIn, st.BytesOut)
				var (
					pool      wat.PoolStat
					tcpCC     string
					poolConns any
				)
				if len(pools) > 0 {
					pool = wat.PoolStats(pools...)
					tcpCC = cc.InUse()
					poolConns = pool.Conns
				}
				out := map[string]any{
					"bytes_in_total": inTot, "bytes_out_total": outTot,
					"pkts_out": st.PktsOut, "pkts_in": st.PktsIn, "bytes_out": st.BytesOut, "bytes_in": st.BytesIn,
					"fec_sent": st.FecSent, "fec_recovered": st.FecRecovered, "fec_state": st.FecState, "repair_sent": st.RepairSent, "repair_recovered": st.RepairRecovered, "shape_data_bytes": st.PadBytes, "noise_sent": st.NoiseSent, "noise_bytes": st.NoiseBytes, "retrans": st.Retrans, "send_errors": st.Dropped, "ack_late": st.AckLate, "dup_recv": st.RxDup, "rx_too_old": st.RxTooOld, "rate_bps": st.RateBps,
					"ceiling_bps": st.CeilingBps, "loss_pct": st.LossPct,
					"srtt_ms": float64(st.SRTT) / 1e6, "min_rtt_ms": float64(st.MinRTT) / 1e6,
					"streams": st.Streams, "inflight": st.Inflight, "alive": alive(), "last_rx_age_ms": rxAge(), "version": wat.Version, "draining": srv != nil && srv.Draining(),
					"sessions": func() int {
						if srv != nil {
							return srv.Sessions()
						}
						return len(tun.list)
					}(),
					"dgram_sent": st.DgramSent, "dgram_recv": st.DgramRecv, "dgram_dropped_queue": st.DgramDropQueue,
					"dgram_dropped_size": st.DgramDropSize, "dgram_dropped_rx": st.DgramDropRx, "dgram_fragmented": st.DgramFragmented, "dgram_reassembled": st.DgramReassembled, "dgram_flows": reg.udpFlows(),
					"dgram_rejected": reg.udpRejected.Load(), "dgram_flow_cap_drops": reg.udpCapDrops.Load(), "pool_slow_closed": pool.Slow, "pool_conn_deaths": pool.Deaths, "pool_drops": pool.Drops, "tcp_cc": tcpCC, "pool_conns": poolConns,
					"conn_limit_drops": lim.drops.Load(), "conns_active": lim.active.Load(),
					"filter_profile": filterProfile.Load(), "raw_send_fails": rawSendFails.Load(),
				}
				// Flat aliases for the aggregates: encoding/json sorts the nested carriers/session_list before
				// these keys, and the manager's grep|head -1 parser would otherwise read a nested value (M6).
				for k, v := range statsAliases(st) {
					out[k] = v
				}
				out["cc"] = struct {
					Ticks       uint64  `json:"ticks"`
					TokLimited  uint64  `json:"tok_limited"`
					CwndLimited uint64  `json:"cwnd_limited"`
					AppLimited  uint64  `json:"app_limited"`
					LossCuts    uint64  `json:"loss_cuts"`
					DelayCuts   uint64  `json:"delay_cuts"`
					DeepTrips   uint64  `json:"deep_trips"`
					PoolFull    uint64  `json:"pool_full"`
					Lost        uint64  `json:"lost"`
					Spurious    uint64  `json:"spurious"`
					FloorBps    float64 `json:"floor_bps"`
					Cwnd        int     `json:"cwnd"`
					LossTimeMs  int64   `json:"loss_time_ms"`
					PTOMs       int64   `json:"pto_ms"`
					LossTimerX  float64 `json:"loss_timer_x"`
					WinBlocked  int     `json:"win_blocked"`
				}{
					Ticks: st.CC.Ticks, TokLimited: st.CC.TokLimited, CwndLimited: st.CC.CwndLimited,
					AppLimited: st.CC.AppLimited, LossCuts: st.CC.LossCuts, DelayCuts: st.CC.DelayCuts,
					DeepTrips: st.CC.DeepTrips, PoolFull: st.CC.PoolFull, Lost: st.CC.Lost, Spurious: st.CC.Spurious,
					FloorBps: st.FloorBps, Cwnd: st.Cwnd, LossTimeMs: st.LossTime.Milliseconds(),
					PTOMs: st.PTO.Milliseconds(), LossTimerX: st.RelLossMul, WinBlocked: st.WinBlocked,
				}
				out["ports"] = reg.snapshot(localSide)
				if ks := kf.stats(); kfOn && !server || ks.State == "on" {
					out["kernel_forward"] = ks
				}
				var edges []wat.EdgeStat
				for _, p := range tlsPools { // dialing pools: per-address health, and the client-side TLS state
					edges = append(edges, p.Edges()...)
					if _, ok := out["tls_mode"]; ok {
						continue
					}
					if fp, mode, ech, ok := p.TLSInfo(); ok {
						out["tls_fp"], out["tls_mode"], out["ech"] = fp, mode, ech
					}
				}
				if len(edges) > 0 {
					out["edges"] = edges
				}
				if len(names) > 1 {
					out["carriers"] = carrierStats()
				}
				if srv != nil {
					out["clients"] = clientsJSON(srv.Clients())
				} else {
					out["sessions_up"] = tun.up()
					if len(tun.list) > 1 {
						out["session_list"] = tun.sessionList()
					}
				}
				if r.URL.Query().Get("flat") == "1" { // 3.3.6: key=value lines of the top-level scalars, for the manager
					w.Header().Set("Content-Type", "text/plain")
					writeFlatStats(w, out)
					return
				}
				json.NewEncoder(w).Encode(out)
			}))
		}
	}
	go func() {
		var last, prev wat.Stats // last: at the last printed line (its deltas); prev: at the previous tick
		var lw linkWatch
		var scvTicks int
		var lastGCCycles uint64
		tk := time.NewTicker(10 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
			}
			st := stats()
			if !server {
				if note := lw.tick(10*time.Second, st.PktsIn, st.PktsOut-prev.PktsOut, alive()); note != "" {
					logf("%s", note)
				}
			}
			var nSess int
			if srv != nil {
				nSess = srv.Sessions()
			} else {
				nSess = len(tun.list)
			}
			// M7 (3.3.0): noise filler is never acked and must not keep the quiet-idle stats line alive forever.
			quiet := quietStats(st, prev, nSess)
			recentBytes := (st.BytesIn - prev.BytesIn) + (st.BytesOut - prev.BytesOut)
			prev = st
			if !opts.daemonMode {
				scvTicks++
				if scvTicks >= 6 { // every 60 s: return idle/post-burst heap spans to the OS (4.6.7)
					scvTicks = 0
					if recentBytes < 40<<20 { // skip while sustaining >= 4 MB/s bulk traffic
						lastGCCycles = maybeScavengeMem(quiet, lastGCCycles)
					}
				}
			}
			if quiet {
				continue
			}
			logf("stats: streams=%d rate=%.1fMB/s srtt=%v min=%v out=%d in=%d retrans=%d errs=%d ceiling=%.1fMB/s loss=%.1f%%", st.Streams, st.RateBps/1e6,
				st.SRTT.Round(time.Millisecond), st.MinRTT.Round(time.Millisecond), st.PktsOut-last.PktsOut, st.PktsIn-last.PktsIn, st.Retrans-last.Retrans, st.Dropped-last.Dropped, st.CeilingBps/1e6, st.LossPct)
			last = st
		}
	}()

	if server {
		al := newAllow(ctx, *allowList, *allowFile, logf)
		if fileCfg != nil && fileCfg.PortsSet { // the config's ports replace -allow-file / -allow-ports
			al.setConfigPorts(fileCfg.tcpPorts(), fileCfg.udpPorts())
		}
		// M4: a flag-run server with no explicit allowlist source forwards every 127.0.0.1 port. Warn once and
		// keep the documented default (the operator opts in with -allow-ports or a `ports:` list).
		if (fileCfg == nil || !fileCfg.PortsSet) && *allowList == "" && *allowFile == "" && *allowLo <= 1 && *allowHi >= 65535 {
			logf("warning: server allows every target port 1-65535; set -allow-ports (or ports: in the config) to limit which localhost services a client can reach")
		}
		if *cfgPath != "" {
			w := &cfgWatcher{path: *cfgPath, known: known, logf: logf, skip: func(k string) bool { return explicit[k] }, interval: 3 * time.Second,
				onPorts: func(c *fileConfig) []error {
					if !c.PortsSet { // ports: removed: fall back to -allow-ports/-allow-file, not an empty list
						al.reset(*allowList)
						return nil
					}
					al.setConfigPorts(c.tcpPorts(), c.udpPorts())
					return nil
				},
				onLimits: func(c *fileConfig) { reg.applyLimits(c.Limits) },
				onMaxMB: func(mb float64) {
					kf.setCapped(mb > 0)
					if mb <= 0 {
						mb = defaultMaxMB
					}
					srv.SetMaxBps(mb * 1e6)
					logf("config: max-mbps updated to %.2f MB/s (hot-reloaded)", mb)
				}}
			w.start(fileCfg)
			go w.runCtx(ctx)
		}
		// Scepter server side (3.5.0): arm the management state for the attached pairing (stored .pairing
		// file, config-key watp1: line, or token-derived — scepterAttach). The unit source exposes
		// this process's own unit (the systemd template runs one wattun per tunnel); the journal lives next to
		// the pairing file. With no pairing this stays nil and sid 0 streams are reset — today's behavior.
		if cfg.Pairing != nil {
			unitName := "server"
			if *cfgPath != "" {
				unitName = strings.TrimSuffix(filepath.Base(*cfgPath), ".yml")
			}
			src := &unitSource{name: unitName, carrier: *carrier, metrics: *metrics, dir: filepath.Dir(*cfgPath),
				statsf: stats, alivef: alive, hist: hist, logs: unitLogs}
			if srv != nil {
				src.clientsf = func() []clientJSON { return clientsJSON(srv.Clients()) }
			}
			jp := filepath.Join(filepath.Dir(pairPath), ".pairing.journal")
			var serr error
			if scepter, serr = wat.NewScepterState(cfg.Pairing, src, jp); serr != nil {
				return fmt.Errorf("scepter: %v", serr)
			}
			defer scepter.Close()
			if *cfgPath != "" {
				tunLabel := sysutil.TunnelOfConfig(*cfgPath)
				scepter.SetHostInfo(func() map[string]any { return buildScepterHostInfo(tunLabel) })
			}
			logf("scepter: management channel armed (pairing %s, capability %s, journal %s)", cfg.Pairing.UUIDString(), wat.CapName(cfg.Pairing.Caps), jp)
			// The write side (3.5.0 phase B): real ops over this config dir and systemd. self is this unit's
			// name; the ops refuse to edit it — the cockpit channel rides this very unit. known is the same
			// config-key closure the cfgWatcher uses, so a remote create accepts exactly the keys this binary
			// parses (and the standalone action flags stay out of created tunnels).
			ops := newFileScepterOps(filepath.Dir(pairPath), unitName, known, logf)
			ops.denyExtra, ops.latch = *scepterDenyPorts, localLatchNow
			scepter.SetOps(ops)
			if !kfOff {
				kf.reg, kf.clientIP = reg, srv.ClientIP
				kf.allowed = func(port int) string {
					if port == speedTestPort || isMetricsPort(port) || port == dnsRelayPort && al.relayFor(port, *allowLo, *allowHi) || !al.ok(port, *allowLo, *allowHi) {
						return "the exit server does not allow port " + strconv.Itoa(port)
					}
					return ""
				}
				kfRunner = kf.runExit
				scepter.SetKernelForward(kf.handle)
			} else {
				scepter.SetKernelForward(func(uint64, map[string]any) (map[string]any, int) {
					return map[string]any{"why": "kernel-forward is turned off there"}, wat.CodeDenied
				})
			}
			localScepterNow.Store(scepter) // the /scepter handler reads this (it registered before arming)
			// The scepter latch (3.5.0, phase A item 4): opt-in with -latch-port next to the attached pairing.
			var mon *latchMonitor
			if *latchPort > 0 && *reverse {
				// Handoff 4 R6: a reverse Kharej re-dials Iran forever, which already is the revival path; a
				// latch listener here only adds an open port
				logf("scepter latch: latch-port %d ignored on a reverse tunnel (the exit server's own re-dial revives it)", *latchPort)
			} else if *latchPort > 0 {
				mon = startLatchCtx(ctx, &latchMonitor{pair: cfg.Pairing, scepter: scepter, alive: alive, port: *latchPort,
					lo: *allowLo, hi: *allowHi, al: al, reg: reg, dnsUp: localDNSUpstream, cc: cc, base: cfg, logf: logf}, localLatchNow)
				logf("scepter latch: watching port %d (arms %s after every unit of the pairing goes inactive)", *latchPort, latchArmAfter)
			}
			// F8-revoke (2026-11-22): watch the stored pairing — file gone/unparsable disarms, a changed file
			// reloads. File-backed credentials watch it as their requirement (see the attach switch); a
			// config-key watp1: pairing is static by definition, and revoking it means restarting the unit
			// without the key. A token-derived credential polls the store in override mode: the file is not
			// required (the token armed the channel), but one that appears IS the rotate/revoke store. The
			// latch follows the credential: revoke stands it down permanently, a rotation re-arms from the
			// new key.
			if pairingFromFile {
				startPairingPollerCtx(ctx, &pairingPoller{path: pairPath, scepter: scepter, latch: mon, logf: logf,
					interval: pairingPollInterval, seedMt: pairSeedMt, seedSz: pairSeedSz, seeded: pairSeeded})
			} else if pairingOrigin == scepterFromToken {
				// Handoff 4 R2: the token bootstrap is claimable — the first Iran that proves it gets a fresh
				// credential, stored as .pairing; from then on the token alone opens nothing.
				claim := func(p *wat.PairingConfig) error { return storePairingClaim(pairPath, p) }
				scepter.SetClaimer(claim)
				startPairingPollerCtx(ctx, &pairingPoller{path: pairPath, scepter: scepter, latch: mon, logf: logf,
					interval: pairingPollInterval, derived: pairing, reclaim: func() { scepter.SetClaimer(claim) }})
			}
		}
		go func() {
			for {
				select {
				case <-ctx.Done(): // Close never closes New
					return
				case s := <-srv.New:
					go serveLatch(s, *allowLo, *allowHi, al, scepter, nil, nil, reg, localDNSUpstream)
					go serveDgramsReg(s, *allowLo, *allowHi, al, *udpIdle, reg)
				}
			}
		}()
		usr := make(chan os.Signal, 1)
		if !opts.daemonMode && drainSignal != nil {
			signal.Notify(usr, drainSignal)
			go func() { // SIGUSR1: stop taking new client sessions, exit once the current ones are gone (handover)
				select {
				case <-ctx.Done():
					signal.Stop(usr)
					return
				case <-usr:
				}
				signal.Stop(usr)
				srv.Drain()
				logf("draining: no new sessions; %d active", srv.Sessions())
				tk := time.NewTicker(2 * time.Second)
				defer tk.Stop()
				for range tk.C {
					if srv.Sessions() == 0 {
						logf("drained, exiting")
						kf.close()
						reg.save() // the handover exit skips the signal path's save (audit 2026-10-21)
						os.Exit(0)
					}
				}
			}()
		}
	} else {
		cfgPorts := fileCfg != nil && fileCfg.PortsSet
		bindHost := strings.Trim(strings.TrimSpace(*bind), "[]")
		if *maps != "" || !cfgPorts && *udpMaps == "" && *dnsListen == "" { // without -map and without ports: keep the old "bad -map entry" failure
			for _, m := range strings.Split(*maps, ",") {
				bindAddr := bindHost
				if at := strings.Index(m, "@"); at >= 0 { // 18999:18999@127.0.0.1 keeps a port private
					bindAddr = strings.Trim(strings.TrimSpace(m[at+1:]), "[]")
					m = m[:at]
				}
				f := strings.Split(strings.TrimSpace(m), ":")
				if len(f) != 2 {
					return fmt.Errorf("bad -map entry %q", m)
				}
				lp, e1 := strconv.Atoi(f[0])
				sp, e2 := strconv.Atoi(f[1])
				if e1 != nil || e2 != nil || lp < 1 || lp > 65535 || sp < 1 || sp > 65535 {
					// range too: uint16(target) would silently wrap 70000->4464 and route 0 to the speed test
					return fmt.Errorf("bad -map entry %q", m)
				}
				pub := lp + *offset
				if pub < 1 || pub > 65535 {
					return fmt.Errorf("bad -map entry %q with -port-offset %d: listen port %d out of 1..65535", m, *offset, pub)
				}
				addr := net.JoinHostPort(bindAddr, strconv.Itoa(pub))
				ln, err := listenFwdTCP(addr)
				if err != nil {
					return fmt.Errorf("listen %s: %v", addr, err)
				}
				defer ln.Close()
				logf("forwarding %s -> server :%d", addr, sp)
				ps := reg.get("c", pub)
				go acceptLoopWith(ln, lim, logf, func(c net.Conn) { forward(tun, c, sp, ps) })
			}
		}
		dc := newDgramClientReg(tun, *udpIdle, reg)
		for _, m := range strings.Split(*udpMaps, ",") {
			if strings.TrimSpace(m) == "" {
				continue
			}
			addr, target, err := parseUDPMap(strings.TrimSpace(m), bindHost, *offset)
			if err != nil {
				return err
			}
			ul, err := dc.listen(addr, target)
			if err != nil {
				return fmt.Errorf("listen udp %s: %v", addr, err)
			}
			defer ul.Close()
			logf("forwarding udp %s -> server :%d", addr, target)
		}
		if *cfgPath != "" { // config ports: public port N -> server port N, added and removed live
			uls := newUDPListeners(func(p, t int) (*udpListener, error) {
				pub := p + *offset
				if pub < 1 || pub > 65535 {
					return nil, fmt.Errorf("udp port %d with -port-offset %d out of 1..65535", p, *offset)
				}
				addr := net.JoinHostPort(bindHost, strconv.Itoa(pub))
				l, err := dc.listen(addr, t)
				if err == nil {
					logf("forwarding udp %s -> server :%d", addr, t)
				}
				return l, err
			})
			ls := newListeners(func(p, t int) (net.Listener, error) {
				pub := p + *offset
				if pub < 1 || pub > 65535 {
					return nil, fmt.Errorf("port %d with -port-offset %d out of 1..65535", p, *offset)
				}
				addr := net.JoinHostPort(bindHost, strconv.Itoa(pub))
				ln, err := listenFwdTCP(addr)
				if err == nil {
					logf("forwarding %s -> server :%d", addr, t)
					ps := reg.get("c", pub)
					go acceptLoopWith(ln, lim, logf, func(c net.Conn) { forward(tun, c, t, ps) })
				}
				return ln, err
			})
			ls.logf, uls.logf = logf, logf
			defer ls.Close()
			defer uls.Close()
			if cfgPorts {
				kf.setPorts(fileCfg.tcpMaps(), *offset)
				if errs := ls.apply(fileCfg.tcpMaps()); len(errs) > 0 {
					return errs[0]
				}
				if errs := uls.apply(fileCfg.udpMaps()); len(errs) > 0 {
					return errs[0]
				}
			}
			w := &cfgWatcher{path: *cfgPath, known: known, logf: logf, skip: func(k string) bool { return explicit[k] }, interval: 3 * time.Second,
				onLimits: func(c *fileConfig) { reg.applyLimits(c.Limits) },
				onMaxMB: func(mb float64) {
					kf.setCapped(mb > 0)
					if mb <= 0 {
						mb = defaultMaxMB
					}
					tun.setMaxBps(mb * 1e6)
					logf("config: max-mbps updated to %.2f MB/s (hot-reloaded)", mb)
				},
				onPorts: func(c *fileConfig) []error {
					var errs []error
					kf.setPorts(c.tcpMaps(), *offset)
					for _, e := range append(ls.apply(c.tcpMaps()), uls.apply(c.udpMaps())...) {
						errs = append(errs, e)
						logf("%v", e)
					}
					return errs
				}}
			w.start(fileCfg)
			go w.runCtx(ctx)
		}
	}
	if !server && kfOn {
		host := pick(peerBy, *peer, bases[0])
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		kf.reg, kf.call, kf.alive, kf.peer, kf.srcIP, kf.bind, kf.psk = reg, kfCall, tun.alive, host, pick(srcIPBy, *srcIP, bases[0]), strings.Trim(strings.TrimSpace(*bind), "[]"), k
		switch {
		case *reverse:
			kf.never = "it works on direct tunnels only, this one is reverse"
		case kfCall == nil:
			kf.never = "the tunnel is not paired with its exit server"
		}
		kfRunner = kf.runEntry
	}
	kfDone := make(chan struct{})
	go func() {
		defer close(kfDone)
		kfRunner(ctx)
	}()
	if opts.onReady != nil {
		opts.onReady(tunnelMeta{Carrier: *carrier, Mode: *mode, MetricsAddr: *metrics})
	}
	<-ctx.Done()
	select { // it takes its device and rules away, and counts the last bytes
	case <-kfDone:
	case <-time.After(10 * time.Second):
		logf("kernel-forward: the cleanup takes too long, the next start finishes it")
	}
	reg.save()
	if srv != nil {
		srv.Close()
	} else if tun != nil {
		tun.Close()
	}
	return nil
}

// acceptLoop runs handle for every connection until the listener is closed. Public listeners are capped so one
// source cannot take every stream slot; a refused connection is closed right away.
func acceptLoop(ln net.Listener, handle func(net.Conn)) {
	acceptLoopWith(ln, publicConns, log.Printf, handle)
}

func acceptLoopWith(ln net.Listener, lim *connLimiter, logf func(string, ...any), handle func(net.Conn)) {
	if lim == nil {
		lim = publicConns
	}
	if logf == nil {
		logf = log.Printf
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			logf("accept: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		ip := remoteIP(c.RemoteAddr())
		if !lim.acquire(ip) {
			if lim.drops.Add(1)%100 == 1 { // say why, without one line per refused connection
				logf("refusing connections: cap reached (%s); total %d, per source IP %d; raise with max-conns (config) or -max-conns",
					lim.why(ip), lim.max, lim.maxPer)
			}
			c.Close()
			continue
		}
		lim.active.Add(1)
		go func() {
			defer func() {
				lim.release(ip)
				lim.active.Add(-1)
			}()
			handle(c)
		}()
	}
}

// forward opens a stream to server port target on the least loaded live session and bridges c to it.
func forward(tun *tunnel, c net.Conn, target int, ps *portStat) {
	if !ps.track(c) { // quota used up
		c.Close()
		return
	}
	defer ps.untrack(c)
	sess := tun.pick()
	if !sess.Alive() { // tunnel is down (pick prefers a live session): fail fast so the client retries elsewhere
		ps.errs.Add(1)
		c.Close()
		return
	}
	st, err := sess.OpenStream()
	if err != nil {
		ps.errs.Add(1)
		c.Close()
		return
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(target))
	st.SetGroup(uint32(target)) // fair queuing: one port's heavy streams share the link with the others
	if _, err := st.Write(hdr[:]); err != nil {
		ps.errs.Add(1)
		st.Reset()
		c.Close()
		return
	}
	ps.dbg("client conn %s -> stream opened", c.RemoteAddr())
	bridge(c, st, fmt.Sprintf("client %s", c.RemoteAddr()), ps, false)
}

// listeners is the live set of public client ports opened from the config's ports list. Closing a listener stops
// new connections only; connections already bridged keep running.
type listeners struct {
	mu     sync.Mutex
	active map[portMap]net.Listener
	open   func(listen, target int) (net.Listener, error)
	logf   func(string, ...any)
}

func newListeners(open func(listen, target int) (net.Listener, error)) *listeners {
	return &listeners{active: map[portMap]net.Listener{}, open: open, logf: log.Printf}
}

// apply makes the open listeners equal to want; a changed target for the same listen port is a close + reopen.
// Failures are returned and retried by the next apply.
func (l *listeners) apply(want []portMap) []error {
	l.mu.Lock()
	defer l.mu.Unlock()
	set := map[portMap]bool{}
	for _, m := range want {
		set[m] = true
	}
	for m, ln := range l.active { // close first so a re-targeted listen port can be rebound
		if !set[m] {
			ln.Close()
			delete(l.active, m)
			l.logf("stopped listening on port %d (-> %d)", m.Listen, m.Target)
		}
	}
	var errs []error
	for _, m := range want {
		if l.active[m] == nil {
			ln, err := l.open(m.Listen, m.Target)
			if err != nil {
				errs = append(errs, fmt.Errorf("listen port %d: %v", m.Listen, err))
				continue
			}
			l.active[m] = ln
		}
	}
	return errs
}

// Close shuts down every open listener in this set.
func (l *listeners) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for m, ln := range l.active {
		ln.Close()
		delete(l.active, m)
	}
}

// has reports whether listen port p is open.
func (l *listeners) has(p int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for m := range l.active {
		if m.Listen == p {
			return true
		}
	}
	return false
}

// target returns the target of the open listener on listen port p (0 if none).
func (l *listeners) target(p int) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	for m := range l.active {
		if m.Listen == p {
			return m.Target
		}
	}
	return 0
}

// metricsPort is the port of the local metrics server (0 when off) for standalone mode and legacy tests;
// activeMetricsPorts tracks every metrics port across all supervised tunnels in daemon mode.
var (
	metricsPort        atomic.Int32
	metricsPortsMu     sync.Mutex
	activeMetricsPorts = map[int]int{}
)

func registerMetricsPort(p int) {
	if p <= 0 {
		return
	}
	metricsPortsMu.Lock()
	activeMetricsPorts[p]++
	metricsPortsMu.Unlock()
	metricsPort.Store(int32(p))
}

func unregisterMetricsPort(p int) {
	if p <= 0 {
		return
	}
	metricsPortsMu.Lock()
	if activeMetricsPorts[p] <= 1 {
		delete(activeMetricsPorts, p)
	} else {
		activeMetricsPorts[p]--
	}
	metricsPortsMu.Unlock()
}

func addActiveMetricsPorts(out map[int]string) {
	metricsPortsMu.Lock()
	for p := range activeMetricsPorts {
		out[p] = "active tunnel metrics"
	}
	metricsPortsMu.Unlock()
	if m := int(metricsPort.Load()); m > 0 {
		if _, ok := out[m]; !ok {
			out[m] = "this unit's metrics"
		}
	}
}

func isMetricsPort(port int) bool {
	metricsPortsMu.Lock()
	n := activeMetricsPorts[port]
	metricsPortsMu.Unlock()
	if n > 0 {
		return true
	}
	m := int(metricsPort.Load())
	return m != 0 && port == m
}

// loopbackMetricsAddr returns addr unchanged when its host is a loopback IP or "localhost"; otherwise (empty,
// 0.0.0.0, ::, a LAN address, a name) it returns 127.0.0.1:<port> and changed=true.
func loopbackMetricsAddr(addr string) (string, bool) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		if p := strings.TrimPrefix(addr, ":"); p != "" && !strings.Contains(p, ":") {
			return "127.0.0.1:" + p, true
		}
		return addr, false // unparseable: let ListenAndServe report it
	}
	if loopbackHost(host) {
		return addr, false
	}
	return net.JoinHostPort("127.0.0.1", port), true
}

// loopbackHost reports whether host (no port, no brackets) is "localhost" or a loopback IP.
func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// guard refuses a cross-site browser request before h runs; the metrics server is loopback-bound, but a page
// can still issue a plain GET at 127.0.0.1:port with no preflight.
func guard(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if crossSiteRequest(r) {
			http.Error(w, "cross-site request refused", http.StatusForbidden)
			return
		}
		h(w, r)
	}
}

// statsAliases returns the flat aggregate aliases the manager greps out of /stats (see the merge in the handler).
func statsAliases(st wat.Stats) map[string]any {
	return map[string]any{"rtt_ms": float64(st.SRTT) / 1e6, "streams_total": st.Streams}
}

// tunnelCount is the number of *.yml configs next to cfg (each one is a wattun process on this host), at least 1.
func tunnelCount(cfg string) int {
	if cfg == "" {
		return 1
	}
	m, _ := filepath.Glob(filepath.Join(filepath.Dir(cfg), "*.yml"))
	return max(len(m), 1)
}

// memDefaults is the default GC memory limit (RAM/3) and stream-buffer budget (RAM/8), both in bytes, split over n
// tunnels on one host (3.3.6). The floors (256 MB, 64 MB) never exceed the undivided value, so n=1 is unchanged.
func memDefaults(ramMB, n int) (limit, budget int64) {
	ram := int64(ramMB) << 20
	n64 := int64(max(n, 1))
	limit = max(ram/3/n64, min(ram/3, 256<<20))
	budget = max(ram/8/n64, 64<<20)
	return
}

// maybeScavengeMem reads lock-free Go runtime metrics and calls FreeOSMemory when unreleased idle spans or
// post-burst sync.Pool caches linger while no GC has run in the past minute (4.6.7).
func maybeScavengeMem(quiet bool, lastCycles uint64) uint64 {
	samples := [3]rmetrics.Sample{
		{Name: "/memory/classes/heap/free:bytes"},
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/gc/cycles/total:gc-cycles"},
	}
	rmetrics.Read(samples[:])
	freeB := samples[0].Value.Uint64()
	objB := samples[1].Value.Uint64()
	cycles := samples[2].Value.Uint64()
	staleBurst := cycles == lastCycles && objB > 16<<20
	if (freeB > 12<<20 && freeB > objB) || staleBurst || (quiet && (freeB > 4<<20 || (cycles == lastCycles && objB > 8<<20))) {
		rdebug.FreeOSMemory()
		rmetrics.Read(samples[2:3])
		return samples[2].Value.Uint64()
	}
	return cycles
}

// writeFlatStats writes /stats?flat=1: one key=value line per top-level scalar of out, keys sorted; nested maps and
// lists are skipped. Values are in their JSON form, strings unquoted with newlines replaced by spaces.
func writeFlatStats(w io.Writer, out map[string]any) {
	keys := make([]string, 0, len(out))
	for k := range out {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b, err := json.Marshal(out[k])
		if err != nil || len(b) == 0 || b[0] == '{' || b[0] == '[' || string(b) == "null" {
			continue
		}
		v := string(b)
		if b[0] == '"' {
			var s string
			if json.Unmarshal(b, &s) != nil {
				continue
			}
			v = strings.NewReplacer("\n", " ", "\r", " ").Replace(s)
		}
		fmt.Fprintf(w, "%s=%s\n", k, v)
	}
}

// crossSiteRequest reports whether r was started by a web page on another origin. The metrics server is
// loopback-bound, but a browser page can still issue a plain GET at 127.0.0.1:port with no preflight.
// Browsers send Sec-Fetch-Site (and an Origin header for CORS-relevant requests); curl/the manager send
// neither, so absent headers stay allowed. A Host that is not localhost or a loopback IP is refused too: a
// DNS-rebinding page is same-origin with its own name, which then resolves to 127.0.0.1.
func crossSiteRequest(r *http.Request) bool {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	// 0.0.0.0/:: too: curl to a hand-edited "metrics: 0.0.0.0:N" (served on loopback) sends that Host, and a
	// rebinding page always arrives with a name
	if ip := net.ParseIP(host); !loopbackHost(host) && (ip == nil || !ip.IsUnspecified()) {
		return true
	}
	if s := r.Header.Get("Sec-Fetch-Site"); s != "" && s != "same-origin" && s != "none" {
		return true
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil {
		return true // an unparseable Origin cannot be proven to be this host
	}
	return !loopbackHost(u.Hostname())
}

// fwdListenCfg sets a ~70 s TCP keepalive once on each public listening socket so accepted child sockets
// inherit it automatically in the kernel (0 setsockopt syscalls per accepted connection instead of 9, 4.6.7).
var fwdListenCfg = net.ListenConfig{
	KeepAliveConfig: net.KeepAliveConfig{
		Enable:   true,
		Idle:     30 * time.Second,
		Interval: 10 * time.Second,
		Count:    4,
	},
}

func listenFwdTCP(addr string) (net.Listener, error) {
	return fwdListenCfg.Listen(context.Background(), "tcp", addr)
}

// dialLocal connects to the local service on port: 127.0.0.1, and [::1] once when that is refused, for a service
// bound to the IPv6 loopback only (3.3.6). Loopback sockets receive immediate kernel RST/EOF on peer exit, so they
// skip per-connection keepalive setsockopt syscalls (4.6.7).
func dialLocal(port int) (net.Conn, error) {
	p := strconv.Itoa(port)
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", p), 5*time.Second)
	var en syscall.Errno
	// 10061 is WSAECONNREFUSED: Windows reports refusal with its own errno, not syscall.ECONNREFUSED
	if err != nil && errors.As(err, &en) && (en == syscall.ECONNREFUSED || en == 10061) {
		if c6, err6 := net.DialTimeout("tcp", net.JoinHostPort("::1", p), 5*time.Second); err6 == nil {
			return c6, nil
		}
	}
	return c, err
}

func serve(sess *wat.Session, lo, hi int, al *allow, scepter *wat.ScepterState) {
	serveLatch(sess, lo, hi, al, scepter, nil, nil, portReg, "")
}

// serveLatch is serve with the latch proof (3.5.0): with a latchKey, a sid-0 stream must pass
// wat.ServeScepterLatch's keyed proof before any command is served, and a refused contact closes the whole
// session. A nil latchKey is the normal in-band channel (proof unnecessary: the session is authenticated).
//
// reg and dnsUp (its -dns-upstream, "" = the default) are the tunnel's own: one process runs many tunnels.
func serveLatch(sess *wat.Session, lo, hi int, al *allow, scepter *wat.ScepterState, latchKey []byte, mon *latchMonitor, reg *registry, dnsUp string) {
	for {
		st, err := sess.Accept()
		if err != nil {
			return
		}
		if st.ID() == 0 { // the reserved scepter stream (3.5.0): route before the 2-byte target-port header.
			// An old client never opens sid 0; a paired 3.5 client does. No pairing on this server (should not
			// happen — the client only opens when it holds the credential) resets the stream like any unknown.
			switch {
			case latchKey != nil:
				go func() {
					if wat.ServeScepterLatch(st, scepter, latchKey) {
						mon.contacted()
					} else {
						mon.refused(sess) // no key proof: no command is ever served on this session
					}
				}()
			case scepter != nil:
				go wat.ServeScepter(st, scepter)
			default:
				st.Reset()
			}
			continue
		}
		go func() {
			var hdr [2]byte
			if _, err := io.ReadFull(st, hdr[:]); err != nil {
				st.Reset()
				return
			}
			port := int(binary.BigEndian.Uint16(hdr[:]))
			if port == speedTestPort { // built-in speed test, never a local service
				serveSpeedTest(st)
				return
			}
			if isMetricsPort(port) { // the metrics server exposes stats, pprof and /quota/reset: never forward to it
				st.Reset()
				return
			}
			if port == dnsRelayPort && al.relayFor(port, lo, hi) { // built-in DNS relay for -ech ladder (2.9.0)
				serveDNSRelayTo(st, dnsUp)
				return
			}
			if !al.ok(port, lo, hi) {
				st.Reset()
				return
			}
			st.SetGroup(uint32(port))
			ps := reg.get("s", port)
			c, err := dialLocal(port)
			if err != nil {
				ps.errs.Add(1)
				st.Reset()
				return
			}
			if !ps.track(c) {
				c.Close()
				st.Reset()
				return
			}
			defer ps.untrack(c)
			ps.dbg("server stream -> %d dialed", port)
			bridge(c, st, fmt.Sprintf("server :%d", port), ps, true)
		}()
	}
}

// allow is the set of target ports a client may reach. With a file it is re-read whenever the file changes, so
// adding or removing a port never restarts the server (a restart would cut every client session).
type allow struct {
	mu       sync.RWMutex
	ports    map[int]bool
	udp      map[int]bool // udp target ports: `N/udp` entries in the config ports list, -allow-ports or -allow-file
	file     string
	mtime    time.Time
	size     int64 // allow-file size, checked next to mtime (a same-granularity rewrite changes size)
	cfg      bool  // ports come from the config file: authoritative, even when empty
	explicit bool  // -allow-ports was non-empty (distinguishes "53/udp" from empty unrestricted default)
	logf     func(string, ...any)
}

func isPortSep(r rune) bool {
	return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == '\r'
}

// parseAllowList validates a comma/whitespace-separated port list (N, N/tcp, N/udp, N/both).
func parseAllowList(txt string) (tcp, udp map[int]bool, err error) {
	tcp, udp = map[int]bool{}, map[int]bool{}
	for _, f := range strings.FieldsFunc(txt, isPortSep) {
		s, wantTCP, wantUDP := splitPortProto(f)
		p, e := strconv.Atoi(s)
		if e != nil || p < 1 || p > 65535 {
			return nil, nil, fmt.Errorf("bad port entry %q", f)
		}
		if wantTCP {
			tcp[p] = true
		}
		if wantUDP {
			udp[p] = true
		}
	}
	return tcp, udp, nil
}

func parsePorts(txt string) map[int]bool {
	m := map[int]bool{}
	for _, f := range strings.FieldsFunc(txt, isPortSep) {
		s, wantTCP, _ := splitPortProto(f)
		if !wantTCP {
			continue
		}
		if p, err := strconv.Atoi(s); err == nil && p > 0 && p < 65536 {
			m[p] = true
		}
	}
	return m
}

// parseUDPPorts collects the `N/udp` and `N/both` tokens of a ports list.
func parseUDPPorts(txt string) map[int]bool {
	m := map[int]bool{}
	for _, f := range strings.FieldsFunc(txt, isPortSep) {
		s, _, wantUDP := splitPortProto(f)
		if !wantUDP {
			continue
		}
		if p, err := strconv.Atoi(s); err == nil && p > 0 && p < 65536 {
			m[p] = true
		}
	}
	return m
}

// reset reinstalls list as the allowlist, undoing an authoritative config ports: list. If -allow-file is
// configured, mtime/size are cleared and the file is re-applied immediately.
func (a *allow) reset(list string) {
	m, um := parsePorts(list), parseUDPPorts(list)
	a.mu.Lock()
	a.ports, a.udp, a.cfg = m, um, false
	a.explicit = strings.TrimSpace(list) != ""
	a.mtime, a.size = time.Time{}, 0
	hasFile := a.file != ""
	a.mu.Unlock()
	if hasFile {
		a.reload()
		return
	}
	a.logf("allowed target ports: %d", len(m))
}

func newAllow(ctx context.Context, list, file string, logf func(string, ...any)) *allow {
	if logf == nil {
		logf = log.Printf
	}
	a := &allow{
		logf:     logf,
		ports:    parsePorts(list),
		udp:      parseUDPPorts(list),
		file:     file,
		explicit: strings.TrimSpace(list) != "",
	}
	if file != "" {
		a.reload()
		go func() {
			tk := time.NewTicker(3 * time.Second)
			defer tk.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-tk.C:
					a.reload()
				}
			}
		}()
	}
	return a
}

func (a *allow) reload() {
	st, err := os.Stat(a.file)
	// mtime alone misses a rewrite landing inside the filesystem's timestamp granularity; size catches it
	if err != nil || (st.ModTime().Equal(a.mtime) && st.Size() == a.size) {
		return
	}
	b, err := os.ReadFile(a.file)
	if err != nil {
		return
	}
	m, um := parsePorts(string(b)), parseUDPPorts(string(b))
	a.mu.Lock()
	if a.cfg { // the config's ports: list is authoritative; only note the file mtime, never apply its contents
		a.mtime, a.size = st.ModTime(), st.Size()
		a.mu.Unlock()
		return
	}
	a.ports, a.udp, a.mtime, a.size = m, um, st.ModTime(), st.Size()
	a.mu.Unlock()
	a.logf("allowed target ports: %d", len(m))
}

// setConfigPorts atomically installs both tcp and udp config ports as the authoritative allowlist.
func (a *allow) setConfigPorts(tcp, udp []int) {
	m := make(map[int]bool, len(tcp))
	for _, p := range tcp {
		m[p] = true
	}
	um := make(map[int]bool, len(udp))
	for _, p := range udp {
		um[p] = true
	}
	a.mu.Lock()
	a.ports, a.udp, a.cfg = m, um, true
	a.mu.Unlock()
	a.logf("allowed target ports: %d (udp: %d)", len(m), len(um))
}

// setPorts installs the config file's tcp ports as the (authoritative) allowlist.
func (a *allow) setPorts(ports []int) {
	m := map[int]bool{}
	for _, p := range ports {
		m[p] = true
	}
	a.mu.Lock()
	a.ports, a.cfg = m, true
	a.mu.Unlock()
	a.logf("allowed target ports: %d", len(m))
}

// setUDPPorts installs the config file's udp ports (call after setPorts, which marks the list authoritative).
func (a *allow) setUDPPorts(ports []int) {
	m := map[int]bool{}
	for _, p := range ports {
		m[p] = true
	}
	a.mu.Lock()
	a.udp = m
	a.mu.Unlock()
	a.logf("allowed udp target ports: %d", len(m))
}

// udpOK is ok for datagram flows: with any allowlist only listed /udp ports pass (a tcp-only list allows no udp).
func (a *allow) udpOK(port, lo, hi int) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.file != "" || a.cfg || a.explicit || len(a.ports) > 0 || len(a.udp) > 0 {
		return a.udp[port]
	}
	return port >= lo && port <= hi
}

func (a *allow) ok(port, lo, hi int) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.file != "" || a.cfg || a.explicit || len(a.ports) > 0 { // a file or explicit list is authoritative, even when empty
		return a.ports[port]
	}
	return port >= lo && port <= hi
}

// relayFor: the built-in DNS relay owns target 53 unless an explicit allowlist forwards it to a real local
// resolver. The default 1-65535 range does not count as explicit — otherwise the ladder's relay rung (2.9.0)
// is dead on every default-config server, because 53 then dials a local resolver that is usually not there.
// A narrowed -allow-min/-allow-max range is explicit (audit 2026-10-22): the operator picked what to forward.
func (a *allow) relayFor(port, lo, hi int) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.file != "" || a.cfg || a.explicit || len(a.ports) > 0 {
		return !a.ports[port]
	}
	if lo != 1 || hi != 65535 {
		return !(port >= lo && port <= hi)
	}
	return true
}

// bridgeHalfClose bounds how long a half-closed TCP<->stream bridge may sit completely silent in the remaining
// direction before being reaped (4.6.5). Active half-closed transfers reset the timer on every chunk, while silent
// half-closed sockets (e.g. mobile NATs or Xray/Marzban backends that never send FIN back) cannot accumulate forever
// and exhaust max-conns. Zero disables the timeout.
var bridgeHalfClose = 60 * time.Second

// bridge pipes c <-> st counting into ps; server = c is the target service, so c->st is the "down" direction.
// Runs st->c inline on the caller goroutine so each forwarded connection uses 1 child goroutine instead of 2 (4.6.5).
func bridge(c net.Conn, st *wat.Stream, tag string, ps *portStat, server bool) {
	t0 := time.Now()
	var up, down int64
	var upErr, downErr error
	var upSeq, downSeq atomic.Uint64
	var downDone atomic.Bool
	var downTimerMu sync.Mutex
	var downTimer *time.Timer
	done := make(chan struct{})
	go func() {
		defer close(done)
		n, err := ps.copySeq(st, c, !server, &upSeq)
		up, upErr = n, err
		if err != nil {
			ps.errs.Add(1)
			st.Reset()
			c.Close() // unblock a parent st->c stuck in c.Write() on a blackholed socket
			return
		}
		st.CloseWrite()
		if hc := bridgeHalfClose; hc > 0 && !downDone.Load() {
			last := downSeq.Load()
			var watch func()
			watch = func() {
				if downDone.Load() {
					return
				}
				if cur := downSeq.Load(); cur != last {
					last = cur
					downTimerMu.Lock()
					if !downDone.Load() {
						downTimer = time.AfterFunc(hc, watch)
					}
					downTimerMu.Unlock()
					return
				}
				st.Reset()
				c.Close()
			}
			downTimerMu.Lock()
			if !downDone.Load() {
				downTimer = time.AfterFunc(hc, watch)
			}
			downTimerMu.Unlock()
		}
	}()
	down, downErr = ps.copySeq(c, st, server, &downSeq)
	downDone.Store(true)
	downTimerMu.Lock()
	if downTimer != nil {
		downTimer.Stop()
	}
	downTimerMu.Unlock()
	if tc, ok := c.(*net.TCPConn); ok && downErr == nil {
		tc.CloseWrite()
	} else if downErr != nil {
		c.Close()
		st.Reset()
	}
	if hc := bridgeHalfClose; hc > 0 && downErr == nil {
		select {
		case <-done:
			goto bridged
		default:
		}
		lastUp := upSeq.Load()
		tm := time.NewTimer(hc)
		for {
			select {
			case <-done:
				tm.Stop()
				goto bridged
			case <-tm.C:
				if cur := upSeq.Load(); cur != lastUp {
					lastUp = cur
					tm.Reset(hc)
					continue
				}
				c.Close()
				st.Reset()
				<-done
				goto bridged
			}
		}
	} else {
		<-done
	}
bridged:
	c.Close()
	st.CloseRead() // local conn is gone: drop any unread data so the stream reaps instead of lingering (no local TCP behind it)
	ps.dbg("%s done in %v: tcp->stream %d B (%v), stream->tcp %d B (%v)", tag, time.Since(t0).Round(time.Millisecond), up, upErr, down, downErr)
}

type clientJSON struct {
	IP      string `json:"ip"`
	Carrier string `json:"carrier"`
	AgeMS   int64  `json:"age_ms"`
}

// clientsJSON is the /stats "clients" list (server only): one row per live client session.
func clientsJSON(list []wat.ClientInfo) []clientJSON {
	out := make([]clientJSON, 0, len(list))
	for _, c := range list {
		out = append(out, clientJSON{c.IP, c.Carrier, c.Age.Milliseconds()})
	}
	return out
}

func allReliableDirect(names []string, reverse bool) bool {
	if len(names) == 0 {
		return false
	}
	for _, n := range names {
		if b, r := revLeg(n); reverse || r {
			if !poolCarriers[b] {
				return false
			}
		} else {
			if n != "tcp" && n != "tls" && !kernTunCarrier[n] {
				return false
			}
		}
	}
	return true
}

// clampMaxPayload (M1/M15) applies a carrier's payload ceiling to an explicit -mtu. MaxMTU is the hard frame ceiling
// when the carrier sets one (a direct pool allows bigger than its default MTU); otherwise MTU is the ceiling (shaped
// carriers, gre/ipip: their own header comes out of the 1400 B datagram, so an explicit 1400 overflowed the wire). A
// profile with neither (icmp) does not constrain -mtu.
func clampMaxPayload(explicit int, prof wat.Profile) (int, bool) {
	if explicit <= 0 {
		return explicit, false
	}
	ceiling := prof.MaxMTU
	if ceiling <= 0 {
		ceiling = prof.MTU
	}
	if ceiling > 0 && explicit > ceiling {
		return ceiling, true
	}
	return explicit, false
}

// quietStats reports whether the 10 s stats line has nothing to say: no stream is live and the non-noise packets that
// moved since the previous tick (prev) are no more than keepalives. Noise alone is deliberately quiet (M7: with -noise
// an otherwise idle tunnel otherwise logged a "stats:" line every 10 s, ~8.6k lines/day, for traffic that is never
// acked); so are keepalives, which moved PktsIn on every idle but connected tunnel (3.3.5).
func quietStats(st, prev wat.Stats, sessions int) bool {
	const keepalivePkts = 40 // per session per 10 s: an idle udp pair measured ~15 (in+out, both directions' pings and acks)
	moved := st.PktsIn - prev.PktsIn + (st.PktsOut - st.NoiseSent) - (prev.PktsOut - prev.NoiseSent)
	return st.Streams == 0 && moved <= uint64(keepalivePkts*max(sessions, 1))
}

// shapedBondCarrier returns the first shaped carrier in a bonded '+' list ("" when none). D7 (3.3.0): the F19 raw-tier
// and UDP-tier shapes are wattun-internal per-carrier shapes whose headers/ports are sized for one carrier, so they are
// single-carrier in this release.
func shapedBondCarrier(names []string) string {
	if len(names) < 2 { // a single carrier is not a bond (and is exactly how a shaped carrier is meant to be used)
		return ""
	}
	for _, n := range names {
		if shapedRawCarrier[n] || shapedUDPCarrier[n] || hopCarrier[n] || kernTunCarrier[n] {
			return n
		}
	}
	return ""
}

// carrierRealName names the protocol each F19 shaped carrier imitates, for the startup "not real ..." line.
var carrierRealName = map[string]string{
	"sit": "6in4", "6to4": "6to4", "xfrm-ipsec": "IPsec/ESP", "etherip": "EtherIP", "l2tpv3": "L2TPv3",
	"fou-gre": "FOu/GRE-in-UDP", "gue-ipip": "GUE", "vxlan": "VXLAN", "geneve": "Geneve",
	"dnscrypt-udp": "DNSCrypt", "ntp-direct": "NTP", "openvpn-dco": "OpenVPN DCO", "srtp-direct": "SRTP",
}

// withDefaultPort fills port into an address that has no explicit one ("" becomes ":port"); an address that already
// carries a port, including a bracketed IPv6 literal, is returned unchanged. F19 UDP-shaped carriers use it so a bare
// host or -listen gets the protocol's conventional port unless the operator chose one.
func withDefaultPort(addr string, port int) string {
	if port <= 0 {
		return addr
	}
	if addr == "" {
		return ":" + strconv.Itoa(port)
	}
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	if len(addr) > 2 && addr[0] == '[' && addr[len(addr)-1] == ']' { // a bracketed IPv6 literal without a port
		return net.JoinHostPort(addr[1:len(addr)-1], strconv.Itoa(port))
	}
	if ip := net.ParseIP(addr); ip != nil {
		return net.JoinHostPort(addr, strconv.Itoa(port))
	}
	if strings.Contains(addr, ":") { // an unbracketed IPv6 literal
		return "[" + addr + "]:" + strconv.Itoa(port)
	}
	return net.JoinHostPort(addr, strconv.Itoa(port))
}
