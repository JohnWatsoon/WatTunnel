// Package mgr — P2: the new-tunnel wizards. Faithful port of wattun-manager
// (bash): wizard_kharej (2684), wizard_iran (3382), pick_carrier (2633) with the
// shaped-tier picker (pick_shaped_carrier 2616), and the write_server /
// write_client heredocs (2816 / 3656). Depends only on the P1 core (untagged)
// plus the p2* adapters in tunnels.go.

package mgr

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

func init() {
	Register("wizard_kharej", func(args ...string) int { return b2i(wizardKharej()) })
	Register("wizard_iran", func(args ...string) int { return b2i(wizardIran()) })
	Register("new_tunnel", func(args ...string) int { newTunnelScreen(); return 0 })
}

func base64StdEncode(s string) string  { return base64.StdEncoding.EncodeToString([]byte(s)) }
func cryptoRead(b []byte) (int, error) { return rand.Read(b) }

// bash SHAPED_RAW / SHAPED_UDP (1301-1302): raw tier first in the picker order.
var p2ShapedRawList = []string{"sit", "6to4", "xfrm-ipsec", "etherip", "l2tpv3"}
var p2ShapedUDPList = []string{"fou-gre", "gue-ipip", "vxlan", "geneve", "dnscrypt-udp", "ntp-direct", "openvpn-dco", "srtp-direct"}

// shaped_raw_proto (bash): IP protocol numbers shown in the picker.
func shapedRawProto(c string) string {
	switch c {
	case "sit", "6to4":
		return "41"
	case "xfrm-ipsec":
		return "50"
	case "etherip":
		return "97"
	case "l2tpv3":
		return "115"
	}
	return "?"
}

func shapedSupportedHere(c string) bool {
	if ok, why := p2ShapedSupported(c); !ok {
		Err(why)
		return false
	}
	return true
}

// wizHead: the wizard's title and step bar (done ✓, current bold, later dim).
func wizHead(w io.Writer, role string, cur int, steps []string) {
	Title(w, "New tunnel", role)
	var parts []string
	for i, s := range steps {
		switch {
		case i < cur:
			parts = append(parts, GRN+"✓ "+s+RST)
		case i == cur:
			parts = append(parts, BOLD+CYN+s+RST)
		default:
			parts = append(parts, GRY+s+RST)
		}
	}
	fmt.Fprintf(w, "  %s\n\n", strings.Join(parts, GRY+"  ›  "+RST))
}

// wizStep clears the screen and draws the head for a step that prompts line by line.
func wizStep(role string, cur int, steps []string) {
	ClearScreen()
	wizHead(Stdout, role, cur, steps)
}

var (
	kharejSteps = []string{"Carrier", "Address", "Settings", "Create"}
	iranSteps   = []string{"Token", "Ports", "Settings", "Create"}
)

// pick_shaped_carrier (bash 2616): the 13 wire shapes; "" = cancelled.
func pickShapedCarrier(head func(io.Writer)) string {
	var opts []string
	var items []Item
	opts = append(opts, "ptcp")
	items = append(items, Item{Label: "ptcp", Desc: "Phantom: fake TCP segments on a raw socket, source port hops every few packets (3.4.3 both ends, Linux + root; probe-proven, not field-measured)"})
	opts = append(opts, "spray")
	items = append(items, Item{Label: "spray", Desc: "raw-UDP 5-tuple rotation, source AND destination port hop every few packets (3.4.3 both ends, Linux + root; rotation field-proven 2026-11-20, the carrier not field-measured)"})
	for _, c := range p2ShapedRawList {
		opts = append(opts, c)
		items = append(items, Item{Label: c, Desc: "raw tier, IP protocol " + shapedRawProto(c)})
	}
	for _, c := range p2ShapedUDPList {
		opts = append(opts, c)
		items = append(items, Item{Label: c, Desc: "UDP shape, random open port"})
	}
	h := func(w io.Writer) {
		head(w)
		fmt.Fprintf(w, "  %sMore transports%s\n", BOLD, RST)
		hintLine(w, "wattun-internal wire shapes, NOT the real protocols. Both ends need wattun 3.3.0;")
		hintLine(w, "single carrier only; the raw tier needs root or CAP_NET_RAW.")
		hintLine(w, "ptcp (Phantom, 3.4.3): fake TCP on a raw socket, hops its source port every few packets;")
		hintLine(w, "probe-proven on the live path, not field-measured as a carrier yet.")
		hintLine(w, "spray (3.4.3): raw UDP, rotates the whole 5-tuple every few packets; rotation field-proven")
		hintLine(w, "(2026-11-20), the carrier itself not field-measured yet.")
		fmt.Fprintln(w)
	}
	sel := 0
	for {
		i, k := Choose(h, items, &sel, []string{"⏎", "pick", "esc", "back"}, 0)
		if i < 0 {
			if k == "esc" || k == "q" || k == "eof" || k == "0" {
				return ""
			}
			continue
		}
		c := opts[i]
		if c == "ptcp" || c == "spray" { // their own gate: version 3.4.3 and a Linux raw socket, not the 3.3.0 shaped-tier rules
			if !carrierOkHere(c) {
				Err(c + " needs wattun 3.4.3 on this server (found " + orStr(engineVer(), "unknown") + "); run: " + P.Self + " update")
				continue
			}
			if runtime.GOOS != "linux" {
				Err(c + " needs Linux with root/CAP_NET_RAW on both ends (this server is not Linux).")
				continue
			}
			return c
		}
		if !VCarrierList(c) || !shapedSupportedHere(c) {
			return ""
		}
		p2ShapedWarn(c)
		return c
	}
}

// pick_carrier (bash 2633): the connection-type list; "" = cancelled.
// Numbers 1-9 still pick the first nine rows, 0 is h2c and m opens the shapes.
func pickCarrier(auto bool, head func(io.Writer)) string {
	if NonInteractive { // bash pick_carrier NI: --carrier or the list's first entry
		c := NI.Carrier
		if c == "" {
			if auto {
				c = "auto"
			} else {
				c = "icmp"
			}
		}
		if c != "auto" && !VCarrierList(c) {
			return ""
		}
		Say("  carrier: " + c)
		return c
	}
	var vals []string
	var items []Item
	add := func(key, v, desc string) {
		vals = append(vals, v)
		items = append(items, Item{Key: key, Label: v, Desc: desc})
	}
	if auto {
		add("", "auto", "recommended · accepts every type; the entry server tests them and keeps the best")
	}
	add("", "icmp", "ping packets; gets through the strictest filters")
	add("", "udp", "fastest and lowest latency, if UDP passes")
	add("", "tcp", "plain TCP, if TCP passes")
	add("", "tls", "TCP that looks like a normal HTTPS site")
	add("", "wss", "WebSocket over TLS; works behind Cloudflare or another CDN")
	add("", "ws", "WebSocket without TLS (CDN on port 80, or a proxy that adds TLS)")
	add("", "grpc", "gRPC, for CDNs that allow it")
	add("", "h2", "HTTP/2")
	add("0", "h2c", "HTTP/2 without TLS (a CDN or proxy that ends TLS)")
	add("", "gre", "GRE (IP protocol 47); raw IP like icmp, root and Linux only")
	add("", "gre-plain", "GRE without key (4-byte header); for routes that drop keyed GRE")
	add("", "ipip", "IP-in-IP (protocol 4); raw IP like icmp, root and Linux only")
	add("", "gre-tcp", "tcp inside a GRE tunnel that Linux builds; faster than gre with less CPU (5.0.0 both ends)")
	add("", "gre-tcp-plain", "tcp inside an unkeyed GRE tunnel that Linux builds; for routes that drop keyed GRE")
	add("", "ipip-tcp", "tcp inside an IP-in-IP tunnel that Linux builds (5.0.0 both ends)")
	add("m", "more…", "13 shaped carriers · both ends 3.3.0 · single carrier only")
	h := func(w io.Writer) {
		head(w)
		fmt.Fprintf(w, "  %sConnection type%s  %show the two servers talk to each other%s\n", BOLD, RST, GRY, RST)
		if auto {
			hintLine(w, "A fixed type stays until you make a new tunnel; auto can be switched later on the entry server.")
		}
		fmt.Fprintln(w)
	}
	sel := 0
	for {
		i, k := Choose(h, items, &sel, []string{"⏎", "pick", "1-9", "quick pick", "esc", "cancel"}, 0)
		switch {
		case i >= 0 && vals[i] == "more…":
			if c := pickShapedCarrier(head); c != "" {
				return c
			}
		case i >= 0:
			return vals[i]
		case k == "esc" || k == "q" || k == "eof":
			return ""
		}
	}
}

// pickReverseCarrier lists only the carriers valid for a reverse-only exit server (IsRpool),
// so the user is never shown icmp/gre/ipip/more… only to have scepterCreateParams reject them (4.5.6).
func pickReverseCarrier(head func(io.Writer)) string {
	if NonInteractive {
		c := orStr(NI.Carrier, "tcp")
		if strings.Contains(c, "+") || !IsRpool(c) {
			return ""
		}
		Say("  carrier: " + c)
		return c
	}
	vals := []string{"tcp", "tls", "wss", "ws", "grpc", "h2", "h2c", "udp"}
	items := []Item{
		{Label: "tcp", Desc: "plain TCP, if TCP passes"},
		{Label: "tls", Desc: "TCP that looks like a normal HTTPS site"},
		{Label: "wss", Desc: "WebSocket over TLS; works behind Cloudflare or another CDN"},
		{Label: "ws", Desc: "WebSocket without TLS (CDN on port 80, or a proxy that adds TLS)"},
		{Label: "grpc", Desc: "gRPC, for CDNs that allow it"},
		{Label: "h2", Desc: "HTTP/2"},
		{Label: "h2c", Desc: "HTTP/2 without TLS (a CDN or proxy that ends TLS)"},
		{Label: "udp", Desc: "datagrams, lowest latency if UDP passes"},
	}
	h := func(w io.Writer) {
		head(w)
		fmt.Fprintf(w, "  %sConnection type (reverse)%s  %sexit server dials this server%s\n\n", BOLD, RST, GRY, RST)
	}
	sel := 0
	for {
		i, k := Choose(h, items, &sel, []string{"⏎", "pick", "1-8", "quick pick", "esc", "cancel"}, 0)
		switch {
		case i >= 0:
			return vals[i]
		case k == "esc" || k == "q" || k == "eof":
			return ""
		}
	}
}

// ======================================================================================
// Kharej wizard (bash wizard_kharej 2684)
// ======================================================================================

// kharejParams: everything write_server writes (plus the token fields).
type kharejParams struct {
	Name, Carrier, Listen, LisIP, Path, SNI, IcmpType, Mbps, FEC string
	UDPdns                                                       bool
	Rev                                                          bool
	IranIP                                                       string
	Allow                                                        string // "443,53/udp" ("" = any)
	MetricsPort                                                  int
	Key                                                          string
}

// allowToMaps: the ports: rows of an allow string (443:443/tcp ...).
func allowToMaps(allow string) []string {
	var out []string
	for _, it := range allowToArray(allow) {
		out = append(out, SpecT(it)+":"+SpecT(it)+"/"+SpecP(it))
	}
	return out
}

// kharejYML: the write_server heredoc, key for key (bash 2816-2842).
func kharejYML(p kharejParams) string {
	var b strings.Builder
	b.WriteString("# WatTunnel - the exit server (server). Created by wattun-manager.\n")
	b.WriteString("mode: server\n")
	b.WriteString("key-file: " + P.Conf + "/" + p.Name + ".key" + "\n")
	b.WriteString("carrier: " + p.Carrier + "\n")
	if p.Listen != "" && (!p.Rev || p.Carrier == "udp") { // reverse udp binds it as the source port
		b.WriteString("listen: \"" + JoinHP(p.LisIP, p.Listen) + "\"\n")
	}
	if p.UDPdns {
		b.WriteString("udp-dns: true\n")
	}
	if p.Path != "" {
		b.WriteString("path: " + p.Path + "\n")
	}
	if p.IcmpType != "" && p.IcmpType != "echo" {
		b.WriteString("icmp-type: " + p.IcmpType + "\n")
	}
	if p.Rev {
		b.WriteString("reverse: true\n")
		if IsRpool(p.Carrier) {
			b.WriteString("peer: " + JoinHP(p.IranIP, p.Listen) + "\n")
			if p.SNI != "" {
				b.WriteString("sni: " + p.SNI + "\n")
				b.WriteString("host: " + p.SNI + "\n")
			}
			b.WriteString("pool-rotate: 30m\n")
		} else {
			b.WriteString("peer: " + p.IranIP + "\n")
		}
	}
	if p.Mbps != "" {
		b.WriteString("max-mbps: " + p.Mbps + "\n")
	}
	if p.FEC == "auto" {
		b.WriteString("fec: auto\n")
	}
	if p.MetricsPort > 0 { // F25: no free port; write no invalid line
		b.WriteString("metrics: 127.0.0.1:" + strconv.Itoa(p.MetricsPort) + "\n")
	}
	if maps := allowToMaps(p.Allow); len(maps) > 0 {
		b.WriteString("ports:\n")
		for _, m := range maps {
			b.WriteString("  - " + SpecYaml(m) + "\n")
		}
	}
	return b.String()
}

// wizSummary collects the summary rows the wizards show in a box before creating.
type wizSummary []string

func (s *wizSummary) add(l, v string) { *s = append(*s, kv(l, v)) }

func wizardKharej() bool {
	kHead := func(w io.Writer) { wizHead(w, "Exit server", 0, kharejSteps) }
	name := suggestName("kharej")
	if NI.Name != "" {
		name = NI.Name
	}
	cr := pickCarrier(true, kHead)
	if cr == "" {
		return false
	}
	if cr == "auto" {
		// wizard_kharej_auto (bash 4056) is the auto pass's screen; route to it.
		return dispatch("wizard_kharej_auto", name) == 0
	}
	wizStep("Exit server", 1, kharejSteps)
	Ok("Carrier  " + cr)
	if isShapedList(cr) {
		if !shapedSupportedHere(cr) {
			return false
		}
		p2ShapedWarn(cr)
	}
	var path, listen, sni, itype, fec, iranip, addr, allow, lisip string
	sni, mbps := NI.SNI, NI.Mbps // a flag for an advanced setting opens that block (bash 2704)
	var rev, udpdns bool
	switch cr {
	case "ws", "wss", "grpc", "h2", "h2c":
		path = p2RandPath()
		if NI.Path != "" {
			path = NI.Path
		}
	}
	if cr == "udp" {
		if NI.UDPDNS { // DNS-shaped udp, unattended (bash 2714-2731)
			if !binVerOK("3.0.0") {
				Err("DNS-shaped udp needs wattun 3.0.0 or newer on this server (run: " + P.Self + " update).")
				return false
			}
			udpdns = true
			listen = "53"
			lisip = p2PublicIP() // port 53 is often held by the local resolver on 127.0.0.53 only
		} else if !NonInteractive {
			fmt.Fprintln(Stdout)
			Hint("Some routes cut UDP flows but pass DNS-looking UDP on port 53. Needs wattun 3.0.0+ on both ends.")
			if Confirm("Use DNS-shaped UDP on port 53? (only if plain udp does not work on your route)", false) {
				udpdns = true
				listen = "53"
				lisip = p2PublicIP()
			}
		}
	}
	if NI.Ports != "" { // bash ni_kharej_ports: --ports "18999,2000,53/udp" -> the allow list
		var maps []string
		for _, tok := range strings.FieldsFunc(NI.Ports, func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
			items, err := NormSpec(tok)
			if err != nil {
				Err("--ports '" + NI.Ports + "' was rejected: " + err.Error())
				return false
			}
			maps = append(maps, items...)
		}
		allow = MapsAllowStr(maps)
	}
	if NI.CDN != "" && sni == "" { // bash 2719: cdn_mode=1, sni defaults to the domain
		sni = NI.CDN
	}
	// address Iran connects to (bash 2728-2749)
	addr = NI.Addr
	if addr == "" {
		addr = NI.CDN
	}
	if addr == "" {
		addr = p2PublicIP()
	}
	if NI.Addr == "" && NI.CDN == "" && addr != "" && ipPrivateStr(addr) {
		Warn(addr + " is a private address; the entry server cannot reach it.")
		if !Confirm("Use "+addr+" anyway?", false) {
			addr = ""
		}
	} else if addr == "" {
		Warn("Could not detect public IP.")
		if NonInteractive {
			Hint("Give it with --addr HOST")
		}
	}
	if addr == "" {
		if !AskOK("Public IP or domain", "", vHost) {
			return false
		}
		addr = ReplyV
	} else {
		Ok("Public address  " + addr)
	}
	cdnMode := false
	switch cr {
	case "wss", "grpc", "h2", "ws", "h2c": // behind a CDN, Iran dials the domain
		defDom := addr
		if NI.CDN != "" {
			defDom = NI.CDN
		}
		if !AskOK("CDN domain (Enter to keep "+defDom+")", defDom, vHost) {
			return false
		}
		addr = ReplyV
		if addr != "" && !ipOK(addr) {
			cdnMode = true
		}
	}
	if carrierWriteListen(cr) && NI.Listen != "" {
		if listenBlocked(p2Rproto(cr), atoi(NI.Listen)) {
			Err("Port " + NI.Listen + " is already used by " + listenConflictDesc(p2Rproto(cr), NI.Listen) + ".")
			return false
		}
		listen = NI.Listen
	}
	if carrierWriteListen(cr) && listen == "" {
		if cdnMode { // Cloudflare only proxies its HTTPS/HTTP ports; random high ports fail behind orange cloud (4.6.1)
			p, fb, err := envPickCFPort(cr, nil)
			if err != nil {
				Err("Could not find a free open port on this server.")
				return false
			}
			listen = strconv.Itoa(p)
			if fb {
				Warn("Every non-443/80 Cloudflare port is busy; using :" + listen + " (add a Cloudflare Origin Rule).")
			}
		} else {
			listen = p2DefaultListen(cr)
			if listen == "" {
				Err("Could not find a free open port on this server.")
				return false
			}
		}
	}

	// advanced (bash 2761-2793)
	wizStep("Exit server", 2, kharejSteps)
	def := name + " · " + addr
	if listen != "" {
		def += ":" + listen
	}
	if path != "" {
		def += " " + path
	}
	Hint("Defaults: " + def + " · unlimited · FEC off")
	if Confirm("Edit advanced settings?", NI.Listen != "" || NI.Path != "" || NI.SNI != "" || NI.Mbps != "") {
		if !AskOK("Tunnel name", name, vName) {
			return false
		}
		name = ReplyV
		if !AskOK("Public IP or domain", addr, vHost) {
			return false
		}
		addr = ReplyV
		if cr == "icmp" {
			if !AskOK("ICMP type (echo, timestamp)", "echo", vIcmp) {
				return false
			}
			itype = ReplyV
			fmt.Fprintln(Stdout)
			reverseHint("icmp")
			if Confirm("Reverse direction (the exit server pings the entry server)?", false) {
				if !AskOK("Entry server IPv4 address", "", vIPv4) {
					return false
				}
				iranip, rev = ReplyV, true
			}
		} else {
			if carrierWriteListen(cr) {
				if !AskOK("Listen port", listen, vPort) {
					return false
				}
				listen = ReplyV
			}
			if IsRpool(cr) && !strings.Contains(cr, "+") {
				fmt.Fprintln(Stdout)
				reverseHint(cr)
				if Confirm(fmt.Sprintf("Reverse direction (the exit server dials the entry server:%s)?", listen), false) {
					if !AskOK("Entry IP address", "", vHost) {
						return false
					}
					iranip = strings.TrimSuffix(strings.TrimPrefix(ReplyV, "["), "]")
					rev = true
				}
			}
		}
		switch cr {
		case "ws", "wss", "grpc", "h2", "h2c":
			if !AskOK("URL path", path, vPath) {
				return false
			}
			path = ReplyV
		}
		switch cr {
		case "wss", "tls", "grpc", "h2":
			sni = Ask("SNI (empty = none)", sni)
		}
		if !AskOK("Speed limit MB/s (empty = none)", mbps, vMbps) {
			return false
		}
		mbps = ReplyV
		if !askFec("off") {
			return false
		}
		fec = ReplyV
	}
	if !vName(name) {
		Err("The name '" + name + "' is not available.")
		return false
	}
	addr, _ = SplitHP(addr)
	switch cr {
	case "wss", "grpc", "h2", "tls":
		if sni == "" && !ipOK(addr) {
			sni = addr
		}
	}

	// summary (bash 2798-2811)
	wizStep("Exit server", 3, kharejSteps)
	var sum wizSummary
	sum.add("Name", name+" (Exit server)")
	car := cr
	if itype != "" {
		car += " (" + itype + ")"
	}
	if listen != "" {
		car += " :" + listen
	}
	if path != "" {
		car += " " + path
	}
	if udpdns {
		car += " (DNS-shaped)"
	}
	sum.add("Carrier", car)
	sum.add("Address", addr)
	if rev {
		if cr == "icmp" {
			sum.add("Direction", "reverse → "+iranip)
		} else {
			sum.add("Direction", "reverse → "+JoinHP(iranip, listen))
		}
	}
	sum.add("Allow ports", orStr(allow, "any"))
	if mbps != "" {
		sum.add("Speed limit", mbps+" MB/s")
	}
	if fec == "auto" {
		sum.add("FEC", "auto")
	}
	Box(Stdout, "Summary", sum...)
	fmt.Fprintln(Stdout)
	if !Confirm("Create tunnel '"+name+"'?", true) {
		Warn("Cancelled.")
		return false
	}
	fmt.Fprintln(Stdout)

	key := p2NewKey()
	mp := p2FreeMetricsPort()
	peer := JoinHP(addr, listen)
	p := kharejParams{
		Name: name, Carrier: cr, Listen: listen, LisIP: lisip, Path: path, SNI: sni,
		IcmpType: itype, Mbps: mbps, FEC: fec, UDPdns: udpdns, Rev: rev, IranIP: iranip,
		Allow: allow, MetricsPort: mp, Key: key,
	}
	atomicWrite(filepath.Join(P.Conf, name+".key"), []byte(key+"\n"), 0o600)
	atomicWrite(filepath.Join(P.Conf, name+".yml"), []byte(kharejYML(p)), 0o600)
	tp := path
	if tp == "" && udpdns {
		tp = "dns"
	}
	tok := MakeToken(cr, peer, key, tp, sni, itype, allow, revFlag(rev), "")
	atomicWrite(filepath.Join(P.Conf, name+".token"), []byte(tok+"\n"), 0o600)
	p2StartUnit(name)
	if listen != "" && !rev {
		p2FWOpen(listen + "/" + p2Rproto(cr))
	}
	if rev && IsRpool(cr) {
		Hint("Cloud firewall: allow outbound to " + iranip + ":" + listen + "/" + p2Rproto(cr) + ".")
	} else if rev || cr == "icmp" {
		Hint("Cloud firewall: allow ICMP.")
	}
	if cr == "icmp" && kreplyWanted(name) { // normal ICMP: the kernel here would echo every request from Iran (3.0.0)
		kreplyOffer()
	}
	fmt.Fprintln(Stdout)
	fmt.Fprintf(Stdout, "  %s✓%s %sExit tunnel '%s' is ready%s\n\n", GRN, RST, BOLD, name, RST)
	fmt.Fprintf(Stdout, "  %sToken%s  %scontains the secret key; share it privately%s\n", BOLD, RST, GRY, RST)
	fmt.Fprintf(Stdout, "  %s%s%s\n\n", BOLD+YEL, tok, RST)
	fmt.Fprintf(Stdout, "  %sNext, on the entry server%s\n", BOLD, RST)
	fmt.Fprintf(Stdout, "  %s1%s  run %s%s%s\n", CYN, RST, CYN, P.Self, RST)
	fmt.Fprintf(Stdout, "  %s2%s  New tunnel › the entry server\n", CYN, RST)
	fmt.Fprintf(Stdout, "  %s3%s  paste the token\n", CYN, RST)
	Hint("Show it again any time: " + P.Self + " token " + name)
	if NonInteractive {
		Say("TUNNEL=" + name)
		Say("TOKEN=" + tok)
	}
	return true
}

func revFlag(b bool) string {
	if b {
		return "1"
	}
	return ""
}

// reverse_hint (bash 1452)
func reverseHint(cr string) {
	if cr == "udp" {
		Hint("Reverse: the exit server sends first and the entry server only answers. For filters that punish flows the entry server starts.")
		Hint("Set it on both sides (wattun 3.0.0+).")
	} else if IsPool(cr) {
		Hint("Reverse: the exit server connects to the entry server. For when the entry server cannot reach the exit server's port, but the exit server can reach the entry server.")
		Hint("Set it on both sides.")
	} else {
		Hint("Reverse: the exit server pings the entry server. For a one-way block where the entry server cannot ping the exit server.")
		Hint("Set it on both sides (wattun 2.0.0+).")
	}
}

// ask_fec (bash 1531): off, auto, or a (auto + loss-band rows later).
func askFec(def string) bool {
	Hint("auto sends parity only while loss is above 2 %; a here lets you tune the band.")
	r := strings.ToLower(Ask("FEC: off, auto, or a (auto + open the loss-band rows)", def))
	switch r {
	case "", "off", "default":
		ReplyV = "off"
		return true
	case "auto", "a":
		ReplyV = "auto"
		return true
	}
	Err("Use off, auto or a.")
	return false
}

// ======================================================================================
// Iran wizard (bash wizard_iran 3382)
// ======================================================================================

// iranParams: everything write_client writes.
type iranParams struct {
	Name, Carrier, Peer, Key string
	LegC, LegP               []string // a bond token's per-leg endpoints (M1)
	Path, SNI                string
	FakeSNI, FakeMode        string
	FakeTTL, PoolRot         string
	PoolBytes, ECH           string
	Governor, DNSListen      string
	SrcIP, IcmpType          string
	Rev                      bool
	ListenPort               string
	Extra                    []string // auto-plan extra lines (AT_EXTRA)
	Bind, Mbps, FEC          string
	Sessions, Conns, MTU     int // --sessions/--conns/--mtu (0 = unset)
	MetricsPort              int
	Maps                     []string
}

// iranYML: the write_client heredoc, key for key (bash 3656-3695).
func iranYML(p iranParams) string {
	var b strings.Builder
	b.WriteString("# WatTunnel - the entry server (client). Created by wattun-manager.\n")
	b.WriteString("mode: client\n")
	b.WriteString("key-file: " + P.Conf + "/" + p.Name + ".key" + "\n")
	b.WriteString("carrier: " + p.Carrier + "\n")
	b.WriteString("peer: " + p.Peer + "\n")
	// M1: a bond token's per-leg endpoints (empty for a single carrier); each leg
	// dials its own. A directional leg (:up/:down, 3.3.9) dials the same address as
	// its base carrier, and the engine registers per-carrier flags under the base
	// name, so the key loses the suffix.
	for i, l := range p.LegC {
		b.WriteString("peer-" + CarrierLegBase(l) + ": " + p.LegP[i] + "\n")
	}
	if p.Carrier == "udp" && p.Path == "dns" {
		b.WriteString("udp-dns: true\n") // DNS-shaped udp: the token's path field carries "dns"
	} else if p.Path != "" {
		b.WriteString("path: " + p.Path + "\n")
	}
	if p.SNI != "" {
		b.WriteString("sni: " + p.SNI + "\n")
		b.WriteString("host: " + p.SNI + "\n")
	}
	if p.FakeSNI != "" {
		b.WriteString("fake-sni: " + p.FakeSNI + "\n")
		if p.FakeMode != "" {
			b.WriteString("fake-mode: " + p.FakeMode + "\n")
		}
		if p.FakeMode == "ttl" && p.FakeTTL != "" {
			b.WriteString("fake-ttl: " + p.FakeTTL + "\n")
		}
	}
	if p.PoolRot != "" && p.PoolRot != "0" && p.PoolRot != "off" {
		b.WriteString("pool-rotate: " + p.PoolRot + "\n")
	}
	if p.PoolBytes != "" && p.PoolBytes != "0" && p.PoolBytes != "off" {
		b.WriteString("pool-rotate-bytes: " + p.PoolBytes + "\n")
	}
	if p.ECH != "" && p.ECH != "off" {
		b.WriteString("ech: " + p.ECH + "\n")
	}
	if p.Governor == "true" {
		b.WriteString("governor: true\n")
	}
	if p.DNSListen != "" && p.DNSListen != "off" {
		b.WriteString("dns-listen: " + p.DNSListen + "\n")
	}
	if p.SrcIP != "" && p.SrcIP != "off" {
		b.WriteString("src-ip: " + p.SrcIP + "\n")
	}
	if p.IcmpType != "" && p.IcmpType != "echo" {
		b.WriteString("icmp-type: " + p.IcmpType + "\n")
	}
	if p.Rev {
		b.WriteString("reverse: true\n")
	}
	if p.ListenPort != "" {
		b.WriteString("listen: \":" + p.ListenPort + "\"\n")
	}
	for _, l := range p.Extra {
		b.WriteString(l + "\n")
	}
	if p.Bind != "" && p.Bind != "0.0.0.0" {
		b.WriteString("bind: " + p.Bind + "\n")
	}
	if p.Mbps != "" {
		b.WriteString("max-mbps: " + p.Mbps + "\n")
	}
	if p.FEC == "auto" {
		b.WriteString("fec: auto\n")
	}
	// sessions/conns/mtu_line (bash 3750-3774): no default — the engine's auto
	// value fits the host; a forced value is written only when this engine
	// accepts it (2.3.0+) and the carrier allows it.
	if p.Sessions > 0 {
		if !binVerOK("2.3.0") {
			Warn(fmt.Sprintf("--sessions %d ignored: it needs wattun 2.3.0 or newer (this is %s); run: %s update", p.Sessions, orStr(BinVersion(), "unknown"), P.Self))
		} else if p.Rev {
			Warn("--sessions ignored: not supported in reverse mode")
		} else if !sessionsCarrierOK(p.Carrier) {
			Warn("--sessions ignored: not supported with carrier '" + p.Carrier + "' (needs one udp/tcp/tls/ws/wss/h2/h2c/grpc/gre-tcp/ipip-tcp carrier)")
		} else {
			n := p.Sessions
			if n > engMaxSessions {
				n = engMaxSessions
			}
			b.WriteString("sessions: " + strconv.Itoa(n) + "\n")
		}
	}
	if p.Conns > 0 {
		b.WriteString("conns: " + strconv.Itoa(p.Conns) + "\n")
	}
	if p.MTU > 0 {
		if p.MTU > mtuMaxFor(p.Carrier) {
			Warn(fmt.Sprintf("--mtu %d ignored: carrier '%s' caps the datagram at %d (the engine would clamp it silently).", p.MTU, p.Carrier, mtuMaxFor(p.Carrier)))
		} else {
			b.WriteString("mtu: " + strconv.Itoa(p.MTU) + "\n")
		}
	}
	if p.MetricsPort > 0 {
		b.WriteString("metrics: 127.0.0.1:" + strconv.Itoa(p.MetricsPort) + "\n")
	}
	b.WriteString(MapsYamlBlock(p.Maps))
	return b.String()
}

func wizardIran() bool {
	wizStep("Entry server", 0, iranSteps)
	name := suggestName("iran")
	if NI.Name != "" {
		name = NI.Name
	}
	if !AskOK("Token from the exit server (wat1:...)", NI.Token, vToken) {
		return false
	}
	return wizardIranWith(ReplyV, name)
}

// wizardIranWith is the Iran wizard past the token prompt: the cockpit's remote create hands it the token
// it built (Handoff 4 R4), so the user never sees or pastes one.
func wizardIranWith(tok, name string) bool {
	t, err := ReadToken(tok)
	if err != nil {
		return false
	}
	// 4.5.5: the exit server's pairing token pasted in New tunnel pairs first and then makes the tunnel on both
	// servers. Before, it built a tunnel against the hidden link (allows only port 1): Up, every port refused.
	// AddKharej builds that link itself through here, with NAME.link already written. Only the link token allows
	// just port 1 (PairingToken); an older tunnel token that also carries the pair field still builds as before.
	if isLinkPairToken(t) && !fileExists(filepath.Join(P.Conf, name+".link")) {
		return wizardIranPaired(tok, t, name)
	}
	return wizardIranBuild(tok, t, name)
}

// isLinkPairToken: the exit server's pairing token (the hidden link's: pair field, allows only port 1).
func isLinkPairToken(t Token) bool { return strings.HasPrefix(t.Pair, "pair") && t.Ports == "1" }

// dedupTargetPorts extracts the unique exit-side target ports from a comma-separated mapping string (e.g.
// "8443:443, 9443:443, 53/udp" -> ["443", "53/udp"]), preserving order so tunnel.create never rejects duplicates.
func dedupTargetPorts(ports string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range strings.Split(ports, ",") {
		if m = strings.TrimSpace(m); m == "" {
			continue
		}
		t := strings.TrimSpace(m[strings.LastIndex(m, ":")+1:])
		if t == "" {
			continue
		}
		k := strings.TrimSuffix(strings.ToLower(t), "/tcp")
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, t)
	}
	return out
}

// wizardIranPaired adds the exit server behind pairing token TOK (or reuses a working link to it), asks the
// ports, creates the tunnel there and builds this side from the token it returns. A failed local side takes
// the exit server's half back, so the same name can be tried again.
func wizardIranPaired(tok string, t Token, name string) bool {
	host, _ := SplitHP(strings.SplitN(t.Peer, ",", 2)[0])
	Say("  Pairing with " + host + " first, then creating the tunnel on both servers.")
	via := linkTo(host)
	if via == "" || waitPaired(via, 6*time.Second) != nil {
		atKeysTTY = !NonInteractive
		savedSuppress := suppressMachineOut
		suppressMachineOut = true // keep the panel carrier board clean for the real tunnel's test below
		v, err := AddKharej(tok, "")
		atKeysTTY = false
		suppressMachineOut = savedSuppress
		if err != nil {
			Err(err.Error())
			return false
		}
		via = v
		Ok("Paired with exit server " + host + ".")
	}
	ports := strings.TrimSpace(NI.Map)
	if !NonInteractive || ports == "" {
		if !AskOK("Forwarded ports (e.g. 443, 8443:443/udp, 2000-2010)", ports, vScepterPorts) {
			return false
		}
		ports = ReplyV
	}
	defer func(v bool) { NI.IPv6 = v }(NI.IPv6)
	askIPv6(via)
	targets := dedupTargetPorts(ports)
	Say("  Creating the tunnel on the exit server (ports " + strings.Join(targets, ",") + ") ...")
	remoteName, ntok, err := kharejCreateNamed(via, name, "auto", strings.Join(targets, ","), "")
	if err != nil && NI.Name == "" && strings.Contains(err.Error(), "already used") {
		// the default local suggestion ("iran") already exists on the exit server: let the exit server pick a free name
		remoteName, ntok, err = kharejCreateNamed(via, "", "auto", strings.Join(targets, ","), "")
	}
	if err != nil {
		Err(err.Error())
		return false
	}
	nt, err := ReadToken(ntok)
	if err != nil {
		return false
	}
	wizPorts = ports // the ports were just given: no second port page (wizardIranBuild clears it)
	savedVia, savedName := atRevVia, atRevName
	atRevVia, atRevName = via, orStr(remoteName, name)
	ok := wizardIranBuild(ntok, nt, name)
	atRevVia, atRevName = savedVia, savedName
	if ok {
		return true
	}
	if remoteName == "" {
		remoteName = name
	}
	if _, refused, err := KharejCall(via, "tunnel.delete", map[string]any{"name": remoteName, "confirm": remoteName}); err != nil || refused != "" {
		Warn("Could not delete " + remoteName + " on the exit server again: delete it there by hand.")
	}
	return false
}

func wizardIranBuild(tok string, t Token, name string) bool {
	// autoExtra carries the auto choice's AT_EXTRA lines (peer-*, disguise, tune,
	// listen-<car> for a reverse bond) into the config; autoTok is the token kept
	// in NAME.auto so auto-test / auto-heal can re-test later (bash AUTO_TOKEN).
	var autoExtra []string
	var autoTok string
	if t.Carrier == "auto" {
		peer0 := hostOf(t.Peer)
		if NI.Test == "connect" {
			Say("  Connecting to " + peer0 + " ...")
		} else {
			Say("  Finding the best connection type to " + peer0 + " (ports " + orStr(t.Ports, "any") + ")")
		}
		ch, err := autoIranFront(t)
		if err == errNoCarrier && NI.IPv6 { // the IPv4-only carriers were left out: better a tunnel on IPv4 than none
			NI.IPv6 = false
			Warn("No carrier that can use IPv6 connects, so all carriers are tested again and the tunnel stays on IPv4.")
			ch, err = autoIranFront(t)
		}
		if err != nil {
			Warn(err.Error()) // it returned silently before 4.1.2: the screen just stopped
			return false
		}
		// at_to_t: the chosen variant replaces the token's fields; the choice was
		// already bond-split (peer-<car> lines) and validated (VCarrierList in
		// atToT), so the fixed-token checks below do not run here (bash wizard_iran).
		t.Carrier, t.Peer, t.Path, t.SNI, t.Rev = ch.Carrier, ch.Peer, ch.Path, ch.SNI, ch.Rev
		if ch.Extra != "" {
			autoExtra = strings.Split(ch.Extra, "\n")
		}
		autoTok = tok
	} else {
		if !VCarrierList(t.Carrier) { // D7: refuses shaped carriers in a hand-made bond
			return false
		}
		if err := t.TokenBondLegs(); err != nil { // M1: split a bond token's endpoints
			Err(err.Error())
			return false
		}
		if isShapedList(t.Carrier) {
			if !shapedSupportedHere(t.Carrier) {
				return false
			}
			p2ShapedWarn(t.Carrier)
		}
		peer0 := hostOf(t.Peer)
		Ok("Token · " + t.Carrier + p2OptPar(t.Icmp) + " · " + peer0 + " · allows " + orStr(t.Ports, "any port"))
	}
	if t.Rev == "1" {
		if IsRpool(t.Carrier) {
			Hint("Reverse: the exit server dials the entry server :" + p2LastPort(t.Peer))
		} else {
			Hint("Reverse: the exit server sends pings, the entry server replies")
		}
	}
	// CDN carrier + domain: automatic edge / TLS tuning (wattun >= 2.2.0) for fixed tokens only;
	// an auto token already scanned and chose its variant (including fp/ech/tls-frag in autoExtra).
	var cdnV variant
	var cdnTuned bool
	if autoTok == "" {
		cdnV, cdnTuned = cdnWizardTune(t)
		if cdnTuned {
			t.Peer, t.SNI = cdnV.Peer, cdnV.SNI
		}
	}

	// reverse carrier ports: a single rpool leg dials the token peer's port; a
	// reverse bond writes one listen-<car> line per leg (bash 3431-3446)
	var rports []string
	if t.Rev == "1" && !strings.Contains(t.Carrier, "+") && IsRpool(t.Carrier) {
		rp := p2LastPort(t.Peer)
		if n, e := strconv.Atoi(rp); e != nil || n < 1 || n > 65535 {
			Err("The exit address has no valid carrier port, so reverse cannot be set up.")
			return false
		}
		rports = append(rports, rp+"/"+p2Rproto(t.Carrier))
	} else if t.Rev == "1" && strings.Contains(t.Carrier, "+") {
		for _, l := range autoExtra {
			k, v, ok := strings.Cut(l, ": ")
			if !ok || !strings.HasPrefix(k, "listen-") {
				continue
			}
			if _, port := SplitHP(strings.TrimSpace(v)); port != "" {
				rports = append(rports, port+"/"+p2Rproto(strings.TrimPrefix(k, "listen-")))
			}
		}
	}

	// port mappings: pre-fill from the token allowlist (bash 3436-3462)
	pe := &portEditor{Role: "Iran", Tunnel: name, Allow: allowToArray(t.Ports),
		Head: func(w io.Writer) { wizHead(w, "Entry server", 1, iranSteps) }}
	given := wizPorts != "" && wizPortsFill(pe, wizPorts)
	wizPorts = ""
	if given {
		// the ports were just typed for this tunnel on the exit server: no second port page
	} else if len(pe.Allow) > 0 {
		pe.Msg = append(pe.Msg, GRN+"✓"+RST+" Pre-filled from token (Enter keeps, e # edits)")
		skipped := 0
		for _, it := range pe.Allow {
			if !pe.tryAdd(SpecT(it)+":"+SpecT(it)+"/"+SpecP(it), -1) {
				skipped++
			}
		}
		if skipped > 0 {
			pe.Msg = append(pe.Msg, YEL+"!"+RST+" "+strconv.Itoa(skipped)+" port(s) conflicted — map manually (e.g. 8443:443)")
		}
	}
	if !given && !pe.run() {
		Warn("Cancelled.")
		return false
	}
	// reverse needs its carrier ports free and unpublished (bash 3447-3462)
	for _, it := range rports {
		lv, lproto, _ := strings.Cut(it, "/")
		// listeners only: the carrier test's reverse probe just closed on this port, and Kharej's dial-ins leave
		// ownerless ESTAB/SYN-RECV/TIME-WAIT sockets there for a moment that never block our listener (3.6.1)
		if p2PortBusy(atoi(lv), lproto) || tunnelUsingListen(lv, "") != "" || tunnelUsingPublic(lv, lproto, "") != "" || tunnelUsingMisc(lv, "") != "" {
			Err("Port " + lv + "/" + lproto + " is already in use here by " + listenConflictDesc(lproto, lv) + ". Reverse needs it free: pick another carrier port on the exit server and make a new token.")
			return false
		}
		for _, m := range pe.Maps {
			if SpecL(m) == lv && SpecP(m) == lproto {
				Err("Port " + lv + "/" + lproto + " is also a port you publish here. The carrier port must differ: pick another one on the exit server and make a new token.")
				return false
			}
		}
	}

	// advanced (bash 3464-3475); a --max-mbps flag opens the block unattended
	// (bash 3399: advdef=y when a flag is set)
	wizStep("Entry server", 2, iranSteps)
	var fec, sni, path, itype string
	bind := NI.Bind
	mbps := NI.Mbps
	if !given && Confirm("Change advanced settings?", mbps != "") {
		if !AskOK("Tunnel name", name, vName) {
			return false
		}
		name = ReplyV
		if !AskOK("Bind address for the public ports", "0.0.0.0", vBind) {
			return false
		}
		bind = ReplyV
		if !AskOK("Speed ceiling in MB/s (empty = no cap; icmp alone: 16)", mbps, vMbps) {
			return false
		}
		mbps = ReplyV
		if !askFec("off") {
			return false
		}
		fec = ReplyV
		if t.Carrier == "icmp" {
			if !AskOK("ICMP type (must match the exit server)", orStr(t.Icmp, "echo"), vIcmp) {
				return false
			}
			itype = ReplyV
		}
		switch t.Carrier {
		case "wss", "tls", "grpc", "h2":
			sni = Ask("Domain / SNI (empty = none)", t.SNI)
		}
		switch t.Carrier {
		case "ws", "wss", "grpc", "h2", "h2c":
			if !AskOK("URL path", orStr(t.Path, "/wat"), vPath) {
				return false
			}
			path = ReplyV
		}
	}
	// anti-censor profile (bash 3518-3567): one explicit ask, pool carriers only;
	// an auto token already carries its disguise through the chosen variant
	var fakesni, fakemode, fakettl, poolrot, poolbytes, ech, governor, dnslisten, srcip string
	if t.Rev != "1" && t.Auto == "" {
		if NonInteractive && runtime.GOOS == "linux" {
			// unattended: a preset IS the ask, the flags prefill the knobs (bash 3523-3560)
			if NI.Preset != "" && !IsPoolList(t.Carrier) {
				Err("Preset '" + NI.Preset + "' needs a tcp/tls/ws/wss/h2/h2c/grpc tunnel: '" + t.Carrier + "' has no SNI to disguise.")
				return false
			}
			if NI.FakeSNI+NI.FakeMode+NI.FakeTTL+NI.PoolRot+NI.PoolBytes+NI.ECH != "" && !IsPoolList(t.Carrier) {
				Err("--fake-sni, --pool-rotate and --ech need a tcp/tls/ws/wss/h2/h2c/grpc tunnel (got '" + t.Carrier + "').")
				return false
			}
			switch NI.Preset { // the wizard's preset table (bash 3505-3512); cloudflare sets nothing here
			case "rst-fast":
				fakesni, fakemode, poolrot = "www.cloudflare.com", "rst", "30m"
				if NI.Sessions == 0 {
					NI.Sessions = 4
				}
				if NI.Conns == 0 {
					NI.Conns = 4
				}
			case "mci":
				fakesni, fakemode, poolrot, poolbytes, ech, governor = "mci.ir", "rst", "30m", "500MB", "ladder", "true"
			case "irancell":
				fakesni, fakemode, poolrot, poolbytes, ech, governor = "irancell.ir", "seq", "20m", "300MB", "ladder", "true"
			case "blackout":
				fakesni, fakemode, poolrot, poolbytes, ech, governor = "mci.ir", "rst", "90s", "100MB", "ladder", "true"
			case "conservative":
				fakesni, fakemode, poolrot, poolbytes, ech, governor = "mci.ir", "seq", "4h", "4GB", "auto", "true"
			}
			if NI.ECH != "" {
				ech = NI.ECH
			}
			if NI.Governor != "" {
				governor = NI.Governor
			}
			if NI.DNSListen != "" {
				dnslisten = NI.DNSListen
			}
			if NI.SrcIP != "" {
				srcip = NI.SrcIP
			}
			if fakesni == "" {
				Hint("No disguise: a busy direct tunnel can be filtered within an hour. Turn it on later with z on the tunnel page.")
			}
		} else if !NonInteractive {
			if IsPoolList(t.Carrier) {
				profs := [][6]string{ // sni, mode, rotate, bytes, ech, governor; "" row = no disguise
					{"mci.ir", "rst", "30m", "500MB", "ladder", "true"},
					{"irancell.ir", "seq", "20m", "300MB", "ladder", "true"},
					{"mci.ir", "rst", "90s", "100MB", "ladder", "true"},
					{"mci.ir", "seq", "4h", "4GB", "auto", "true"},
					{}, {},
				}
				items := []Item{
					{Label: "MCI whitelist", Desc: "mci.ir       rst   30m / 500MB   ladder"},
					{Label: "Irancell whitelist", Desc: "irancell.ir  seq   20m / 300MB   ladder"},
					{Label: "Blackout", Desc: "mci.ir       rst   90s / 100MB   ladder"},
					{Label: "Low churn", Desc: "mci.ir       seq   4h / 4GB      auto"},
					{Label: "Custom", Desc: "pick each value later on the tunnel page (z)"},
					{Label: "Skip", Desc: "no disguise"},
				}
				head := func(w io.Writer) {
					wizHead(w, "Entry server", 2, iranSteps)
					fmt.Fprintf(w, "  %sAnti-censor profile%s  %ssni · mode · churn · ech%s\n", BOLD, RST, GRY, RST)
					hintLine(w, "Irancell and Low churn (seq mode) only help against SNI-allowlist filters.")
					fmt.Fprintln(w)
				}
				sel, i := 0, -1
				for i < 0 {
					var k string
					i, k = Choose(head, items, &sel, []string{"⏎", "pick", "esc", "skip"}, 0)
					if i < 0 && (k == "esc" || k == "q" || k == "eof") {
						i = 5
					}
				}
				if p := profs[i]; p[0] != "" {
					fakesni, fakemode, poolrot, poolbytes, ech, governor = p[0], p[1], p[2], p[3], p[4], p[5]
				}
			} else if t.Carrier == "icmp" {
				fmt.Fprintln(Stdout)
				Say("  " + BOLD + "ICMP resilience" + RST + ": the volume governor, not an SNI profile.")
				if Confirm("Enable the ICMP volume governor (prevents reroute blackouts)?", true) {
					governor = "true"
				} else {
					governor = "false"
				}
			} else {
				Hint("Anti-censorship profiles apply to tcp/tls/ws/wss/h2/h2c/grpc; '" + t.Carrier + "' has no SNI to disguise. Skipping.")
			}
		}
		// flag fallbacks + validation (bash 3570-3592)
		if NI.FakeSNI != "" && fakesni == "" {
			fakesni = NI.FakeSNI
		}
		if fakesni == "off" || fakesni == "0" {
			fakesni = ""
		}
		if fakesni != "" {
			if !vSNIName(fakesni) {
				return false
			}
			if !binVerOK("2.7.0") {
				Err("fake-sni needs wattun 2.7.0 or newer on this server (run: " + P.Self + " update).")
			}
			if NI.FakeMode != "" {
				fakemode = NI.FakeMode
			}
			if fakemode == "" {
				fakemode = "rst"
			}
			if !vFakeMode(fakemode) {
				return false
			}
			fakettl = orStr(NI.FakeTTL, fakettl)
			if fakemode == "ttl" && fakettl != "" && !vFakeTTL(fakettl) {
				return false
			}
		}
		if NI.PoolRot != "" {
			poolrot = NI.PoolRot
		}
		if NI.PoolBytes != "" {
			poolbytes = NI.PoolBytes
		}
		if poolrot != "" && poolrot != "0" && poolrot != "off" && !binVerOK("2.8.0") {
			Err("pool-rotate needs wattun 2.8.0 or newer on this server (run: " + P.Self + " update).")
			return false
		}
		if poolbytes != "" && poolbytes != "0" && poolbytes != "off" && !binVerOK("2.8.1") {
			Err("pool-rotate-bytes needs wattun 2.8.1 or newer on this server (run: " + P.Self + " update).")
			return false
		}
	}
	if !vName(name) {
		Err("The name '" + name + "' is not available.")
		return false
	}

	// summary (bash 3594-3641)
	wizStep("Entry server", 3, iranSteps)
	var sum wizSummary
	var note []string
	for _, m := range pe.Maps {
		note = append(note, SpecHuman(m))
	}
	sum.add("Name", name)
	sum.add("Carrier", t.Carrier+p2OptPar(itype))
	sum.add("Exit server", t.Peer)
	if fakesni != "" {
		sum.add("Fake SNI", fakesni+" ("+orStr(fakemode, "seq")+" mode)")
	}
	if poolrot != "" && poolrot != "0" && poolrot != "off" {
		s := poolrot
		if poolbytes != "" {
			s += " / " + poolbytes
		}
		sum.add("Pool rotate", s)
	}
	if ech != "" && ech != "off" {
		sum.add("ECH", ech)
	}
	if governor == "true" {
		sum.add("Governor", "on")
	}
	if t.Rev == "1" {
		if rp := p2LastPort(t.Peer); rp != "" {
			sum.add("Direction", "reverse (the exit server dials :"+rp+")")
		} else {
			sum.add("Direction", "reverse (the exit server sends pings)")
		}
	}
	sum.add("Publishes", strings.Join(note, " "))
	if bind != "" && bind != "0.0.0.0" {
		sum.add("Bind", bind)
	}
	if mbps != "" {
		sum.add("Speed limit", mbps+" MB/s")
	}
	if fec == "auto" {
		sum.add("FEC", "auto")
	}
	if udl := UndisguisedLegs(t.Carrier); udl != "" && (fakesni+poolrot+poolbytes) != "" {
		Warn("Bond leg(s) '" + udl + "' stay undisguised (only TCP/TLS/HTTP legs use fake-SNI).")
	}
	Box(Stdout, "Summary", sum...)
	fmt.Fprintln(Stdout)
	if !given && !Confirm("Create this tunnel?", true) { // already confirmed on the exit side
		Warn("Nothing was created.")
		return false
	}

	mp := p2FreeMetricsPort()
	rport := ""
	if t.Rev == "1" && IsRpool(t.Carrier) {
		rport = p2LastPort(t.Peer)
	}
	p := iranParams{
		Name: name, Carrier: t.Carrier, Peer: t.Peer, Key: t.Key, LegC: t.LegC, LegP: t.LegP,
		Path: t.Path, SNI: t.SNI, FakeSNI: fakesni, FakeMode: fakemode, FakeTTL: fakettl,
		PoolRot: poolrot, PoolBytes: poolbytes, ECH: ech, Governor: governor,
		DNSListen: dnslisten, SrcIP: srcip,
		IcmpType: orStr(itype, t.Icmp), Rev: t.Rev == "1", ListenPort: rport,
		Bind: bind, Mbps: mbps, FEC: fec, Sessions: NI.Sessions, Conns: NI.Conns,
		MTU: NI.MTU, MetricsPort: mp, Maps: pe.Maps,
	}
	if path != "" {
		p.Path = path
	}
	if sni != "" {
		p.SNI = sni
	}
	if cdnTuned {
		p.Extra = append(p.Extra, cdnExtra(name, cdnV, &p.ECH)...)
	}
	if NI.UDPHop > 0 && t.Rev != "1" && strings.Contains("+"+t.Carrier+"+", "+udp+") && !extraHas(autoExtra, "udp-hop") {
		p.Extra = append(p.Extra, "udp-hop: "+strconv.Itoa(NI.UDPHop))
	}
	if NI.Sessions > 0 || NI.Conns > 0 { // a flag or preset wins over the tuner, whose two numbers only fit each other
		autoExtra = slices.DeleteFunc(autoExtra, func(l string) bool { k := yamlKey(l); return k == "sessions" || k == "conns" })
	}
	p.Extra = append(p.Extra, autoExtra...)
	echCachePath := ""
	if binVerOK("2.2.3") {
		echVal := p.ECH
		if echVal == "" {
			for _, l := range p.Extra {
				if k, v, ok := strings.Cut(l, ": "); ok && k == "ech" {
					echVal = strings.TrimSpace(v)
					break
				}
			}
		}
		if isDynamicECH(echVal) {
			echCachePath = filepath.Join(P.Conf, name+".ech")
			if !extraHas(p.Extra, "ech-cache") {
				p.Extra = append(p.Extra, "ech-cache: "+echCachePath)
			}
		}
	}
	atomicWrite(filepath.Join(P.Conf, name+".key"), []byte(t.Key+"\n"), 0o600)
	atomicWrite(filepath.Join(P.Conf, name+".yml"), []byte(iranYML(p)), 0o600)
	if echCachePath != "" {
		cdnSeedECHCache(echCachePath, p.SNI, csLast.ECH)
	}
	if autoTok != "" { // kept so auto-test / auto-heal can test again later (bash 3704)
		atomicWrite(filepath.Join(P.Conf, name+".auto"), []byte(autoTok+"\n"), 0o600)
		atSaveResults(name)
		atSaveUse(name)
	}
	if !p2StartUnit(name) && autoTok != "" && strings.Contains(t.Carrier, "+") && atFallback.Carrier != "" {
		Warn("The bond " + t.Carrier + " did not start; using the fastest single carrier instead: " + atFallback.Label)
		if err := autoApply(name, atFallback, nil); err != nil {
			Warn(err.Error())
		} else {
			t.Carrier, t.Rev = atFallback.Carrier, atFallback.Rev
			if p := portOf(atFallback.Peer); t.Rev == "1" && p != "" { // the exit server dials this port
				rports = append(rports, p+"/"+p2Rproto(t.Carrier))
			}
		}
	}
	if t.Carrier == "icmp" && t.Rev == "1" {
		kreplyOffer()
	}
	// the reverse ports open before the link check: Kharej cannot dial until they do
	if len(rports) > 0 {
		p2FWOpen(rports...)
	}
	var newPub []string
	for _, m := range pe.Maps {
		newPub = append(newPub, SpecL(m)+"/"+SpecP(m))
	}
	p2FWOpen(newPub...)
	if !healOn() && healEnable() && NonInteractive {
		Ok("Auto-heal on (Settings, h)")
	}
	linkok := true
	fmt.Fprintln(Stdout)
	if p2WaitLink(name, 25) {
		if err := p2DataCheck(name); err != nil { // alive is only keepalives; a filter can pass those and cut data
			Warn("The link answers, but data did not pass yet (" + err.Error() + "). Check it with Diagnose; a censor may cut longer flows.")
		} else {
			Ok("Connected: data passes")
		}
		for _, c := range atPendingRev { // reverse rows picked next to direct ones: -rev legs, both servers
			if err := bondAddReverse(name, c, func(s string) { Say("  " + s) }); err != nil {
				Warn(c + " reverse: " + err.Error())
				atPicks = slices.DeleteFunc(atPicks, func(l string) bool { return l == c+" reverse" })
				atSaveUse(name)
			}
		}
		atPendingRev = nil
	} else {
		linkok = false
		Err("Not connected yet — running doctor")
		if registered("test_tunnel") {
			runFlow("test_tunnel", name)
		}
	}
	if NonInteractive && linkok && IsPoolList(t.Carrier) && runtime.GOOS == "linux" &&
		fakesni+poolrot+poolbytes == "" && !extraHas(autoExtra, "fake-sni") {
		if t.Rev == "1" {
			Hint("If a censor blocks it: anti-censor is set on the exit server (the side that dials), tunnel page, z.")
		} else {
			Hint("If a censor blocks it: tunnel page, z.")
		}
	}
	if NI.IPv6 && linkok && !IsLink(name) { // --ipv6, or the question both servers' IPv6 led to
		if err := ipv6On(name, ""); err != nil {
			Warn(err.Error())
		}
	}
	if NonInteractive {
		if machineOut() {
			if linkok {
				Say("LINK=up")
			} else {
				Say("LINK=down")
			}
			if !IsLink(name) {
				Say("TUNNEL=" + name)
			}
		}
		return linkok
	}
	return true
}

// extraHas: does the AT_EXTRA line set carry key k ("fake-sni", "sessions", ...)?
func extraHas(extra []string, k string) bool {
	for _, l := range extra {
		if c, _, ok := strings.Cut(l, ":"); ok && strings.TrimSpace(c) == k {
			return true
		}
	}
	return false
}

func p2OptPar(s string) string {
	if s == "" {
		return ""
	}
	return " (" + s + ")"
}

// ipPrivateStr mirrors ip_is_private on an address string (loopback counts).
func ipPrivateStr(s string) bool {
	host, _ := SplitHP(s)
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	ip := net.ParseIP(host)
	return ip != nil && ipPrivate(ip)
}

// sessions_carrier_ok: the engine accepts -sessions > 1 only for one
// udp/tcp/tls/ws/wss/h2/h2c/grpc/gre-tcp/ipip-tcp carrier (not a bond).
func sessionsCarrierOK(c string) bool {
	if strings.Contains(c, "+") {
		return false
	}
	switch c {
	case "udp", "tcp", "tls", "ws", "wss", "h2", "h2c", "grpc", "gre-tcp", "gre-tcp-plain", "ipip-tcp":
		return true
	}
	return false
}

// dropUnusableCounts takes sessions and conns out of NAME's config when its carrier or direction cannot use them. The
// engine exits on a left-over sessions > 1, so call it after every change of carrier or reverse.
func dropUnusableCounts(name string) {
	car := Cfg(name, "carrier")
	if IsReverse(name) || !sessionsCarrierOK(car) {
		_ = UnsetValue(name, "sessions")
	}
	if !IsPoolList(car) && !isKernTun(car) {
		_ = UnsetValue(name, "conns")
	}
}

// p2LastPort: the port of the token peer's first endpoint.
func p2LastPort(peer string) string {
	first := peer
	if i := strings.Index(peer, ","); i >= 0 {
		first = peer[:i]
	}
	_, p := SplitHP(first)
	return p
}

// newTunnelScreen: the dashboard's n menu (bash main_menu case n).
func newTunnelScreen() {
	items := []Item{
		{Key: "k", Label: "Exit server", Desc: "server outside Iran · makes the token"},
		{Key: "i", Label: "Entry server", Desc: "server users connect to · paste the exit token"},
	}
	sel := 0
	if serverSide() == "iran" {
		sel = 1
	}
	// Handoff 4 R7: a paired Iran makes both sides from here first; pasting a token comes second
	var pairs []string
	if serverSide() != "kharej" {
		pairs = pairedIranTunnels()
	}
	if len(pairs) > 0 {
		items = append([]Item{{Key: "b", Label: "On the exit server and here", Desc: "the paired exit server makes it; no token to copy"}}, items...)
		sel = 0
	}
	head := func(w io.Writer) {
		Title(w, "New tunnel", "which side is this server?")
		hintLine(w, "Set up the exit server first; its token sets up the entry server.")
		fmt.Fprintln(w)
	}
	for {
		i, k := Choose(head, items, &sel, []string{"⏎", "pick", "esc", "back"}, 0)
		if i >= 0 {
			k = items[i].Key
		}
		switch k {
		case "b":
			scepterNewBoth(pairs)
			return
		case "k":
			runFlow("wizard_kharej")
			Pause() // keep the token on screen
			return
		case "i":
			runFlow("wizard_iran")
			Pause()
			return
		case "0", "esc", "q", "eof":
			return
		}
	}
}

// wizPorts: the port list just typed in New tunnel on the exit server (scepterWizardCreate); wizardIranWith maps
// the entry side from it instead of asking again (field report 2026-12-04: 18080:19090 came back as 19090).
var wizPorts string

// wizPortsFill adds every item of a "443, 8443:443/udp" list to pe; false (pe untouched) when one does not fit
// here, so the caller falls back to the port page.
func wizPortsFill(pe *portEditor, list string) bool {
	var all []string
	for _, it := range strings.Split(list, ",") {
		items, err := NormSpec(strings.TrimSpace(it))
		if err != nil {
			return false
		}
		all = append(all, items...)
	}
	for _, it := range all {
		if !pe.tryAdd(it, -1) {
			pe.Maps = nil
			return false
		}
	}
	return len(all) > 0
}
