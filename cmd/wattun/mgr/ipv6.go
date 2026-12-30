package mgr

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/JohnWatsoon/WatTunnel/internal/sysutil"
)

// The IPv6 switch (5.0.2). A tunnel's link moves between the exit server's IPv4 and IPv6 address, and back by itself
// when IPv6 stops working. NAME.ip6 on the entry server holds "IPV4 IPV6" of the exit server while the link is on IPv6:
// servers are told apart by address, so everything that asks which exit server a tunnel reaches still gets the IPv4 one.
// On the exit server NAME.raddr holds the entry server's IPv4 address while a reverse tunnel dials its IPv6 one.

// carrierIPv6: can carrier C cross IPv6? icmp, ptcp, spray and the raw IP carriers are IPv4 only.
func carrierIPv6(c string) bool {
	c = strings.TrimSuffix(c, "-rev")
	return c != "" && c != "ptcp" && c != "spray" && !IsRawCarrier(c)
}

func isIPv6(h string) bool {
	ip := net.ParseIP(strings.Trim(h, "[]"))
	return ip != nil && ip.To4() == nil
}

func ip6File(n string) string { return filepath.Join(P.Conf, n+".ip6") }

// ip6Pair is the exit server's two addresses while NAME's link is on IPv6, "" "" while it is not.
func ip6Pair(n string) (v4, v6 string) {
	if f := strings.Fields(mustRead(ip6File(n))); len(f) == 2 {
		return f[0], f[1]
	}
	return "", ""
}

// IPv6On: N's link dials the exit server's IPv6 address, by the switch or by hand.
func IPv6On(n string) bool {
	_, v6 := ip6Pair(n)
	return v6 != "" || !IsReverse(n) && isIPv6(hostOf(Cfg(n, "peer")))
}

// ip6Note is why auto-heal switched NAME back to IPv4, shown under the switch until it is used again.
func ip6Note(n string) string { return strings.TrimSpace(mustRead(ip6File(n) + "off")) }

func setIP6Pair(n, v4, v6, note string) {
	_ = os.Remove(ip6File(n) + "off")
	if v6 != "" {
		_ = atomicWrite(ip6File(n), []byte(v4+" "+v6+"\n"), 0o600)
		return
	}
	_ = os.Remove(ip6File(n))
	if note != "" {
		_ = atomicWrite(ip6File(n)+"off", []byte(note+"\n"), 0o600)
	}
}

// mainHost is the address an exit server is known by: its IPv4 one when H is the IPv6 one of a switched tunnel.
func mainHost(h string) string {
	if !isIPv6(h) {
		return h
	}
	fs, _ := filepath.Glob(filepath.Join(P.Conf, "*.ip6"))
	for _, f := range fs {
		if v4, v6 := ip6Pair(strings.TrimSuffix(filepath.Base(f), ".ip6")); v6 == h {
			return v4
		}
	}
	return h
}

// lockIPv6 allows one switch of N at a time and tells heal that one is running. The kernel drops the lock when the
// switch's process dies, so what a killed one left behind is seen as that.
func lockIPv6(n string) (func(), error) {
	unlock, ok := lockTest(n + ".ip6")
	if !ok {
		return nil, fmt.Errorf("IPv6 of %s is being switched already", n)
	}
	return unlock, nil
}

// swapHost replaces host FROM by TO in a peer value ("host:port", a bare host, or a comma list).
func swapHost(val, from, to string) string {
	parts := strings.Split(val, ",")
	for i, p := range parts {
		if h, port := SplitHP(strings.TrimSpace(p)); h == from {
			parts[i] = JoinHP(to, port)
		}
	}
	return strings.Join(parts, ",")
}

// ip6Swap moves the legs of NAME that can use IPv6 from address FROM to TO and tells how many lines changed. A leg that
// is IPv4 only keeps its address, and so does the "peer" line when such a leg dials it.
func ip6Swap(n, from, to string) (int, error) {
	keep, move := map[string]bool{}, map[string]bool{}
	for _, c := range strings.Split(Cfg(n, "carrier"), "+") {
		k := "peer-" + c
		if Cfg(n, k) == "" {
			k = "peer"
		}
		if carrierIPv6(c) {
			move[k] = true
		} else {
			keep[k] = true
		}
	}
	f, done := filepath.Join(P.Conf, n+".yml"), 0
	b, err := os.ReadFile(f)
	if err != nil {
		return 0, err
	}
	lines := strings.Split(string(b), "\n")
	for i, l := range lines {
		k := yamlKey(l)
		if !move[k] || keep[k] {
			continue
		}
		if v := swapHost(Cfg(n, k), from, to); v != Cfg(n, k) {
			lines[i] = k + ": " + v
			done++
		}
	}
	if done == 0 {
		return 0, nil
	}
	return done, atomicWrite(f, []byte(strings.Join(lines, "\n")), 0o600)
}

// ip6Tidy forgets the switch once nothing of N dials the IPv6 address any more: another carrier or address was chosen.
// A reverse tunnel's file says nothing about that; healIPv6 asks its exit server.
func ip6Tidy(n string) {
	_, v6 := ip6Pair(n)
	if v6 == "" || IsReverse(n) {
		return
	}
	for _, l := range strings.Split(mustRead(filepath.Join(P.Conf, n+".yml")), "\n") {
		if k := yamlKey(l); (k == "peer" || strings.HasPrefix(k, "peer-")) && swapHost(Cfg(n, k), v6, "") != Cfg(n, k) {
			return
		}
	}
	setIP6Pair(n, "", "", "")
}

// ip6Tok puts the exit server's IPv6 address into NAME's test plan while the switch is on. The token on disk keeps the
// address the exit server gave.
func ip6Tok(n string, t Token) Token {
	if _, v6 := ip6Pair(n); v6 != "" && t.Peer != "" {
		t.Peer = swapHost(t.Peer, hostOf(t.Peer), v6)
		if NI.NoCDN {
			t.SNI = ""
		}
	}
	return t
}

// IPv6State is what the panel and the manager show under "IPv6".
type IPv6State struct {
	Link  bool   `json:"link"`            // the link to the exit server is on IPv6
	Why   string `json:"why,omitempty"`   // why it cannot be switched, "" = it can
	Test  bool   `json:"test,omitempty"`  // switching on needs a carrier test: this carrier is IPv4 only
	Note  string `json:"note,omitempty"`  // auto-heal switched it off, and why
	Here  string `json:"here,omitempty"`  // this server's IPv6 address
	Users string `json:"users,omitempty"` // the IPv6 address users can connect to: the ports listen on it without any switch
	Warn  string `json:"warn,omitempty"`  // what users on IPv6 get past
}

// IPv6Of is entry tunnel N's IPv6 state, nil for the other side and for a pairing link. It asks no other server.
func IPv6Of(n string) *IPv6State {
	if Role(n) != "Iran" || IsLink(n) {
		return nil
	}
	_, v6 := ip6Pair(n)
	st := &IPv6State{Link: v6 != "", Note: ip6Note(n), Here: ip6Here()}
	// 0.0.0.0 and :: are the same to the engine: both take IPv4 and IPv6
	if b := strings.Trim(Cfg(n, "bind"), `[]"`); b == "" || b == "0.0.0.0" || b == "::" {
		st.Users = st.Here
		if st.Here != "" && len(iranFWRules()) > 0 {
			st.Warn = "The Iran-only firewall covers IPv4 only: over IPv6 the ports are open to every country."
		}
	}
	host, _ := SplitHP(strings.SplitN(Cfg(n, "peer"), ",", 2)[0])
	switch {
	case st.Link:
	case cdnTunnelP(n):
		st.Why = "This tunnel goes through Cloudflare, so the exit server's own address does not matter."
	case !IsReverse(n) && isIPv6(host):
		st.Link, st.Why = true, "It was made with the exit server's IPv6 address."
	case st.Here == "":
		st.Why = "This server has no IPv6 address."
	}
	st.Test = !st.Link && !slices.ContainsFunc(strings.Split(Cfg(n, "carrier"), "+"), carrierIPv6)
	return st
}

// exitIPv6 asks N's exit server for its IPv6 address ("" = it has none).
func exitIPv6(n string) (string, error) {
	hello := func(via string) (ScepterResult, error) {
		cl, err := scepterDial(via)
		if err != nil {
			return ScepterResult{}, err
		}
		return cl.Call("scepter.hello", nil)
	}
	r, err := hello(n)
	if err != nil {
		if v := otherVia(n); v != "" {
			r, err = hello(v)
		}
	}
	if err != nil {
		return "", fmt.Errorf("the exit server did not answer: %v", err)
	}
	h, _ := r.Params["host"].(map[string]any)
	ip, ok := h["ip6"].(string)
	if !ok {
		return "", fmt.Errorf("the exit server is older than 5.0.2 and does not tell its IPv6 address: update it first")
	}
	return ip, nil
}

var (
	ip6Restart = func(n string) error { return Restart(Unit(n)) }
	ip6Link    = waitLink
	ip6Test    = autoTestCmd
	ip6Here    = sysutil.PublicIPv6
	ip6Probe   = sysutil.ProbeLocalIPv6
)

func setOrUnsetSrcIP(n, v string) {
	if v == "" {
		UnsetValue(n, "src-ip")
	} else {
		SetValue(n, "src-ip", v)
	}
}

// pickWorkingIPv6 chooses an explicit IPv6 src-ip if given, or probes all local
// IPv6 addresses in parallel against target so broken DHCPv6/SLAAC addresses
// are skipped automatically.
func pickWorkingIPv6(prev, target string) string {
	if raw := strings.Trim(strings.TrimSpace(NI.SrcIP), "[]"); raw != "" {
		if ip := net.ParseIP(raw); ip != nil && ip.To4() == nil {
			return ip.String()
		}
	}
	if isIPv6(prev) {
		return prev
	}
	if ip6Probe == nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, r := range ip6Probe(ctx, target) {
		if r.OK && isIPv6(r.IP) {
			return r.IP
		}
	}
	return ""
}

// ipv6On moves N's link to IPv6. ADDR is the exit server's IPv6 address, "" = ask the exit server. On any failure the
// tunnel is back where it was.
func ipv6On(n, addr string) error {
	unlock, err := lockIPv6(n)
	if err != nil {
		return err
	}
	defer unlock()
	st := IPv6Of(n)
	switch {
	case st == nil:
		return fmt.Errorf("'%s' is not an entry tunnel: switch IPv6 on the entry server", n)
	case st.Link:
		Ok(n + " is on IPv6 already.")
		return nil
	case st.Why != "":
		return fmt.Errorf("%s", st.Why)
	}
	addr = strings.Trim(addr, "[]")
	if addr == "" {
		if addr, err = exitIPv6(n); err != nil {
			return err
		}
		if addr == "" {
			return fmt.Errorf("the exit server has no IPv6 address, so the link stays on IPv4")
		}
	}
	if !isIPv6(addr) {
		return fmt.Errorf("%s is not an IPv6 address", addr)
	}
	addr = net.ParseIP(addr).String()
	old := PairHost(n)
	if old == "" {
		return fmt.Errorf("the exit server's IPv4 address is not known, so there would be no way back: wait until %s is up and try again", n)
	}
	prevSrc := Cfg(n, "src-ip")
	if !IsReverse(n) {
		useSrc := pickWorkingIPv6(prevSrc, addr)
		if useSrc != "" && useSrc != prevSrc {
			Hint("Using working local IPv6 " + useSrc + " ...")
			setOrUnsetSrcIP(n, useSrc)
		} else if useSrc == "" && prevSrc != "" && !isIPv6(prevSrc) {
			// Clear an IPv4 src-ip so dialing the IPv6 peer can bind IPv6.
			setOrUnsetSrcIP(n, "")
		}
	}
	setIP6Pair(n, old, addr, "")
	back := func(err error) error {
		_, _ = ip6Swap(n, addr, old)
		setOrUnsetSrcIP(n, prevSrc)
		setIP6Pair(n, "", "", "")
		return err
	}
	if st.Test {
		return ipv6ByTest(n, old, addr, back)
	}
	if IsReverse(n) {
		if err := reverseAddress(n, ip6Here()); err != nil {
			return back(err)
		}
		_, _ = ip6Swap(n, old, addr) // the yml's peer is only a note on a reverse tunnel; no restart for it
		Ok(n + " is on IPv6. The exit server connects to " + ip6Here() + ".")
		return nil
	}
	if moved, err := ip6Swap(n, old, addr); err != nil || moved == 0 {
		if err == nil {
			err = fmt.Errorf("%s.yml has no line with the exit server's address %s that only carriers with IPv6 use", n, old)
		}
		return back(fmt.Errorf("nothing changed: %v", err))
	}
	Hint("Connecting to " + addr + " ...")
	if err := ip6Restart(n); err != nil || !ip6Link(n, 25) {
		_ = back(nil)
		_ = ip6Restart(n)
		if ip6Link(n, 25) {
			return fmt.Errorf("no connection over IPv6 (%s), so %s is back on IPv4 and works as before", addr, n)
		}
		return fmt.Errorf("no connection over IPv6 (%s). %s is back on IPv4 and still connecting", addr, n)
	}
	Ok(n + " is on IPv6 (" + addr + ", RTT " + LinkRTT + " ms).")
	return nil
}

// ipv6ByTest: N's carrier is IPv4 only, so a carrier test over IPv6 picks one that is not.
func ipv6ByTest(n, old, addr string, back func(error) error) error {
	Hint(Cfg(n, "carrier") + " works on IPv4 only, so the other carriers are tested over IPv6 and the fastest one is used. That takes a few minutes; " + n + " keeps running.")
	savedNon, savedVerify, savedNI := NonInteractive, atVerify, NI
	NonInteractive, atVerify = true, true
	NI.Test, NI.Pick, NI.NoCDN = orStr(NI.Test, "normal"), orStr(NI.Pick, "best"), true
	err := ip6Test(n)
	NonInteractive, atVerify, NI = savedNon, savedVerify, savedNI
	if v4, _ := ip6Pair(n); err == nil && (v4 == "" || !slices.ContainsFunc(strings.Split(Cfg(n, "carrier"), "+"), carrierIPv6)) {
		err = fmt.Errorf("the test did not move it to another carrier")
	}
	if err == nil && IsReverse(n) {
		err = reverseAddress(n, ip6Here())
	}
	if err != nil {
		return back(fmt.Errorf("no carrier works over IPv6 here, so %s stays on IPv4: %v", n, err))
	}
	Ok(n + " is on IPv6 (" + addr + ") over " + Cfg(n, "carrier") + ".")
	return nil
}

// ipv6Off moves N's link back to IPv4. NOTE is auto-heal's reason: then a tunnel that does not come up on IPv4 either
// goes back to IPv6, since IPv6 was not what broke it.
func ipv6Off(n, note string) error {
	unlock, err := lockIPv6(n)
	if err != nil {
		return err
	}
	defer unlock()
	old, addr := ip6Pair(n)
	if addr == "" {
		if st := IPv6Of(n); st != nil && st.Link {
			return fmt.Errorf("%s There is no IPv4 address to go back to: change the exit server's address on the tunnel's page", st.Why)
		}
		Ok(n + " is on IPv4 already.")
		return nil
	}
	if IsReverse(n) {
		ip := publicIPNow()
		if !isIPv4(ip) {
			return fmt.Errorf("this server's IPv4 address is not known yet, try again in a minute")
		}
		if err := reverseAddress(n, ip); err != nil {
			return fmt.Errorf("%s stays on IPv6: %v", n, err)
		}
		_, _ = ip6Swap(n, addr, old)
		setIP6Pair(n, "", "", note)
		Ok(n + " is on IPv4.")
		return nil
	}
	prevSrc := Cfg(n, "src-ip")
	if isIPv6(prevSrc) {
		setOrUnsetSrcIP(n, "")
	}
	if _, err := ip6Swap(n, addr, old); err != nil {
		setOrUnsetSrcIP(n, prevSrc)
		return err
	}
	if err := ip6Restart(n); err != nil {
		return err
	}
	up := ip6Link(n, 25)
	if !up && note != "" {
		_, _ = ip6Swap(n, old, addr)
		setOrUnsetSrcIP(n, prevSrc)
		_ = ip6Restart(n)
		return fmt.Errorf("%s does not connect over IPv4 either, so it stays on IPv6", n)
	}
	setIP6Pair(n, "", "", note)
	if !up {
		return fmt.Errorf("%s is on IPv4 again but not connected yet", n)
	}
	Ok(n + " is on IPv4 (RTT " + LinkRTT + " ms).")
	return nil
}

// askIPv6 asks, before the carrier test, whether a new tunnel to VIA's exit server should link over IPv6, and leaves the
// answer in NI.IPv6. It asks only when both servers have IPv6.
func askIPv6(via string) {
	if NonInteractive || NI.IPv6 || ip6Here() == "" {
		return
	}
	if ip, err := exitIPv6(via); err != nil || ip == "" {
		return
	}
	fmt.Fprintln(Stdout)
	NI.IPv6 = Confirm("Both servers have IPv6. Use it for the link between them?", false)
}

// ipv6Page is the tunnel page's "IPv6" entry (key 6).
func ipv6Page(n string) {
	st := IPv6Of(n)
	if st == nil {
		return
	}
	Page("IPv6", n)
	_ = ipv6Cmd(n, "", "")
	fmt.Fprintln(Stdout)
	what, ask := "on", "Move the link to the exit server to IPv6?"
	switch {
	case st.Link && st.Why == "":
		what, ask = "off", "Go back to IPv4?"
	case st.Why != "":
		Pause()
		return
	case st.Test:
		Hint(Cfg(n, "carrier") + " works on IPv4 only, so this starts a carrier test over IPv6 (a few minutes).")
	default:
		Hint("Open connections drop for a few seconds. If IPv6 does not connect, the tunnel goes back to IPv4 by itself.")
	}
	if Confirm(ask, false) {
		if err := ipv6Cmd(n, what, ""); err != nil {
			Err(err.Error())
		}
	}
	Pause()
}

// ipv6Cmd: ipv6 NAME [on|off] [ADDR]. "fallback" is auto-heal's own form of off.
func ipv6Cmd(n, what, arg string) error {
	switch {
	case what == "":
		st := IPv6Of(n)
		if st == nil {
			return fmt.Errorf("'%s' is not an entry tunnel", n)
		}
		Say("  Link to the exit server: " + map[bool]string{true: "IPv6", false: "IPv4"}[st.Link])
		if s := joinNonEmpty(st.Note, " ", st.Why); s != "" {
			Hint(s)
		}
		Say("  Users connect over:      " + map[bool]string{true: "IPv4, and IPv6 at " + st.Users, false: "IPv4"}[st.Users != ""])
		if st.Warn != "" {
			Warn(st.Warn)
		}
		return nil
	case what == "on":
		return ipv6On(n, arg)
	case what == "off":
		return ipv6Off(n, "")
	case what == "fallback":
		err := ipv6Off(n, "Auto-heal went back to IPv4 on "+time.Now().Format("2 Jan 15:04")+": the link over IPv6 stopped working.")
		if err == nil {
			envLogger("wattun-heal", n+" is back on IPv4: its IPv6 link stopped working")
		}
		return err
	}
	return fmt.Errorf("usage: %s ipv6 NAME [on|off] [the exit server's IPv6 address]", P.Self)
}

// ---- reverse tunnels: the exit server dials, so it is the side that moves ----

var (
	reversePoll = 3 * time.Second
	reverseWait = 150 * time.Second // the exit server's own limit: 20 s for its lock, 45 s to link, 45 s to go back
)

// reverseAddress asks N's exit server to dial this server at IP and waits until it says how that went. The exit server
// checks the link and goes back by itself, so a failure needs nothing from here.
func reverseAddress(n, ip string) error {
	if ip == "" {
		return fmt.Errorf("this server's own address is not known")
	}
	twin := KharejTwin(n, nil)
	call := func(args map[string]any) (map[string]any, int, error) {
		args["name"] = twin
		p, code, err := kharejCall(n, "reverse.address", args, true)
		if err == nil && code != scepterCodeNotFound {
			return p, code, nil
		}
		if v := otherVia(n); v != "" { // N's own link is down while the exit server moves it
			return kharejCall(v, "reverse.address", args, true)
		}
		return p, code, err
	}
	p, code, err := call(map[string]any{"ip": ip})
	switch {
	case err != nil:
		return fmt.Errorf("the exit server did not answer, nothing changed: %v", err)
	case code == scepterCodeUnknownCmd:
		return fmt.Errorf("this is a reverse tunnel, so the exit server has to move it, and that needs 5.0.2 there: update the exit server first")
	case code != scepterCodeOK:
		return fmt.Errorf("%s", KharejRefusal(code, p))
	}
	Hint("The exit server now tries " + ip + " (up to 2 minutes; it goes back by itself if that does not connect) ...")
	last := "still trying"
	for end := time.Now().Add(reverseWait); time.Now().Before(end); {
		time.Sleep(reversePoll)
		p, code, err := call(map[string]any{})
		if err != nil {
			last = err.Error()
			continue
		} else if code != scepterCodeOK {
			last = KharejRefusal(code, p)
			continue
		} else if pending, _ := p["pending"].(bool); pending {
			last = "still trying"
			continue
		}
		if at, _ := p["ip"].(string); net.ParseIP(ip).Equal(net.ParseIP(at)) {
			return nil
		}
		return fmt.Errorf("the exit server cannot reach this server at %s, so it went back to the old address", ip)
	}
	return fmt.Errorf("the exit server did not come back within %d s: %s", int(reverseWait.Seconds()), last)
}

// ReverseDials is the entry server's address in a reverse tunnel's exit config, read through GET. All legs dial the one
// entry server, so any of them tells it.
func ReverseDials(get func(key string) string) string {
	if get("reverse") != "true" {
		return ""
	}
	for _, k := range []string{"peer", "peer-icmp", "peer-udp", "peer-tcp", "peer-tls", "peer-ws", "peer-wss", "peer-h2", "peer-h2c", "peer-grpc"} {
		if h, _ := SplitHP(strings.TrimSpace(get(k))); h != "" {
			return h
		}
	}
	return ""
}

// reverseUnit is the half of exit tunnel N that dials the entry server.
func reverseUnit(n string) string {
	if fileExists(filepath.Join(P.Conf, n+"-r.yml")) {
		return n + "-r"
	}
	return n
}

// reverseMove is the exit server's part of reverse.address, run as its own process because it restarts the link that
// asked for it. NAME.raddr.moving was written by the command and stands until the outcome is certain.
func reverseMove(n, ip string) error {
	defer os.Remove(filepath.Join(P.Conf, n+".raddr.moving"))
	timeSleep(1500) // the answer to the entry server leaves first
	if !mgrLockWait(20 * time.Second) {
		return fmt.Errorf("another job is running here")
	}
	u := reverseUnit(n)
	old := ReverseDials(func(k string) string { return Cfg(u, k) })
	if old == "" {
		return fmt.Errorf("'%s' is not a reverse tunnel", n)
	}
	to := func(ip, from string) error {
		if u != n {
			return autoIP(n, ip)
		}
		if _, err := ip6Swap(u, from, ip); err != nil {
			return err
		}
		return ip6Restart(u)
	}
	err := to(ip, old)
	if err == nil && !ip6Link(u, 45) {
		err = fmt.Errorf("no link")
	}
	if err != nil {
		_ = to(old, ip)
		_ = ip6Link(u, 45)
		return fmt.Errorf("%s does not reach the entry server at %s (%v), so it dials %s again", n, ip, err, old)
	}
	noteReverseMove(n, old, ip)
	envLogger("wattun-auto", n+" dials the entry server at "+ip+" now (was "+old+")")
	return nil
}

// noteReverseMove keeps the entry server's IPv4 address OLD while exit tunnel N dials an IPv6 one, for healIPv6.
func noteReverseMove(n, old, ip string) {
	f := filepath.Join(P.Conf, n+".raddr")
	if isIPv4(ip) {
		_ = os.Remove(f)
	} else if isIPv4(old) {
		_ = atomicWrite(f, []byte(old+"\n"), 0o600)
	}
}

// healIPv6 runs with every heal pass. On the exit server: a reverse tunnel whose IPv6 link stays down for 6 checks tries
// the IPv4 address again. On the entry server (SLOW pass): it follows an exit server that did so.
func healIPv6(slow bool) {
	up := func(x string) bool { m := linkStats(x); return m != nil && get(m, "alive") == "true" }
	fs, _ := filepath.Glob(filepath.Join(P.Conf, "*.raddr"))
	for _, f := range fs {
		n := strings.TrimSuffix(filepath.Base(f), ".raddr")
		u, down := reverseUnit(n), filepath.Join(P.Run, n+".raddr.down")
		if !IsActive(Unit(u)) || up(u) || up(n) { // up(n): the entry server uses the direct half
			_ = os.Remove(down)
			continue
		}
		c := readInt(down) + 1
		writeInt(down, c)
		if c >= 6 {
			_ = os.Remove(down)
			envLogger("wattun-heal", n+": no link over IPv6 for "+fmt.Sprint(c)+" checks, trying the entry server's IPv4 address")
			healSpawn(filepath.Join(P.Run, n+".raddr.try"), 15*time.Minute, P.Prefix+"-raddr-"+n, nil, "reverse-address", n, strings.TrimSpace(mustRead(f)))
		}
	}
	if !slow {
		return
	}
	fs, _ = filepath.Glob(filepath.Join(P.Conf, "*.ip6"))
	for _, f := range fs {
		n := strings.TrimSuffix(filepath.Base(f), ".ip6")
		if !fileExists(filepath.Join(P.Conf, n+".yml")) {
			_ = os.Remove(f)
			continue
		}
		unlock, err := lockIPv6(n)
		if err != nil {
			continue // a switch is running: its file is right only at the end
		}
		if !IsReverse(n) {
			ip6Tidy(n) // a switch that was killed during its carrier test left the file behind
		} else if up(n) {
			followReverse(n)
		}
		unlock()
	}
}

// followReverse switches entry tunnel N off IPv6 when its exit server dials this server's IPv4 address.
func followReverse(n string) {
	at := make(chan string, 1)
	go func() {
		p, code, err := kharejCall(n, "reverse.address", map[string]any{"name": KharejTwin(n, nil)}, true)
		if pending, _ := p["pending"].(bool); err != nil || code != scepterCodeOK || pending {
			at <- ""
			return
		}
		ip, _ := p["ip"].(string)
		at <- ip
	}()
	select {
	case ip := <-at:
		if isIPv4(ip) {
			v4, v6 := ip6Pair(n)
			_, _ = ip6Swap(n, v6, v4)
			setIP6Pair(n, "", "", "The link is back on IPv4: the exit server could not reach this server over IPv6.")
			envLogger("wattun-heal", n+" is back on IPv4: the exit server could not reach this server over IPv6")
		}
	case <-time.After(10 * time.Second): // a link that just died answers after minutes, and heal holds the manager's lock
	}
}
