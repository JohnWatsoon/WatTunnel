package mgr

// TTY-free entry points for the web panel (cmd/wattun/panel_backend.go). Each one is the console's own logic
// with the prompts taken out: the panel asks its questions in the browser, then calls these. Nothing here
// prints (AGENTS.md: logic lives in TTY-free functions; managers and panel only call them).

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// KharejCall runs one pairing command through local tunnel VIA. Writes get a fresh id and, when Kharej judges
// it, the current base_seq (one retry when Kharej changed in between). refused is the console's plain-words
// refusal ("Kharej refused it (code N): ...") and is "" on success; err is a channel failure.
func KharejCall(via, cmd string, args map[string]any) (params map[string]any, refused string, err error) {
	p, code, err := kharejCall(via, cmd, args, true)
	switch {
	case err != nil:
		return nil, "", err
	case code == scepterCodeOK:
		return p, "", nil
	case code == scepterCodeUnknownCmd && cmd == "host.procs":
		return p, "This exit server shows its processes from version 5.0.0 on. Update it first.", nil
	}
	return p, KharejRefusal(code, p), nil
}

// kharejRefused is a refusal a caller can tell apart by its code.
type kharejRefused struct {
	code   int
	params map[string]any
}

func (e *kharejRefused) Error() string { return KharejRefusal(e.code, e.params) }

// kharejResend: the commands whose lost answer leaves a tunnel nobody knows about, so they are asked again.
var kharejResend = map[string]bool{"tunnel.create": true, "tunnel.delete": true}

// kharejCall is KharejCall with the answer's code. REROUTE: a command about the very unit this channel rides goes
// through another tunnel to the same exit server.
func kharejCall(via, cmd string, args map[string]any, reroute bool) (map[string]any, int, error) {
	cl, err := scepterDial(via)
	if err != nil {
		return nil, 0, err
	}
	if args == nil {
		args = map[string]any{}
	}
	write := kharejWrites[cmd]
	for try := 0; ; try++ {
		up := false
		if write {
			args["id"] = scepterNewID()
			if _, has := args["ttl_s"]; !has {
				args["ttl_s"] = scepterTTLDefault
			}
			if doc, derr := scepterFetchDoc(cl); derr == nil {
				args["base_seq"], up = doc.StateSeq, true
			}
		}
		res, err := cl.Call(cmd, args)
		if err != nil && up && kharejResend[cmd] && waitPaired(via, kharejResendWait) == nil {
			// the link broke while the exit server worked: the same id gets the answer of the first try, it does not run twice
			res, err = cl.Call(cmd, args)
		}
		if err != nil {
			return nil, 0, err
		}
		if res.Code == scepterCodeStale && try == 0 {
			continue
		}
		if _, self := res.Params["self"]; self && res.Code != scepterCodeOK && reroute { // Kharej never edits the unit this channel rides: use another one
			if alt := otherVia(via); alt != "" {
				return kharejCall(alt, cmd, args, true)
			}
		}
		return res.Params, res.Code, nil
	}
}

var kharejResendWait = 45 * time.Second

var kharejWrites = map[string]bool{"tunnel.create": true, "tunnel.edit": true, "tunnel.delete": true,
	"tunnel.start": true, "tunnel.stop": true, "tunnel.restart": true, "limits.set": true, "limits.reset": true,
	"preset.apply": true, "tunnel.keyrotate": true, "carrier.mute": true, "carrier.change": true, "auto.apply": true,
	"auto.reverse": true, "reverse.address": true, "update.run": true}

// KharejRefusal is scepterCodeErr's text on one line.
func KharejRefusal(code int, p map[string]any) string {
	s := fmt.Sprintf("The exit server refused it (code %d)", code)
	if h := scepterCodeHint(code, p); h != "" {
		s += ": " + h
	}
	if d, _ := p["detail"].(string); d != "" && !strings.Contains(s, d) {
		s += " (Exit server: " + d + ")"
	}
	return s
}

// KharejKeyRotate rotates remote tunnel NAME's key through VIA and rewrites this server's twin of it (the local
// Iran tunnel with the same name that dials the same host), then restarts the twin. local is "" when no twin
// exists here; token is the new token either way (for another Iran server).
func KharejKeyRotate(via, name string) (local, token string, err error) {
	p, refused, err := KharejCall(via, "tunnel.keyrotate", map[string]any{"name": name})
	if err != nil {
		return "", "", err
	}
	if refused != "" {
		return "", "", fmt.Errorf("%s", refused)
	}
	token, _ = p["token"].(string)
	if token == "" {
		return "", "", fmt.Errorf("The exit server rotated the key but sent no token: read it on the exit server's console")
	}
	// the twin: same name and same Kharej host (the console's rule); else the only tunnel here dialing that host
	host := PairHost(via)
	if fileExists(filepath.Join(P.Conf, name+".yml")) && Role(name) == "Iran" && host != "" && PairHost(name) == host {
		local = name
	} else if c := scepterSameHost(host); host != "" && len(c) == 1 {
		local = c[0]
	}
	if local == "" {
		return "", token, nil
	}
	if _, err := scepterRotateLocalToken(local, token); err != nil {
		return local, token, fmt.Errorf("The exit server is on the new key, but rewriting %s here failed: %v", local, err)
	}
	scepterRotMark(local)
	if err := Restart(Unit(local)); err != nil {
		return local, token, fmt.Errorf("%s has the new key but did not restart: %v", local, err)
	}
	return local, token, nil
}

func scepterSameHost(host string) []string {
	var out []string
	for _, n := range ManagedTunnels() {
		if Role(n) == "Iran" && PairHost(n) == host {
			out = append(out, n)
		}
	}
	return out
}

// KharejBackup unpacks a backup.export answer into the verified tarball.
func KharejBackup(p map[string]any) ([]byte, error) {
	docs := scepterLogsOf(p)
	if len(docs) != 1 {
		return nil, fmt.Errorf("The exit server sent %d backup files, want exactly 1", len(docs))
	}
	_, raw, err := scepterParseBackupDoc(docs[0])
	return raw, err
}

// SpeedResult is one direction of the built-in speed test.
type SpeedResult struct {
	Dir     string  `json:"dir"`
	OK      bool    `json:"ok"`
	MBps    float64 `json:"mb_per_s"`
	Seconds float64 `json:"seconds"`
	Error   string  `json:"error,omitempty"`
}

// SpeedTestOnce runs the tunnel's /speedtest one way (dir down|up) with mb megabytes.
func SpeedTestOnce(name, dir string, mb int) (SpeedResult, error) {
	if Role(name) != "Iran" {
		return SpeedResult{}, fmt.Errorf("the speed test runs from the entry side")
	}
	m := Cfg(name, "metrics")
	if m == "" {
		return SpeedResult{}, fmt.Errorf("the speed test needs metrics: in %s.yml", name)
	}
	r, err := fetchSpeedtest(m, dir, mb)
	if err != nil {
		return SpeedResult{}, fmt.Errorf("no answer from the tunnel: %v", err)
	}
	return SpeedResult{Dir: dir, OK: r.OK, MBps: r.MBPerS, Seconds: r.Seconds, Error: r.Error}, nil
}

// SetPorts replaces NAME's port mappings after the console's own validation (NormSpec). Ports hot-reload.
func SetPorts(name string, specs []string) error {
	var maps []string
	for _, s := range specs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		n, err := NormSpec(s)
		if err != nil {
			return fmt.Errorf("%q: %v (examples: 443, 8443:443, 53/udp, 9990/both)", s, err)
		}
		maps = append(maps, n...)
	}
	if len(maps) == 0 {
		return fmt.Errorf("a tunnel needs at least one port")
	}
	role := Role(name)
	oldSet := map[string]bool{}
	if role == "Iran" {
		for _, m := range YmlMaps(name) {
			oldSet[SpecL(m)+"/"+SpecP(m)] = true
		}
	}
	if role == "Iran" && IsPaired(name) { // a new target port must be allowed on Kharej too, or Kharej refuses it
		if err := allowOnKharej(name, maps); err != nil {
			return err
		}
	}
	if err := WritePorts(name, maps); err != nil {
		return err
	}
	if role == "Iran" {
		var opened []string
		seen := map[string]bool{}
		for _, m := range maps {
			spec := SpecL(m) + "/" + SpecP(m)
			if !oldSet[spec] && !seen[spec] {
				seen[spec] = true
				opened = append(opened, spec)
			}
		}
		if len(opened) > 0 {
			p2FWOpen(opened...)
		}
	} else if role == "Kharej" {
		RefreshToken(name)
		for _, h := range autoHelpers(name) {
			_ = WritePorts(h, maps)
		}
	}
	return nil
}

var (
	rePortRate  = regexp.MustCompile(`(?i)^[0-9]+(\.[0-9]+)?((k|m|g|t)?(b|bit|bits|bps)(/s)?|(k|m|g|t))?$`)
	rePortQuota = regexp.MustCompile(`(?i)^[0-9]+(\.[0-9]+)?(k|m|g|t)?b?$`)
)

func validPortRate(s string) bool {
	l := strings.ToLower(strings.TrimSpace(s))
	if l == "" || l == "0" || l == "off" {
		return true
	}
	return rePortRate.MatchString(l)
}

func validPortQuota(s string) bool {
	l := strings.ToLower(strings.TrimSpace(s))
	if l == "" || l == "0" || l == "0b" || l == "off" {
		return true
	}
	return rePortQuota.MatchString(l)
}

// SetPortLimit writes one limits: row (the console's set_port_limit): rate like 10mbit or 5MB, quota like 50G,
// period day|week|month. Empty or 0 rate and quota remove the row. Limits hot-reload.
func SetPortLimit(name, port, rate, quota, period string) error {
	port = strings.TrimSpace(port)
	rate = strings.TrimSpace(rate)
	quota = strings.TrimSpace(quota)
	period = strings.TrimSpace(period)
	pn, err := strconv.Atoi(port)
	if err != nil || pn < 1 || pn > 65535 {
		return fmt.Errorf("port %q is not a valid port (1-65535)", port)
	}
	switch period {
	case "", "day", "week", "month":
	default:
		return fmt.Errorf("period is day, week or month")
	}
	if !validPortRate(rate) {
		return fmt.Errorf("invalid rate %q (use e.g. 10mbit, 500kbit, 5MB, 300k, or 0)", rate)
	}
	if !validPortQuota(quota) {
		return fmt.Errorf("invalid quota %q (use e.g. 50G, 500MB, or 0)", quota)
	}
	if strings.EqualFold(rate, "off") {
		rate = "0"
	}
	if strings.EqualFold(quota, "off") {
		quota = "0"
	}
	f := filepath.Join(P.Conf, name+".yml")
	b, err := os.ReadFile(f)
	if err != nil {
		return err
	}
	if err := atomicWrite(f, []byte(setPortLimitYAML(string(b), port, rate, quota, period)), 0o600); err != nil {
		return err
	}
	if IsAutoKharej(name) {
		autoSyncHelperSettings(name, "")
	}
	return nil
}

// KharejCreate creates tunnel NAME (empty: Kharej picks) on Kharej through VIA, carrying CARRIER and allowing the
// target PORTS ("18999,2000"), and returns its name there and the token for this side. CARRIER "reverse-tcp" (any rpool carrier) makes
// Kharej dial this server instead, on a random free port here, for paths where Iran cannot reach Kharej.
func KharejCreate(via, name, carrier, ports, domain string) (made, token string, err error) {
	return kharejCreateNamed(via, name, carrier, ports, domain)
}

// randRemotePort picks a random high port in 10000..32767 (skipping reserved ranges and already-tried ports) for
// a remote tunnel.create listen bind, so even an older exit server (< 4.5.5) never defaults to :4443 and collides.
func randRemotePort(tried map[int]bool) int {
	for i := 0; i < 200; i++ {
		p := 10000 + randU16()%22768
		if tried[p] || portReserved(p, nil) || (p >= 19700 && p <= 19899) || (p >= 20443 && p <= 20999) {
			continue
		}
		return p
	}
	return 10000 + randU16()%22768
}

// cfRemotePorts returns a shuffled copy of the Cloudflare-proxyable port pool for CDN carrier c (nil if not CDN).
func cfRemotePorts(c string) []int {
	var src []int
	switch c {
	case "wss", "grpc", "h2":
		src = cfHTTPSPorts
	case "ws", "h2c":
		src = cfHTTPPorts
	default:
		return nil
	}
	out := make([]int, len(src))
	off := randU16() % len(src)
	for i := range src {
		out[i] = src[(off+i)%len(src)]
	}
	return out
}

// kharejCreateNamed is KharejCreate plus the tunnel name Kharej actually created (needed when NAME is empty and
// Kharej picked one, so rollback deletes the right remote tunnel).
func kharejCreateNamed(via, name, carrier, ports, domain string) (string, string, error) {
	var params map[string]string
	if domain != "" && (carrier == "auto" || isCDNCar(carrier)) { // 4.0.3 / 4.6.1: Kharej opens CDN ports; an older Kharej ignores sni on server
		params = map[string]string{"sni": domain}
	}
	if carrier == "auto" {
		if params == nil {
			params = map[string]string{}
		}
		autoCreateParams(via, name, params)
	}
	isRev := false
	if rc, ok := strings.CutPrefix(carrier, "reverse-"); ok {
		ip := publicIPNow()
		if !IsRpool(rc) || ip == "" {
			return "", "", fmt.Errorf("reverse needs one of tcp, tls, ws, wss, h2, h2c, grpc, udp and this server's public IP")
		}
		port, err := randOpenPort(p2Rproto(rc), nil)
		if err != nil {
			return "", "", err
		}
		carrier, params, isRev = rc, map[string]string{"reverse": "true", "peer": JoinHP(ip, strconv.Itoa(port))}, true
	}
	if carrier != "auto" {
		switch carrier {
		case "ws", "wss", "h2", "h2c", "grpc":
			if params == nil {
				params = map[string]string{}
			}
			if params["path"] == "" {
				params["path"] = p2RandPath()
			}
		}
	}
	// 4.5.5: direct port-binding carriers get a random high port (never hardcoded :4443) and retry automatically if
	// that port happens to be busy on the exit server (works against both 4.5.5+ and older exit servers).
	// 4.6.1: when a Cloudflare domain is given on a direct CDN carrier, try Cloudflare-proxyable ports first so
	// Cloudflare's orange cloud can reach Kharej even when the exit server is older than 4.6.1.
	autoPort := carrier != "auto" && !isRev && carrierWriteListen(carrier) && params["listen"] == ""
	var cfPorts []int
	if autoPort && domain != "" && isCDNCar(carrier) {
		cfPorts = cfRemotePorts(carrier)
	}
	tried := map[int]bool{}
	var p map[string]any
	var code int
	var err error
	maxAttempts := 6
	if len(cfPorts)+3 > maxAttempts {
		maxAttempts = len(cfPorts) + 3
	}
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if autoPort {
			if params == nil {
				params = map[string]string{}
			}
			var rp int
			if attempt < len(cfPorts) {
				rp = cfPorts[attempt]
			} else {
				rp = randRemotePort(tried)
			}
			tried[rp] = true
			params["listen"] = ":" + strconv.Itoa(rp)
		}
		p, code, err = kharejCall(via, "tunnel.create", scepterCreateArgs(name, carrier, ports, params, 0, ""), true)
		if err != nil {
			return "", "", err
		}
		if autoPort && (code == scepterCodePortBusy || code != scepterCodeOK && strings.Contains(KharejRefusal(code, p), "already bound")) {
			continue
		}
		break
	}
	if code != scepterCodeOK {
		if code == scepterCodeInternal && name != "" {
			// the exit server checks the name first, so a create that failed halfway is ours. Before 5.0.1 it left the
			// half-made tunnel there, and every next try was refused as "already used"
			_, _, _ = kharejCall(via, "tunnel.delete", map[string]any{"name": name, "confirm": name}, false)
		}
		return "", "", &kharejRefused{code, p}
	}
	rname, _ := p["name"].(string)
	if rname == "" {
		rname = name
	}
	cdnHost := ""
	if domain != "" && isCDNCar(carrier) && !isRev {
		cdnHost = domain
	}
	tok := scepterCreatedTokenHost(via, p, params, cdnHost)
	if tok == "" {
		// take Kharej's half back, or it keeps the name and the next try is refused as "already used"
		if rname != "" {
			if _, refused, err := KharejCall(via, "tunnel.delete", map[string]any{"name": rname, "confirm": rname}); err == nil && refused == "" {
				return "", "", fmt.Errorf("The exit server made the tunnel but its token could not be built here; it was deleted on the exit server again")
			}
		}
		return "", "", fmt.Errorf("The exit server made the tunnel but its token could not be built here: read it on the exit server's console (token NAME)")
	}
	return rname, tok, nil
}

// TokenOf is NAME's saved token ("" when there is none).
func TokenOf(name string) string {
	b, _ := os.ReadFile(filepath.Join(P.Conf, name+".token"))
	return strings.TrimSpace(string(b))
}

// KharejPairRotate asks Kharej for a new pairing credential (pair.rotate, the old one stays valid for 5 minutes)
// and attaches it to every local tunnel paired with that host, restarting each so it uses the new one.
func KharejPairRotate(via []string) error {
	if len(via) == 0 {
		return fmt.Errorf("no tunnel to that server")
	}
	p, refused, err := KharejCall(via[0], "pair.rotate", map[string]any{"window_s": 300})
	if err != nil {
		return err
	}
	if refused != "" {
		return fmt.Errorf("%s", refused)
	}
	line, _ := p["watp1"].(string)
	if line == "" {
		return fmt.Errorf("The exit server answered without a new credential")
	}
	for _, n := range via {
		if err := scepterPairTo(n, line); err != nil {
			return fmt.Errorf("%s: %v (the exit server already has the new credential; the old one works for 5 minutes)", n, err)
		}
		if IsActive(Unit(n)) {
			_ = Restart(Unit(n))
		}
	}
	return nil
}

// PairForget turns the pairing channel of a local tunnel off (`pairing: false`, the explicit off switch) and
// restarts it. Kharej keeps its side; it is managed from its own console until a new pairing is attached.
func PairForget(name string) error {
	if err := SetValue(name, "pairing", "false"); err != nil {
		return err
	}
	if IsActive(Unit(name)) {
		return Restart(Unit(name))
	}
	return nil
}

// PanelFirewall opens the panel's new port and, after it, closes the old one (port change from the panel).
func PanelFirewall(open, close int) {
	if open > 0 {
		fwOpen(strconv.Itoa(open) + "/tcp")
	}
	if close > 0 && close != open {
		fwClose(strconv.Itoa(close) + "/tcp")
	}
}

// LatestVersion is the newest release tag ("3.6.1"), read from the releases/latest redirect through the update
// proxy; "" when GitHub cannot be reached.
func LatestVersion() string {
	updateProxyEnv()
	cl := updClient()
	cl.Timeout = 8 * time.Second
	cl.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var r *http.Response
	var err error
	for _, pre := range mirrorCandidates() {
		if r, err = cl.Get(pre + "https://github.com/" + repo() + "/releases/latest"); err == nil {
			if strings.Contains(r.Header.Get("Location"), "/tag/v") {
				break
			}
			r.Body.Close()
			err = fmt.Errorf("no release tag")
		}
		cl.Timeout = 6 * time.Second // the mirrors after a failed direct try
	}
	if err != nil {
		return ""
	}
	r.Body.Close()
	loc := r.Header.Get("Location")
	i := strings.LastIndex(loc, "/tag/v")
	if i < 0 {
		return ""
	}
	return strings.TrimSpace(loc[i+len("/tag/v"):])
}

// PathInfo is one leg of a bonded tunnel as its /stats reports it.
type PathInfo struct {
	Name, RTT, Loss, Share string
	Alive, Muted           bool
}

// BondPaths: the bond mode and the live legs of a tunnel (no legs when it is stopped or has one carrier).
func BondPaths(n string) (mode string, out []PathInfo) {
	for _, c := range tinfo(n).Cars {
		// /stats gives share and loss as fractions; the panel shows percent
		pct := func(v string, prec int) string {
			if v == "" {
				return ""
			}
			return strconv.FormatFloat(parseF(v)*100, 'f', prec, 64)
		}
		out = append(out, PathInfo{Name: c.Name, RTT: c.RTT, Loss: pct(c.Loss, 1), Share: pct(c.Share, 0), Alive: c.Alive == "true", Muted: c.Muted == "true"})
	}
	return orStr(Cfg(n, "bond-mode"), "balanced"), out
}

// GeoLookup asks public IP-location services where ADDR (an IP or a host name) is, through the update proxy.
// Races ipwho.is and ipapi.co in parallel (6 s timeout) and returns the first valid answer so a slow or
// throttled provider does not stall VPS location discovery (4.5.7). Only the address is sent.
func GeoLookup(addr string) (lat, lon float64, cc, city string, err error) {
	ip := addr
	if net.ParseIP(addr) == nil {
		ips, lerr := net.LookupIP(addr)
		if lerr != nil || len(ips) == 0 {
			return 0, 0, "", "", fmt.Errorf("cannot resolve %s", addr)
		}
		ip = ips[0].String()
	}
	updateProxyEnv()
	urls := []string{"https://ipwho.is/" + ip, "https://ipapi.co/" + ip + "/json/"}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	type geoRes struct {
		lat, lon float64
		cc, city string
		err      error
	}
	ch := make(chan geoRes, len(urls))
	for _, u := range urls {
		go func(u string) {
			cl := updClient()
			cl.Timeout = 6 * time.Second
			req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
			if rerr != nil {
				ch <- geoRes{err: rerr}
				return
			}
			r, gerr := cl.Do(req)
			if gerr != nil {
				ch <- geoRes{err: gerr}
				return
			}
			var out struct {
				Success     *bool   `json:"success"` // ipwho.is
				Error       bool    `json:"error"`   // ipapi.co
				Lat         float64 `json:"latitude"`
				Lon         float64 `json:"longitude"`
				CountryCode string  `json:"country_code"`
				City        string  `json:"city"`
			}
			derr := json.NewDecoder(r.Body).Decode(&out)
			r.Body.Close()
			if derr == nil && !out.Error && (out.Success == nil || *out.Success) && out.CountryCode != "" {
				ch <- geoRes{lat: out.Lat, lon: out.Lon, cc: out.CountryCode, city: out.City}
				return
			}
			ch <- geoRes{err: fmt.Errorf("%s gave no location for %s", u[:strings.Index(u[8:], "/")+8], ip)}
		}(u)
	}
	var lastErr error
	for range urls {
		res := <-ch
		if res.err == nil {
			cancel()
			return res.lat, res.lon, res.cc, res.city, nil
		}
		lastErr = res.err
	}
	return 0, 0, "", "", lastErr
}

// otherVia is another running pairing to the same Kharej as VIA ("" none): a tunnel paired over its own unit
// (rws1) cannot have that unit edited through its own channel, but through any other channel it can (4.1.1).
func otherVia(via string) string {
	host := PairHost(via)
	if host == "" {
		return ""
	}
	for _, n := range append(IranLinks(), ManagedTunnels()...) {
		if n != via && Role(n) == "Iran" && (IsLink(n) || IsPaired(n)) && PairHost(n) == host && IsActive(Unit(n)) {
			return n
		}
	}
	return ""
}

// publicIPNow returns the cached public IP, falling back to a live lookup when the background probe
// has not populated the cache yet (fresh CLI invocations).
func publicIPNow() string {
	if ip := PublicIPCached(); ip != "" {
		return ip
	}
	return strings.Trim(p2PublicIP(), "[]")
}

// autoCreateParams adds what an auto tunnel.create tells the exit server about the pair (older exit servers ignore
// both): iranip, so its reverse side dials this server at once (4.1.2), and addr, the address this server reaches
// it at, which the exit server puts in the token when it cannot find its own public IP (a NAT'd host whose
// ipify/ifconfig.me lookup fails: every first tunnel failed there with "Could not detect this server's public IP").
// A carrier test of tunnel VIA over IPv6 has its test tunnel NAME dial back over IPv6 too.
func autoCreateParams(via, name string, params map[string]string) {
	ip := publicIPNow()
	if v4, _ := ip6Pair(via); v4 != "" && slices.ContainsFunc(exitTests(via), func(t exitTest) bool { return t.tunnel == name }) {
		ip = orStr(ip6Here(), ip)
	}
	if ip != "" {
		params["iranip"] = ip
	}
	if h, _, err := net.SplitHostPort(Cfg(via, "peer")); err == nil && h != "" {
		params["addr"] = mainHost(h)
	}
}
