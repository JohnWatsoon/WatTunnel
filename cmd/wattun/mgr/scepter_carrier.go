// Scepter carrier work from the cockpit (3.5.0, plan C.1/C.2). Three flows
// live here, all riding the phase-C RPC (docs/TECHNICAL.md, "remote testing
// and carrier change"; both ends need 3.5.0):
//
//   - the remote carrier test (pair screen): test.open a probe listener of a
//     picked shape on Kharej, measure it from THIS server with the tunnel's
//     existing throw-away client machinery (the atProbe shape), then
//     test.close; the probe also expires on its own at the ttl, and Kharej
//     rate-limits the openings (3 at once, then 1 per 30 s);
//   - the carrier change (remote tunnel page): carrier.change lets Kharej
//     apply, link-check and roll itself back; after its OK this side follows
//     (the Iran-side restart contract): rewrite the local tunnel, restart it,
//     run the link check — reverted when the link stays dead;
//   - the fleet auto-test (pair screen): auto.test triggers the ranking run
//     (async — auto.rows is polled), the ranked table is shown and a row is
//     applied through auto.apply, which routes into the same local follow.
//
// Never fabricated: every number comes from a real measurement or an RPC
// answer; a failed shape says why. Client-side capability gating is UX only —
// Kharej re-checks every command (D3).

package mgr

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// ======================================================================================
// RPC arg shapes and answer parsers (pure; the tests pin them against the
// engine's strictly-typed arg readers in wat/scepter.go).
// ======================================================================================

// scepterTestOpenArgs builds test.open {carrier, ttl, id}. ttl 0 = the engine's
// default (300); the id is lifted by -scepter-call into the command id, so a
// transport retry replays from the journal instead of opening a second probe.
func scepterTestOpenArgs(carrier string, ttl int, id string) map[string]any {
	args := map[string]any{"carrier": carrier, "id": id}
	if ttl > 0 {
		args["ttl"] = ttl
	}
	return args
}

// scepterProbeInfo is the test.open answer: everything a throw-away client
// needs to dial the probe (id, carrier, port, key, ttl; path/metrics when the
// shape has them). JSON numbers arrive as float64.
type scepterProbeInfo struct {
	ID, Carrier, Key, Path, Metrics string
	Port, TTL                       int
}

// scepterParseProbe parses the answer; a missing id, port or key is an error,
// never a half-filled struct that looks dialable.
func scepterParseProbe(p map[string]any) (scepterProbeInfo, error) {
	var pr scepterProbeInfo
	if p == nil {
		return pr, fmt.Errorf("empty test.open answer")
	}
	pr.ID, _ = p["id"].(string)
	pr.Carrier, _ = p["carrier"].(string)
	pr.Key, _ = p["key"].(string)
	pr.Path, _ = p["path"].(string)
	pr.Metrics, _ = p["metrics"].(string)
	pr.Port = int(scepterU64(p["port"]))
	pr.TTL = int(scepterU64(p["ttl"]))
	if pr.ID == "" || pr.Port <= 0 || pr.Key == "" {
		return pr, fmt.Errorf("test.open answer lacks id, port or key")
	}
	return pr, nil
}

// scepterCarrierChangeArgs builds carrier.change {name, carrier, params?,
// base_seq, ttl_s, id}. The carrier never rides inside params — the engine
// refuses the duplicate (the args carrier is authoritative).
func scepterCarrierChangeArgs(name, carrier string, params map[string]string, baseSeq uint64, id string) map[string]any {
	args := map[string]any{"id": id, "name": name, "carrier": carrier,
		"base_seq": baseSeq, "ttl_s": scepterTTLDefault}
	if len(params) > 0 {
		args["params"] = params
	}
	return args
}

// scepterAutoTestArgs builds auto.test {mode?, id}; mode "" = the engine's
// plain catalog (udp, tcp, ws, h2c).
func scepterAutoTestArgs(mode, id string) map[string]any {
	args := map[string]any{"id": id}
	if mode != "" {
		args["mode"] = mode
	}
	return args
}

// scepterAutoApplyArgs builds auto.apply {name, row, base_seq, ttl_s, id};
// row is 1-based, exactly the rank the auto.rows table shows.
func scepterAutoApplyArgs(name string, row int, baseSeq uint64, id string) map[string]any {
	return map[string]any{"id": id, "name": name, "row": row,
		"base_seq": baseSeq, "ttl_s": scepterTTLDefault}
}

// scepterAutoRow is one ranked row of the auto.rows table; rank is the number
// auto.apply names. A failed row carries why and no rate.
type scepterAutoRow struct {
	Rank     int
	Carrier  string
	Port     int
	OK       bool
	DownMbps float64
	Why      string
}

// scepterAutoTable is the auto.rows answer: the stored table of the last (or
// running) fleet run. Rows fill in only when the run reports done.
type scepterAutoTable struct {
	Run, Mode string
	Done      bool
	OK        int
	Rows      []scepterAutoRow
}

// scepterParseAutoRows parses the table; an answer without a rows list is an
// error (an empty list is a valid "nothing measured yet").
func scepterParseAutoRows(p map[string]any) (scepterAutoTable, error) {
	var t scepterAutoTable
	if p == nil {
		return t, fmt.Errorf("empty auto.rows answer")
	}
	t.Run, _ = p["run"].(string)
	t.Mode, _ = p["mode"].(string)
	t.Done, _ = p["done"].(bool)
	t.OK = int(scepterU64(p["ok"]))
	list, ok := p["rows"].([]any)
	if !ok {
		return t, fmt.Errorf("auto.rows answer has no rows list")
	}
	for _, e := range list {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		var r scepterAutoRow
		r.Rank = int(scepterU64(m["rank"]))
		r.Carrier, _ = m["carrier"].(string)
		r.Port = int(scepterU64(m["port"]))
		r.OK, _ = m["ok"].(bool)
		r.DownMbps = scepterF64(m["down_mbps"])
		r.Why, _ = m["why"].(string)
		t.Rows = append(t.Rows, r)
	}
	return t, nil
}

// ======================================================================================
// The local follow: the Iran-side restart contract. After carrier.change (or
// auto.apply) answers OK, the local tunnel is rewritten, restarted and
// link-checked; a dead link offers the revert.
// ======================================================================================

// scepterPeerHost is the Kharej address this tunnel dials (probe tests and the
// follow dial it); "" when the config has no peer.
func scepterPeerHost(name string) string {
	host := ""
	if peer := Cfg(name, "peer"); peer != "" {
		host, _ = SplitHP(peer)
	}
	if Cfg(name, "reverse") != "true" || (host != "" && !ownAddr(host)) {
		return host
	}
	// a reverse tunnel's peer is often this server itself (Kharej dials it) or missing: the Kharej is who dials in
	_, port := SplitHP(Cfg(name, "listen"))
	return reverseDialer(port)
}

// ownAddr: HOST is one of this server's addresses (an interface's, or the public one behind NAT).
func ownAddr(host string) bool {
	if host == PublicIPCached() {
		return true
	}
	as, _ := net.InterfaceAddrs()
	for _, a := range as {
		if ipn, ok := a.(*net.IPNet); ok && ipn.IP.String() == host {
			return true
		}
	}
	return false
}

// envEstablished lists `ss -Htn state established sport = :PORT` (one connection per line, peer address last).
var envEstablished = func(port string) string {
	out, _ := exec.Command("ss", "-Htn", "state", "established", "sport", "=", ":"+port).Output()
	return string(out)
}

// reverseDialer is the remote address of a TCP connection on this server's reverse listen PORT: the Kharej that
// dials it. A udp reverse tunnel has none ("").
func reverseDialer(port string) string {
	if port == "" {
		return ""
	}
	for _, l := range strings.Split(envEstablished(port), "\n") {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		h, _, err := net.SplitHostPort(f[len(f)-1])
		if h = strings.TrimPrefix(h, "::ffff:"); err == nil && net.ParseIP(h) != nil && !ownAddr(h) {
			return h
		}
	}
	return ""
}

// scepterLocalSave is one config key's pre-change value: set=false marks a key
// that was absent (the restore unsets it instead of writing an empty value).
type scepterLocalSave struct {
	key, val string
	set      bool
}

// scepterSaveLocal reads the keys a carrier change touches, before touching them.
func scepterSaveLocal(name string, keys ...string) []scepterLocalSave {
	saved := make([]scepterLocalSave, 0, len(keys))
	for _, k := range keys {
		v := Cfg(name, k)
		saved = append(saved, scepterLocalSave{key: k, val: v, set: v != ""})
	}
	return saved
}

// scepterRestoreLocal writes back what scepterSaveLocal read: atomic like every
// SetValue, and a formerly-absent key is unset rather than emptied.
func scepterRestoreLocal(name string, saved []scepterLocalSave) error {
	for _, s := range saved {
		var err error
		if s.set {
			err = SetValue(name, s.key, s.val)
		} else {
			err = UnsetValue(name, s.key)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// scepterLocalKeys are the keys scepterApplyLocalCarrier may change, for the revert.
var scepterLocalKeys = []string{"carrier", "peer", "path", "sni", "sessions", "conns"}

// scepterApplyLocalCarrier mirrors a carrier.change on the local yml: the
// carrier itself, the peer port from the response's listen (listen is Kharej's
// bind — what Iran dials), and every param that was sent except listen, so
// both sides hold exactly the same keys. A 0 listenPort (raw carriers bind no
// port) leaves the peer alone.
func scepterApplyLocalCarrier(name, carrier string, params map[string]string, listenPort int) error {
	if err := SetValue(name, "carrier", carrier); err != nil {
		return err
	}
	if v4, v6 := ip6Pair(name); v6 != "" && !carrierIPv6(carrier) { // the new carrier is IPv4 only
		if err := SetValue(name, "peer", swapHost(Cfg(name, "peer"), v6, v4)); err != nil {
			return err
		}
	}
	if listenPort > 0 {
		if host := scepterPeerHost(name); host != "" {
			if err := SetValue(name, "peer", JoinHP(host, strconv.Itoa(listenPort))); err != nil {
				return err
			}
		}
	}
	ks := make([]string, 0, len(params))
	for k := range params {
		if k != "listen" { // Kharej-side bind; the local twin dials it, it does not bind it
			ks = append(ks, k)
		}
	}
	sort.Strings(ks)
	for _, k := range ks {
		if err := SetValue(name, k, params[k]); err != nil {
			return err
		}
	}
	dropUnusableCounts(name)
	return nil
}

// The local machine seams: restart and the link verdict. The live forms are
// the systemctl restart and the honest /stats alive wait; the tests stub both.
var (
	scepterRestartTunnel = func(name string) error { return Restart(Unit(name)) }
	scepterWaitAlive     = func(name string, secs int) bool {
		deadline := time.Now().Add(time.Duration(secs) * time.Second)
		for {
			if s, err := statsOf(name); err == nil && get(s, "alive") == "true" {
				return true
			}
			if time.Now().After(deadline) {
				return false
			}
			time.Sleep(time.Second)
		}
	}
)

// scepterRestartAndCheck restarts the local unit and waits for the link —
// the pass-traffic verdict of the restart contract, never assumed.
func scepterRestartAndCheck(name string) bool {
	if err := scepterRestartTunnel(name); err != nil {
		Err("Restart failed: " + err.Error())
		Hint("Run: systemctl restart " + Unit(name))
		return false
	}
	if !scepterWaitAlive(name, 15) {
		Err("No link within 15 s on '" + name + "'.")
		return false
	}
	return true
}

// scepterFollowLocal runs the LOCAL half of a remote carrier change (the
// Iran-side restart contract, docs/TECHNICAL.md): rewrite the local tunnel
// that serves the changed remote one, restart it, let the link check decide.
// Kharej has already switched when this runs and does not roll back for a
// local failure — the revert here restores only the previous local values
// (undoing Kharej's side means running carrier.change back, per the doc).
// True when the local side ended up serving, or when there was no local side
// to change (nothing was touched, nothing to revert).
//
// The follower is identified by its PEER, not by name: a same-named local
// tunnel proves nothing — two paired Kharej can both have a remote "web", and
// rewriting the wrong one redirects it to the wrong host (round-2 finding,
// 2026-11-22). The auto same-name path only fires when the local yml dials the
// pair's own host; anything else goes through the pick screen, which lists
// only tunnels dialing that host and states it.
func scepterFollowLocal(pair, remote, carrier string, params map[string]string, listenPort int) bool {
	host := PairHost(pair)
	local := remote
	if !fileExists(filepath.Join(P.Conf, local+".yml")) || Role(local) != "Iran" ||
		(host != "" && PairHost(local) != host) {
		// The cockpit may serve remote tunnels whose Iran side lives on another
		// server or under another name: ask which local tunnel follows, esc = none.
		local = pickTunnel("Follow the change locally",
			"the local tunnel that dials "+orStr(host, "this pair's exit server")+" (now "+carrier+")",
			func(n string) bool { return Role(n) == "Iran" && (host == "" || PairHost(n) == host) })
		if local == "" {
			Warn("No local tunnel changed — the exit server's '" + remote + "' is on " + carrier + ".")
			Hint("Its entry side lives elsewhere or under another name; point it at the new shape there.")
			return true
		}
	}
	saved := scepterSaveLocal(local, scepterLocalKeys...)
	if err := scepterApplyLocalCarrier(local, carrier, params, listenPort); err != nil {
		Err("Rewriting " + local + ".yml failed: " + err.Error())
		Hint("Exit server's '" + remote + "' is on " + carrier + "; fix the file by hand or change it back there.")
		return false
	}
	fmt.Fprintln(Stdout)
	Hint("Restarting " + Unit(local) + " — the entry side follows the change…")
	if !scepterRestartAndCheck(local) {
		Hint("Exit server's '" + remote + "' stays on " + carrier + " — change its carrier back to undo it there.")
		if Confirm("Revert "+local+" to its previous settings and restart?", true) {
			if err := scepterRestoreLocal(local, saved); err != nil {
				Err("Revert write failed: " + err.Error())
				return false
			}
			if err := scepterRestartTunnel(local); err != nil {
				Err("Revert restart failed: " + err.Error())
				Hint("Run: systemctl restart " + Unit(local))
				return false
			}
			Ok("Reverted — " + local + " is back on " + orStr(Cfg(local, "carrier"), "?") + ".")
			if !scepterWaitAlive(local, 15) {
				// the verdict is separate from the revert: the restore is done
				// either way, and a dead link on the old carrier is a fact to show
				Hint("The restored config does not link either — check the tunnel page for why.")
			}
		}
		return false
	}
	Ok("Link is up — " + local + " follows on " + carrier + ".")
	scepterACVerdict(local)
	return true
}

// scepterVerdictBusy keeps one auto-verdict at a time (the rate limit the owner
// directive asks for: ONE verdict per change, never overlapping runs).
var scepterVerdictBusy atomic.Bool

// scepterCanDesync gates the auto-verdict's fake-SNI rows (the desync layer
// needs Linux CAP_NET_RAW, like the icmp carrier — elsewhere every row would
// fail and print a misleading verdict); a var so tests can arm it.
var scepterCanDesync = isLinuxHost

// slicesContainStr: membership in a string slice (scepterACVerdict's carrier gate).
func slicesContainStr(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

// scepterACVerdict — owner directive (2026-11-22, zero extra manual steps):
// after a carrier.change follow succeeds, the fast-preset anti-censor verdict
// runs automatically and its result is shown — no "your call" step. The run is
// the existing --test fast machinery (atPreset=fast: throw-away client probes,
// rst/synrst x the three fast SNIs, ranked table), cut to the changed carrier:
// the plan is synthesized from the tunnel's own shape, so nothing is asked and
// nothing is applied — the verdict only reports.
func scepterACVerdict(n string) {
	// Gates: fake-SNI rows need Linux (CAP_NET_RAW, like the icmp carrier —
	// elsewhere every row would fail and print a misleading verdict); the
	// verdict belongs to the dialing end (Iran, since reverse follows keep
	// their own flows); one SNI-capable pool carrier with a dialable port.
	// Anything else: silent skip — the fleet auto-test and the tunnel page (z)
	// remain the surfaces.
	if !scepterVerdictBusy.CompareAndSwap(false, true) {
		Warn("Anti-censor verdict skipped: one is already running.")
		return
	}
	defer scepterVerdictBusy.Store(false)
	if !scepterCanDesync() || Role(n) != "Iran" || IsReverse(n) {
		return
	}
	cr, peer := Cfg(n, "carrier"), Cfg(n, "peer")
	if strings.Contains(cr, "+") {
		return // bonds rank through the fleet auto-test
	}
	if !slicesContainStr(strings.Fields(autoVarAnti), cr) {
		return
	}
	_, port := SplitHP(peer)
	if port == "" {
		return
	}
	key := pskOf(mustRead(filepath.Join(P.Conf, n+".key")))
	if key == "" {
		return
	}
	fmt.Fprintln(Stdout)
	Hint("Anti-censor verdict (fast preset) on " + cr + " — probe rows x rst/synrst, about 2-5 min.")
	// save/restore the shared at_* state the run touches; av/ar are reset by
	// autoVariants itself, like every other caller of this machinery
	savedPreset, savedQuiet, savedSkip, savedAct, savedStop, savedGSkip :=
		atPreset, atQuiet, atSkip, atAct, atStop, atGSkip
	defer func() {
		atPreset, atQuiet, atSkip, atAct, atStop, atGSkip =
			savedPreset, savedQuiet, savedSkip, savedAct, savedStop, savedGSkip
	}()
	atPreset, atQuiet, atSkip, atAct, atStop, atGSkip = "verdict", false, "", "", false, ""
	defer autoTest(Token{
		Peer: peer,
		Key:  key,
		Path: orStr(Cfg(n, "path"), "/wat"),
		SNI:  Cfg(n, "sni"),
		Icmp: Cfg(n, "icmp-type"),
		Auto: "d=" + cr + ":" + port,
	})()
	plain := -1
	for i := range av {
		if av[i].Kind == "d" && av[i].Car == cr && !avAnti(av[i]) {
			plain = i
		}
	}
	rank := autoRefine(atRank(av, ar, ""))
	if len(rank) == 0 {
		Warn("Verdict: no probe row passed (the tunnel itself links — judge on the tunnel page, z).")
		return
	}
	atTable(Stdout, av, ar, rank, atMB, atSecs)
	w := av[rank[0]]
	switch {
	case plain >= 0 && ar[plain].OK && !avAnti(w):
		Ok("Verdict: the plain shape passes; fastest row " + w.Label + ".")
	case plain >= 0 && ar[plain].OK:
		Ok(fmt.Sprintf("Verdict: the plain shape passes; fake-SNI row %q outruns it — arm that on the tunnel page (z) if filtering appears.", w.Label))
	case avAnti(w):
		Warn(fmt.Sprintf("Verdict: the plain probe failed but %q passes — a filtering signal; arm it on the tunnel page (z).", w.Label))
	default:
		Warn("Verdict: no plain or fake-SNI probe passed (the tunnel itself links — judge on the tunnel page, z).")
	}
}

// ======================================================================================
// The remote carrier test (pair screen): test.open → measure → test.close.
// ======================================================================================

// scepterProbeShapes: the shapes a probe listener can serve — one carrier, no
// bonds, no raw sockets; a probe must be a thing a throw-away client can dial
// from Iran (docs/TECHNICAL.md).
var scepterProbeShapes = []struct{ name, desc string }{
	{"udp", "fastest and lowest latency, if UDP passes"},
	{"tcp", "plain TCP, if TCP passes"},
	{"tls", "TCP that looks like a normal HTTPS site"},
	{"ws", "WebSocket without TLS"},
	{"wss", "WebSocket over TLS; works behind a CDN"},
	{"h2", "HTTP/2"},
	{"h2c", "HTTP/2 without TLS"},
	{"grpc", "gRPC, for CDNs that allow it"},
}

// pickProbeCarrier: the probe shape list — a cut of pickCarrier holding only
// the shapes test.open can serve a listener for.
func pickProbeCarrier(head func(io.Writer)) string {
	items := make([]Item, len(scepterProbeShapes))
	for i, s := range scepterProbeShapes {
		items[i] = Item{Label: s.name, Desc: s.desc}
	}
	sel := 0
	for {
		i, k := Choose(head, items, &sel, []string{"⏎", "pick", "1-9", "quick pick", "esc", "cancel"}, 0)
		switch {
		case i >= 0:
			return scepterProbeShapes[i].name
		case k == "esc" || k == "q" || k == "eof":
			return ""
		}
	}
}

// vPortOpt is vPort with an explicit empty = "leave it": the carrier-change
// prompt keeps Kharej's current bind, and the create wizard's "empty = carrier
// default" wants the same (vPort itself refuses empty, which stranded that
// default).
func vPortOpt(s string) bool {
	if s == "" {
		return true
	}
	return vPort(s)
}

// vProbeTTL: the probe lifetime, pre-clamped to the engine's bounds (10..3600;
// empty = the engine's 300 default). The engine clamps again either way.
func vProbeTTL(s string) bool {
	if s == "" {
		return true
	}
	if !isDigits(s) {
		Err("Seconds, digits only.")
		return false
	}
	if n := atoi(s); n < 10 || n > 3600 {
		Err("The engine clamps the ttl to 10..3600 s.")
		return false
	}
	return true
}

// probeSpeedtest runs the probe client's down speed test — 4 MB over 4
// streams, the same measurement the engine's own probe core runs.
func probeSpeedtest(mp int) (float64, bool, string) {
	resp, err := httpClient.Get(speedtestURLStreams(fmt.Sprintf("127.0.0.1:%d", mp), "down", 4, 4))
	if err != nil {
		return 0, false, "speedtest: " + err.Error()
	}
	defer resp.Body.Close()
	var r speedtestResult
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r); err != nil {
		return 0, false, "speedtest: " + err.Error()
	}
	if !r.OK {
		return 0, false, "speedtest failed: " + orStr(r.Error, "unknown error")
	}
	return r.MBPerS, true, ""
}

// scepterProbeMeasureLive drives the LOCAL half of a remote probe test with
// the tunnel's existing test machinery (the atProbe shape: spawnClient
// adapter, /stats alive wait, one down speedtest). The throw-away client dials
// the probe listener on Kharej's public address with the probe's own one-time
// key (delivered inside the session AEAD).
func scepterProbeMeasureLive(pair string, pr scepterProbeInfo) (float64, bool, string) {
	host := scepterPeerHost(pair)
	if host == "" {
		return 0, false, "no peer address in " + pair + ".yml"
	}
	mp := envFreeMetricsPort()
	dmap, ok := atFreePort(mp+1, map[int]bool{mp: true})
	if !ok {
		return 0, false, "no free test port"
	}
	args := []string{
		"-mode", "client", "-carrier", pr.Carrier, "-key", pr.Key,
		"-peer", net.JoinHostPort(host, strconv.Itoa(pr.Port)),
	}
	if pr.Path != "" { // the answer carries the shared default path for the http shapes
		args = append(args, "-path", pr.Path)
	}
	// the engine refuses a client without any -map: a loopback-only dummy
	// mapping publishes nothing (the atProbe shape)
	args = append(args, "-map", fmt.Sprintf("%d:1@127.0.0.1", dmap),
		"-metrics", "127.0.0.1:"+strconv.Itoa(mp))
	proc, err := envSpawnClient(args, "")
	if err != nil {
		return 0, false, "client spawn: " + err.Error()
	}
	defer proc.Kill()
	if !atWaitAlive(mp, 15) {
		return 0, false, "no link in 15 s"
	}
	return probeSpeedtest(mp)
}

// scepterProbeMeasure is the seam the screen calls; the tests stub it (the
// live form spawns the real throw-away client).
var scepterProbeMeasure = scepterProbeMeasureLive

// scepterProbeTest runs one remote carrier test on the pair (plan C.1). The
// probe is closed after the answer either way; a close that fails says the ttl
// expiry covers it. // shortcut: one measurement per probe — reopen for
// another; the probe rate limit (3 at once, 1 per 30 s) is the ceiling
func scepterProbeTest(pair string, cl ScepterClient, caps ScepterCaps) {
	if !caps.Has(CapManage) {
		Warn("The probe test needs the 'manage' capability on the pairing line.")
		return
	}
	Page("Probe carrier test", pair)
	GradBand(Stdout, uiW()) // the screen's one bright moment
	Hint("Opens a probe listener on the exit server for one shape, measures it from here with")
	Hint("a throw-away client, closes it. Probes are rate-limited per pair (3 at once,")
	Hint("then 1 per 30 s) and expire on their own at the ttl.")
	host := scepterPeerHost(pair)
	if host == "" {
		fmt.Fprintln(Stdout)
		Err("No peer address in " + pair + ".yml — the probe test dials the exit server from here.")
		return
	}
	if IsReverse(pair) { // honest heads-up, not a refusal: some reverse paths still dial fine
		Warn("This tunnel is reverse — a probe dialed from here may not reach the exit server.")
	}
	head := func(w io.Writer) { Title(w, "Probe carrier test", pair+" · dials "+host+" · test.open") }
	cr := pickProbeCarrier(head)
	if cr == "" {
		return
	}
	if !AskOK("Probe ttl seconds (empty = 300; the engine clamps 10..3600)", "", vProbeTTL) {
		return
	}
	ttl := 0
	if ReplyV != "" {
		ttl = atoi(ReplyV)
	}
	fmt.Fprintln(Stdout)
	Hint("test.open " + cr + " — the exit server writes a throw-away server unit and reports what to dial.")
	res, ok := scepterActSpin(cl, "test.open", scepterTestOpenArgs(cr, ttl, scepterNewID()))
	if !ok {
		return
	}
	pr, err := scepterParseProbe(res.Params)
	if err != nil {
		Warn(err.Error())
		return
	}
	probeRows := []string{
		KV(9, "id", pr.ID),
		KV(9, "shape", pr.Carrier+" :"+strconv.Itoa(pr.Port)),
		KV(9, "ttl", strconv.Itoa(pr.TTL)+"s"),
	}
	if pr.Path != "" {
		probeRows = append(probeRows, KV(9, "path", pr.Path))
	}
	Panel(Stdout, "Probe on exit server", probeRows...)
	fmt.Fprintln(Stdout)
	Hint("Measuring from here with the throw-away client — waiting for the link, then 4 MB down.")
	var down float64
	var okM bool
	var why string
	scepterSpin("measuring "+cr, func() { down, okM, why = scepterProbeMeasure(pair, pr) })
	if okM {
		// the engine's mb_per_s is decimal-MB (bytes/1e6/s), so bytes/s = down*1e6
		// exactly; Rate renders it in the manager's one unit system (Human/Rate,
		// 1024-based) — the digits move (12.5 → 11.9 MB/s) but the measurement
		// does not, and every other rate on the manager reads from the same system
		Ok(fmt.Sprintf("Link up · down %s (%.0f Mbps, 4 MB, 4 streams)", Rate(down*1e6), down*8))
	} else {
		Err("Probe test failed: " + why)
	}
	fmt.Fprintln(Stdout)
	// "probe", not "id": the -scepter-call CLI lifts a top-level args["id"] as the command id and
	// deletes it, so the probe id would never reach the engine (lane H finding, fixed 2026-11-22).
	if _, okC := scepterAct(cl, "test.close", map[string]any{"probe": pr.ID}); okC {
		Ok("Probe closed — nothing was left on the exit server.")
	} else {
		Hint(fmt.Sprintf("The probe expires on its own at ttl %d s.", pr.TTL))
	}
}

// ======================================================================================
// The carrier change (remote tunnel page): carrier.change → the local follow.
// ======================================================================================

// scepterRemoteCarrierChange drives carrier.change on remote tunnel NAME and
// then the local follow (the Iran-side restart contract). Needs the manage
// capability (Kharej re-checks; the gate here is UX only).
func scepterRemoteCarrierChange(pair string, cl ScepterClient, caps ScepterCaps, name string, baseSeq uint64) bool {
	if !caps.Has(CapManage) {
		Warn("Changing the carrier needs the 'manage' capability on the pairing line.")
		return false
	}
	head := func(w io.Writer) { Title(w, "Carrier of "+name, "on exit server "+pair) }
	Page("Carrier change", name+" · on exit server "+pair)
	GradBand(Stdout, uiW()) // the screen's one bright moment
	Hint("The exit server patches its yml, restarts the unit and link-checks the new shape;")
	Hint("a failure rolls the exit server back before the answer. After an OK this tunnel")
	Hint("follows: rewrite, restart, link check — reverted if the link stays dead.")
	fmt.Fprintln(Stdout)
	cr := pickCarrier(false, head)
	if cr == "" {
		return false
	}
	params := map[string]string{}
	if carrierWriteListen(cr) {
		if !AskOK("Listen port on the exit server (empty = keep the current bind)", "", vPortOpt) {
			return false
		}
		if ReplyV != "" {
			params["listen"] = ":" + ReplyV // all-interfaces bind, the yml's ":PORT" form
		}
	}
	switch cr {
	case "ws", "wss", "h2", "h2c", "grpc":
		// the same-named local tunnel's path keeps the change continuous; a
		// fresh path is the default when there is no local twin to read
		if !AskOK("URL path", orStr(Cfg(name, "path"), p2RandPath()), vPath) {
			return false
		}
		params["path"] = ReplyV
	}
	switch cr {
	case "tls", "wss", "h2", "grpc":
		if v := Ask("SNI (empty = none)", Cfg(name, "sni")); v != "" {
			params["sni"] = v
		}
	}
	var sum wizSummary
	sum.add("Tunnel", name+" (on exit server "+pair+")")
	sum.add("Carrier", cr)
	ks := make([]string, 0, len(params))
	for k := range params {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	for _, k := range ks {
		sum.add(k, params[k])
	}
	Box(Stdout, "Summary", sum...)
	fmt.Fprintln(Stdout)
	if !Confirm("Change the carrier on the exit server now?", true) {
		Warn("Cancelled.")
		return false
	}
	res, ok := scepterRun(cl, "carrier.change", func(seq uint64, id string) map[string]any {
		return scepterCarrierChangeArgs(name, cr, params, seq, id)
	}, baseSeq)
	if !ok || res.Code != scepterCodeOK {
		return false // scepterRun printed the outcome; Kharej rolled itself back if it tried
	}
	newCar, _ := res.Params["carrier"].(string)
	if newCar == "" {
		newCar = cr
	}
	lp := int(scepterU64(res.Params["listen"]))
	Ok("Exit server switched '" + name + "' to " + newCar + " (its link check passed).")
	return scepterFollowLocal(pair, name, newCar, params, lp)
}

// ======================================================================================
// The fleet auto-test (pair screen): auto.test → poll auto.rows → apply a row.
// ======================================================================================

// scepterFleetAuto triggers a fleet ranking run on the pair and opens the
// ranked table. The run is async (about a minute); a second trigger while one
// runs answers already_running, which is surfaced, not an error.
func scepterFleetAuto(pair string, cl ScepterClient, caps ScepterCaps, doc scepterDoc) {
	if !caps.Has(CapManage) {
		Warn("The fleet auto-test needs the 'manage' capability on the pairing line.")
		return
	}
	Page("Fleet auto-test", pair+" · what the exit server can serve")
	GradBand(Stdout, uiW()) // the screen's one bright moment
	Hint("The exit server opens one probe per shape, measures what it can SERVE and ranks the")
	Hint("table (plain: udp tcp ws h2c · tls adds tls wss h2 grpc). The DPI verdict")
	Hint("stays here: probe-test the winner from the entry server. A run takes about a minute;")
	Hint("rate-limited per pair: 2 at once, then 1 per 60 s.")
	fmt.Fprintln(Stdout)
	MenuLine(Stdout, "p", "plain shapes", "t", "tls shapes too", "0", "cancel")
	fmt.Fprintf(Stdout, "  %s▸%s ", CYN, RST)
	k, _, ok := KeyRead(0)
	if !ok || k == "0" || k == "esc" {
		return
	}
	mode := ""
	switch k {
	case "t":
		mode = "tls"
	case "p":
	default:
		Hint("Press p, t or 0.")
		Pause()
		return
	}
	fmt.Fprintln(Stdout)
	res, ok := scepterActSpin(cl, "auto.test", scepterAutoTestArgs(mode, scepterNewID()))
	if !ok {
		return
	}
	run, _ := res.Params["run"].(string)
	if b, _ := res.Params["already_running"].(bool); b {
		Warn("Run " + orStr(run, "?") + " is already going — showing its table.")
	} else {
		Ok(fmt.Sprintf("Run %s started (%d shape(s), about a minute).",
			orStr(run, "?"), int(scepterU64(res.Params["shapes"]))))
	}
	scepterAutoWait(cl)
	scepterAutoRowsView(pair, cl, caps, doc)
}

// scepterAutoWait polls auto.rows until the run reports done; esc or q skips
// the wait (the table view shows the partial state anyway). Each poll prints
// one spinner frame ahead of the status line — a frame per 2 s poll, motion
// that follows the data (anim off: frame 0 every poll, byte-stable).
func scepterAutoWait(cl ScepterClient) {
	fmt.Fprintln(Stdout)
	Hint("Waiting for the exit server's results — esc to skip the wait.")
	var sp Spinner
	for i := 0; i < 150; i++ { // 150 x 2 s: a run takes ~1 min; the ceiling bounds a wedged channel
		res, err := cl.Call("auto.rows", nil)
		if err != nil {
			Warn("channel: " + err.Error())
			return
		}
		if res.Code != scepterCodeOK {
			scepterCodeErr("auto.rows", res)
			return
		}
		t, err := scepterParseAutoRows(res.Params)
		if err != nil {
			Warn(err.Error())
			return
		}
		if t.Done {
			return
		}
		Say("  " + GRY + sp.Frame() + " run " + orStr(t.Run, "?") + " in progress (" + orStr(t.Mode, "?") + " shapes)…" + RST)
		k, _, ok := KeyRead(2 * time.Second)
		if !ok || k == "esc" || k == "q" {
			return
		}
	}
	Warn("Still running after 5 min — the table view shows the state so far.")
}

// scepterAutoRowsView shows the ranked table and applies a picked row through
// auto.apply + the local follow; r re-reads the table while the run fills it.
func scepterAutoRowsView(pair string, cl ScepterClient, caps ScepterCaps, doc scepterDoc) {
	sel := 0
	var t scepterAutoTable
	fetch := func() bool {
		res, err := cl.Call("auto.rows", nil)
		if err != nil {
			Warn("channel: " + err.Error())
			return false
		}
		if res.Code != scepterCodeOK {
			scepterCodeErr("auto.rows", res)
			return false
		}
		t, err = scepterParseAutoRows(res.Params)
		if err != nil {
			Warn(err.Error())
			return false
		}
		return true
	}
	if !fetch() {
		Pause()
		return
	}
	fills := map[int]*Fill{} // per-row eased meters, alive across the redraws
	for {
		items := make([]Item, len(t.Rows))
		// the fleet's own fastest row is the bar scale — an honest relative
		// meter (nothing invented: every fill is that row's share of the best
		// measured rate), eased across redraws by a Fill (anim off: snap)
		best := 0.0
		for _, r := range t.Rows {
			if r.OK && r.DownMbps > best {
				best = r.DownMbps
			}
		}
		for i, r := range t.Rows {
			desc := "port " + strconv.Itoa(r.Port) + " · "
			if r.OK {
				rel := 0.0
				if best > 0 {
					rel = r.DownMbps / best
				}
				f, seen := fills[i]
				if !seen {
					f = NewFill(0)
					fills[i] = f
				}
				desc += GradBar(f.Step(rel), 1, 10) + " " + Rate(r.DownMbps*1e6/8) + " down"
			} else {
				desc += "failed: " + orStr(r.Why, "no reason")
			}
			items[i] = Item{Label: fmt.Sprintf("%d · %s", r.Rank, r.Carrier), Desc: desc}
		}
		head := func(w io.Writer) { scepterAutoHead(w, pair, t, len(doc.Tunnels)) }
		i, k := Choose(head, items, &sel, []string{"⏎", "apply", "r", "refresh", "esc", "back"}, time.Second)
		switch {
		case i >= 0 && i < len(t.Rows):
			scepterAutoApplyRow(pair, cl, doc, t.Rows[i])
			fetch() // the table may have moved under the apply
		case k == "tick" || k == "move":
			continue
		case k == "r":
			if !fetch() {
				return
			}
		case k == "eof":
			return
		default:
			return
		}
	}
}

// scepterAutoHead draws the table header: the run, its progress and the honest
// "no rows yet" when the run has not filled the table. The band is the view's
// one bright moment; the table state sits in a KV row (quiet chrome).
func scepterAutoHead(w io.Writer, pair string, t scepterAutoTable, tunnels int) {
	Title(w, "Fleet auto-test", pair+" · run "+orStr(t.Run, "?")+" · "+orStr(t.Mode, "plain"))
	GradBand(w, uiW())
	status := "done"
	if !t.Done {
		status = "in progress"
	}
	fmt.Fprintln(w, "  "+KV(11, "Table", fmt.Sprintf("%s · %d/%d shape(s) served", status, t.OK, len(t.Rows))))
	if len(t.Rows) == 0 {
		hintLine(w, "No rows yet — the run fills the table as shapes are measured.")
	}
	if tunnels == 0 {
		hintLine(w, "No tunnels on this exit server to apply a row to (create one first).")
	}
	fmt.Fprintln(w)
}

// scepterAutoApplyRow pushes one ranked row through auto.apply (Kharej's
// carrier.change path: link check + rollback there) and then the local follow.
// A failed row applies only on an explicit no — the rank order puts failures
// last for a reason.
func scepterAutoApplyRow(pair string, cl ScepterClient, doc scepterDoc, r scepterAutoRow) {
	if !r.OK && !Confirm(fmt.Sprintf("Row %d failed (%s) — apply it anyway?", r.Rank, orStr(r.Why, "no reason")), false) {
		return
	}
	def := ""
	if len(doc.Tunnels) == 1 {
		def = doc.Tunnels[0].Name // the common one-tunnel fleet: no typing
	}
	fmt.Fprintln(Stdout)
	if !AskOK("Apply to remote tunnel", def, vScepterName) {
		return
	}
	name := ReplyV
	fmt.Fprintln(Stdout)
	res, ok := scepterRun(cl, "auto.apply", func(seq uint64, id string) map[string]any {
		return scepterAutoApplyArgs(name, r.Rank, seq, id)
	}, doc.StateSeq)
	if !ok || res.Code != scepterCodeOK {
		return // printed
	}
	carrier, _ := res.Params["carrier"].(string)
	if carrier == "" {
		carrier = r.Carrier // the ops echo the carrier; the row is the fallback
	}
	lp := int(scepterU64(res.Params["listen"]))
	Ok(fmt.Sprintf("Row %d applied on the exit server: '%s' is on %s (its link check passed).", r.Rank, name, carrier))
	scepterFollowLocal(pair, name, carrier, nil, lp)
}

// scepterCarrierFromLocal is the local tunnel page's [c] Carrier row on a PAIRED
// Iran tunnel (owner live-test feedback, 2026-11-23): the old flow dead-ended with
// "Kharej fixed this type when it made the token" — but the pairing is exactly the
// licence to change it remotely. One keypress now opens the remote carrier change
// (Kharej patches its side, link-checks, rolls back on failure, then the local
// follow rewrites this tunnel and re-checks the link). False when nothing ran
// (unreachable pair, missing capability, or the user cancelled the prompts).
func scepterCarrierFromLocal(n string) bool {
	cl, err := scepterDial(n)
	if err != nil {
		Warn(err.Error())
		Hint("Until the pair answers, the old way works: on the exit server make a new tunnel, paste its token here (tunnel page, t).")
		return false
	}
	helloErr := ""
	var hello map[string]any
	if h, e := cl.Call("scepter.hello", nil); e != nil {
		helloErr = e.Error()
	} else if h.Code != scepterCodeOK {
		helloErr = scepterCodeHint(h.Code, h.Params)
	} else {
		hello = h.Params
	}
	caps := scepterPairCaps(n, hello, helloErr)
	var seq uint64
	if doc, derr := scepterFetchDoc(cl); derr == nil {
		seq = doc.StateSeq
	}
	return scepterRemoteCarrierChange(n, cl, caps, n, seq)
}
