package mgr

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Bonds: the Bonding screen, and bond auto-retest (F10), which re-tests the carriers of a
// bond on a schedule and adds one back when it works again. The retest setting lives in
// the NAME.bondretest sidecar, never in NAME.yml: the engine rejects unknown keys.

func init() {
	Register("bond_retest_job", func(a ...string) int { return b2rc(bondRetestJob(arg(a, 0))) })
	Register("bonding_menu", func(a ...string) int { bondingMenu(arg(a, 0)); return 0 })
	Register("bond_mode_cmd", func(a ...string) int { return errRC(bondModeSet(arg(a, 0), arg(a, 1))) })
	Register("bond_del_rev", func(a ...string) int { return errRC(bondDelReverse(arg(a, 0), arg(a, 1))) })
	Register("bond_add_rev", func(a ...string) int {
		return errRC(bondAddReverse(arg(a, 0), arg(a, 1), func(s string) { Say("  " + s) }))
	})
}

// revLegBases are the carriers that have a -rev leg (engine 4.1.2): the pool carriers.
var revLegBases = []string{"tcp", "tls", "ws", "wss", "h2", "h2c", "grpc"}

// bondAliveWait is how long bondAddReverse waits for the new leg to come up before it rolls back.
var bondAliveWait = 60 * time.Second

// bondRestart restarts tunnel N (a var so tests run without systemd).
var bondRestart = func(n string) error { return Restart(Unit(n)) }

// bondAddReverse adds carrier C to paired entry tunnel N as a reverse leg (C-rev, engine 4.1.2): this server
// listens on a random free port and the exit server dials it, while the legs already in the tunnel keep the
// session up. Both ends are written (the exit server through the pairing), and both are put back when the leg
// is not alive within bondAliveWait. Before 4.5.1 this needed hand-written YAML on both servers (owner report
// 2026-12-05: "the useful feature ... not accessible").
func bondAddReverse(n, c string, say func(string)) error {
	if Role(n) != "Iran" {
		return fmt.Errorf("%s is not an entry tunnel: a reverse leg is added on the entry server, where the exit server dials in", n)
	}
	if !slices.Contains(revLegBases, c) {
		return fmt.Errorf("a reverse leg can be %s", strings.Join(revLegBases, ", "))
	}
	if Cfg(n, "reverse") == "true" {
		return fmt.Errorf("%s is a reverse tunnel already: every leg is dialed by the exit server; add a carrier to it instead", n)
	}
	if !IsPaired(n) {
		return fmt.Errorf("%s is not paired with its exit server, so its other end cannot be changed from here; pair it first (Servers, Add an exit server)", n)
	}
	leg := c + "-rev"
	cr := Cfg(n, "carrier")
	for _, existing := range strings.Split(cr, "+") {
		base := CarrierLegBase(strings.TrimSuffix(existing, "-rev"))
		if base != "" && !CanBond(base) {
			return fmt.Errorf("%s uses %s, which is a direct single-carrier transport and cannot bond or take a reverse leg; switch to a bondable carrier (%s, udp, icmp) first", n, base, strings.Join(revLegBases, ", "))
		}
	}
	if slices.Contains(strings.Split(cr, "+"), leg) {
		return fmt.Errorf("%s already has the leg %s", n, leg)
	}
	ip := p2PublicIP() // not cachedPublicIP: its once-only cache would pin whatever answered first
	if ip == "" {
		return fmt.Errorf("this server's public address is not known yet (the exit server needs it to dial in); try again in a minute")
	}
	if v := engineVer(); !verGE(v, "4.1.2") {
		return fmt.Errorf("this server runs wattun %s; a reverse leg needs 4.1.2 or newer on both servers: update first", v)
	}
	doc, err := scepterFetchDocOr(n)
	if err != nil {
		return fmt.Errorf("the exit server did not answer, nothing changed: %v", err)
	}
	if !verGE(doc.Ver, "4.1.2") {
		return fmt.Errorf("the exit server runs wattun %s; a reverse leg needs 4.1.2 or newer there: update it first (Servers, Update)", orStr(doc.Ver, "an old version"))
	}
	twin := KharejTwin(n, nil)
	kcar := ""
	for _, t := range doc.Tunnels {
		if t.Name == twin {
			kcar = t.Carrier
		}
	}
	if twin == "" || kcar == "" {
		return fmt.Errorf("the exit server has no tunnel matching %s, nothing changed", n)
	}
	port, err := envRandOpenPort("tcp", nil)
	if err != nil {
		return fmt.Errorf("no free port here for the exit server to dial in")
	}
	ps := fmt.Sprint(port)
	say(fmt.Sprintf("The exit server dials %s:%s for the %s leg (a random free port; opened in the firewall).", ip, ps, leg))
	// the exit server may still carry this leg from an earlier switch that left it behind: appending it again
	// wrote "...+tcp-rev+tcp-rev", which the engine refuses, and the exit tunnel stopped (field, 4.5.2). Re-point
	// the old leg instead; the undo takes it out, since this side never listened for it.
	kNew, kUndo := kcar+"+"+leg, kcar
	if kl := strings.Split(kcar, "+"); slices.Contains(kl, leg) {
		kNew, kUndo = kcar, strings.Join(slices.DeleteFunc(kl, func(x string) bool { return x == leg }), "+")
	}
	// the exit server first, while the pairing channel is surely up; it keeps dialing until this side listens
	if _, refused, err := KharejCall(n, "tunnel.edit", map[string]any{"name": twin,
		"set": map[string]string{"carrier": kNew, "peer-" + leg: JoinHP(ip, ps)}}); err != nil || refused != "" {
		return fmt.Errorf("the exit server did not take the change, nothing changed: %v%s", err, refused)
	}
	undoThere := func() (string, error) {
		_, refused, err := KharejCall(n, "tunnel.edit", map[string]any{"name": twin, "set": map[string]string{"carrier": kUndo}, "drop": []string{"peer-" + leg}})
		return refused, err
	}
	say("The exit server takes it. Opening the leg on this side ...")
	p2FWOpen(ps + "/tcp")
	// ws, wss, h2, h2c and grpc dial a URL path, and the exit server uses its own: a tunnel switched to a carrier
	// without one (udp hop) had no path line, so this side listened on /wat and every handshake missed (field, 4.5.1)
	if c != "tcp" && c != "tls" && Cfg(n, "path") == "" {
		if p := tokPath(n); p != "" {
			SetValue(n, "path", p)
		}
	}
	SetValue(n, "listen-"+leg, "\":"+ps+"\"")
	counts := scepterSaveLocal(n, "sessions", "conns")
	SetValue(n, "carrier", cr+"+"+leg)
	dropUnusableCounts(n) // a bond runs one session
	if err := bondRestart(n); err != nil {
		_ = scepterRestoreLocal(n, counts)
		bondRevUndoHere(n, leg, cr, ps)
		undoThere()
		return fmt.Errorf("%s did not restart; both servers put back: %v", n, err)
	}
	say(fmt.Sprintf("Waiting up to %d s for the %s leg to come up ...", int(bondAliveWait.Seconds()), leg))
	for end := time.Now().Add(bondAliveWait); time.Now().Before(end); time.Sleep(3 * time.Second) {
		for _, x := range tinfo(n).Cars {
			if x.Name == leg && x.Alive == "true" {
				say("The " + leg + " leg is up: " + n + " now runs on " + Cfg(n, "carrier") + ".")
				return nil
			}
		}
	}
	refused, err := undoThere()
	_ = scepterRestoreLocal(n, counts)
	bondRevUndoHere(n, leg, cr, ps)
	why := fmt.Sprintf("the exit server could not reach %s:%s (a firewall in front of this server, or the path blocks that direction)", ip, ps)
	if err != nil || refused != "" {
		return fmt.Errorf("%s. This side is put back, but the exit server did not take the undo (%v%s): remove %s from its carrier there", why, err, refused, leg)
	}
	return fmt.Errorf("%s. Both servers are put back as they were", why)
}

// bondDelReverse takes reverse leg LEG out of paired entry tunnel N, on the exit server first, then here.
func bondDelReverse(n, leg string) error {
	legs := strings.Split(Cfg(n, "carrier"), "+")
	if !strings.HasSuffix(leg, "-rev") || !slices.Contains(legs, leg) || len(legs) < 2 {
		return fmt.Errorf("%s has no reverse leg %s to remove next to another leg", n, leg)
	}
	doc, err := scepterFetchDocOr(n)
	if err != nil {
		return fmt.Errorf("the exit server did not answer, nothing changed: %v", err)
	}
	twin := KharejTwin(n, nil)
	for _, t := range doc.Tunnels {
		if t.Name != twin {
			continue
		}
		kl := slices.DeleteFunc(strings.Split(t.Carrier, "+"), func(l string) bool { return l == leg })
		if len(kl) > 0 {
			if _, refused, err := KharejCall(n, "tunnel.edit", map[string]any{"name": twin,
				"set": map[string]string{"carrier": strings.Join(kl, "+")}, "drop": []string{"peer-" + leg}}); err != nil || refused != "" {
				return fmt.Errorf("the exit server did not take the change, nothing changed: %v%s", err, refused)
			}
		}
	}
	port := strings.Trim(portOf(Cfg(n, "listen-"+leg)), `"`)
	bondRevUndoHere(n, leg, strings.Join(slices.DeleteFunc(legs, func(l string) bool { return l == leg }), "+"), port)
	return nil
}

func bondRevUndoHere(n, leg, cr, port string) {
	SetValue(n, "carrier", cr)
	UnsetValue(n, "listen-"+leg)
	p2FWClose(port + "/tcp")
	_ = bondRestart(n)
}

const bondRetestBudgetMB = 20 // traffic budget of one run, .manager.conf key bondretest-budget

func isBond(c string) bool { return strings.Contains(c, "+") }

// bondRetestVisible: the setting belongs on a bonded Iran client.
func bondRetestVisible(role, car string) bool { return role == "Iran" && isBond(car) }

// bondRetestOK normalizes a schedule: off, 30m, 1h, 6h or daily-offpeak ("" = refused).
func bondRetestOK(v string) string {
	switch strings.ToLower(v) {
	case "off", "0", "none", "never":
		return "off"
	case "30m", "30min", "half-hour":
		return "30m"
	case "1h", "60m", "hourly":
		return "1h"
	case "6h", "360m":
		return "6h"
	case "daily-offpeak", "daily", "offpeak", "off-peak":
		return "daily-offpeak"
	}
	return ""
}

func bondRetestGet(n string) string {
	v := strings.TrimSpace(strings.SplitN(mustRead(filepath.Join(P.Conf, n+".bondretest")), "\n", 2)[0])
	return orStr(bondRetestOK(orStr(v, "off")), "off")
}

// bondRetestTimer: the [Timer] lines of a schedule.
func bondRetestTimer(v string) string {
	if v == "daily-offpeak" {
		return "OnCalendar=*-*-* 04:15:00\nRandomizedDelaySec=300\nPersistent=true\n"
	}
	every := map[string]string{"30m": "30min", "1h": "1h", "6h": "6h"}[v]
	return "OnBootSec=5min\nOnUnitActiveSec=" + every + "\nRandomizedDelaySec=60\nPersistent=true\n"
}

func bondRetestUnit(n string) string { return P.Prefix + "-bondretest-" + n }

func bondRetestEnable(n, v string) bool {
	u, ud := bondRetestUnit(n), unitDir()
	desc := ""
	if P.Sandbox {
		desc = " (sandbox " + P.Prefix + ")"
	}
	svc := "[Unit]\nDescription=WatTunnel bond carrier re-test for " + n + desc + "\n[Service]\nType=oneshot\n" +
		unitEnvLines() + "ExecStart=" + P.Mgr + " bond-retest " + n + " --yes\n"
	tmr := "[Unit]\nDescription=WatTunnel bond carrier re-test for " + n + " (" + v + ")\n[Timer]\n" +
		bondRetestTimer(v) + "[Install]\nWantedBy=timers.target\n"
	if os.WriteFile(filepath.Join(ud, u+".service"), []byte(svc), 0o644) != nil ||
		os.WriteFile(filepath.Join(ud, u+".timer"), []byte(tmr), 0o644) != nil {
		return false
	}
	return systemctlOK("daemon-reload") && systemctlOK("enable", "--now", u+".timer")
}

func bondRetestDisable(n string) {
	u := bondRetestUnit(n)
	if !fileExists(filepath.Join(unitDir(), u+".timer")) {
		return
	}
	_ = systemctlErr("disable", "--now", u+".timer")
	_ = os.Remove(filepath.Join(unitDir(), u+".service"))
	_ = os.Remove(filepath.Join(unitDir(), u+".timer"))
	_ = systemctlErr("daemon-reload")
}

func bondRetestSet(n, v string) bool {
	if v = bondRetestOK(v); v == "" {
		Err("Use off, 30m, 1h, 6h or daily-offpeak.")
		return false
	}
	if !bondRetestVisible(Role(n), Cfg(n, "carrier")) {
		Err("Bond auto-retest applies to a bonded tunnel on the entry server (carrier list with '+'), not '" + n + "'.")
		return false
	}
	if atomicWrite(filepath.Join(P.Conf, n+".bondretest"), []byte(v+"\n"), 0o600) != nil {
		Err("Could not write " + filepath.Join(P.Conf, n+".bondretest") + ".")
		return false
	}
	if v == "off" {
		bondRetestDisable(n)
		Ok("Bond auto-retest off for '" + n + "'.")
	} else if bondRetestEnable(n, v) {
		Ok("Bond auto-retest for '" + n + "': " + v + ".")
	} else {
		Err("Could not install the bond-retest timer.")
		return false
	}
	return true
}

// ---- the retest job ----

func bondFailGet(n string) string {
	v := strings.TrimSpace(strings.SplitN(mustRead(filepath.Join(P.Conf, n+".bondfail")), "\n", 2)[0])
	if v == "none" {
		v = ""
	}
	return strings.TrimSuffix(v, ",")
}

func bondFailSet(n, v string) {
	_ = atomicWrite(filepath.Join(P.Conf, n+".bondfail"), []byte(orStr(v, "none")+"\n"), 0o600)
}

func splitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '+' })
}

// bondFailNext: the carriers the next run retries. Only carriers outside the bond are kept
// (a bond leg is probed on every run anyway): this run's failures, then old ones it did not test.
func bondFailNext(old, car, tested, failing string) string {
	in := func(list []string, x string) bool {
		for _, y := range list {
			if y == x {
				return true
			}
		}
		return false
	}
	cars, ts, fs := splitList(car), splitList(tested), splitList(failing)
	var out []string
	for _, x := range ts {
		if !in(cars, x) && in(fs, x) {
			out = append(out, x)
		}
	}
	for _, x := range splitList(old) {
		if !in(cars, x) && !in(ts, x) && !in(out, x) {
			out = append(out, x)
		}
	}
	return strings.Join(out, ",")
}

// bondWorth: a working carrier joins when no leg works, or when it reaches 10 % of the best leg.
func bondWorth(score, best float64) bool { return score > 0 && (best <= 0 || score >= best*0.1) }

// bondBudgetFit: how many candidates fit a budget (1 MB each way per candidate).
func bondBudgetFit(n, budget int) int { return min(n, max(budget/2, 1)) }

// bondCandidatesPlan: "carrier peer" pairs for every planned carrier the bond lacks. icmp has
// no listen port and uses the bare peer; shaped carriers and portless entries are skipped
// (the engine refuses a shaped leg in a bond).
func bondCandidatesPlan(cur, pd, addr, sni string) [][2]string {
	have := " " + strings.ReplaceAll(cur, "+", " ") + " "
	var out [][2]string
	if !strings.Contains(have, " icmp ") && !strings.Contains(addr, ":") {
		out = append(out, [2]string{"icmp", addr})
	}
	for _, x := range strings.Split(pd, ",") {
		c, p := strings.SplitN(x, ":", 2)[0], x[strings.LastIndex(x, ":")+1:]
		if c == "" || strings.Contains(have, " "+c+" ") || !CanBond(c) || !isDigits(p) || atoi(p) < 1 || atoi(p) > 65535 {
			continue
		}
		h := addr
		if sni != "" && (c == "ws" || c == "wss" || c == "grpc") {
			h = sni
		}
		out = append(out, [2]string{c, JoinHP(h, p)})
	}
	return out
}

// bondPeerFor: the address a throw-away probe of carrier c dials (peer-<c>, the auto plan, else peer).
func bondPeerFor(n, c string) string {
	if p := Cfg(n, "peer-"+c); p != "" {
		return p
	}
	addr := Cfg(n, "peer")
	if t, err := readAutoTok(n); err == nil && t.Auto != "" {
		if p := planPort(planPart(t.Auto, "d"), c); p != "" && c != "icmp" {
			return JoinHP(t.Peer, p)
		}
		addr = t.Peer
	}
	return addr
}

// bondRetestJob probes the bond's carriers plus the last failures and adds one that works now.
// A bond leg is never removed here.
func bondRetestJob(n string) bool {
	log := func(s string) { envLogger("wattun-bondretest", n+s) }
	if !cfgFileExists(n) {
		Err("No tunnel named '" + n + "'.")
		return false
	}
	if Role(n) != "Iran" {
		Err("Bond auto-retest runs on the entry server (the side that dials the bond), not on the exit server.")
		return false
	}
	cur := Cfg(n, "carrier")
	if !isBond(cur) {
		Err("'" + n + "' is not bonded (carrier '" + cur + "' has no '+'); nothing to re-test.")
		return false
	}
	if IsReverse(n) {
		return bondRetestReverse(n, cur, log)
	}
	legs := strings.Split(cur, "+")
	prev, sni := bondFailGet(n), Cfg(n, "sni")
	var curPairs, candPairs [][2]string
	for _, c := range legs {
		curPairs = append(curPairs, [2]string{c, bondPeerFor(n, c)})
	}
	if t, err := readAutoTok(n); err == nil && t.Auto != "" {
		candPairs = bondCandidatesPlan(cur, planPart(t.Auto, "d"), t.Peer, sni)
	}
	have := func(c string) bool {
		for _, p := range append(append([][2]string{}, curPairs...), candPairs...) {
			if p[0] == c {
				return true
			}
		}
		return false
	}
	for _, c := range splitList(prev) {
		if !have(c) {
			candPairs = append(candPairs, [2]string{c, bondPeerFor(n, c)})
		}
	}
	pairs := append(append([][2]string{}, curPairs...), candPairs...)
	budget := atoi(ConfGet("bondretest-budget", ""))
	if budget <= 0 {
		budget = bondRetestBudgetMB
	}
	nfit := bondBudgetFit(len(pairs), budget)
	if nfit < len(pairs) && len(curPairs) >= nfit && len(candPairs) > 0 {
		if nfit >= 2 { // one leg sets the bar, then the candidates, then the other legs
			pairs = append(append(append([][2]string{}, curPairs[0]), candPairs...), curPairs[1:]...)
		} else {
			pairs = append(append([][2]string{}, candPairs...), curPairs...)
		}
	}
	if nfit < len(pairs) {
		log(fmt.Sprintf(": traffic budget %d MB, probing %d of %d carriers", budget, nfit, len(pairs)))
	}
	// probes are throw-away clients with this tunnel's key and settings: the live bond is untouched
	key := pskOf(mustRead(filepath.Join(P.Conf, n+".key")))
	kd, err := atPrep(key)
	if err != nil {
		Err("Could not prepare the test directory.")
		return false
	}
	defer kd.cleanup()
	atKeyFile, atTok = kd.dir+"/key", Token{Path: orStr(Cfg(n, "path"), "/wat"), Icmp: Cfg(n, "icmp-type")}
	defer func() { atKeyFile = "" }()
	atQuiet, atMB, atStop, atSkip, atAct = true, 1, false, "", ""
	av, ar = nil, nil
	fp, ech, frag, fs, fm := Cfg(n, "fp"), Cfg(n, "ech"), Cfg(n, "tls-frag"), Cfg(n, "fake-sni"), Cfg(n, "fake-mode")
	isLeg := func(c string) bool {
		for _, l := range legs {
			if l == c {
				return true
			}
		}
		return false
	}
	best, total := 0.0, 0
	var added, failed, tested []string
	candPeer := map[string]string{}
	for i, p := range pairs {
		if i >= nfit {
			break
		}
		c, peer := p[0], p[1]
		candPeer[c] = peer
		if IsPool(c) {
			avAdd(c, c, "d", peer, "", sni, fp, ech, frag, fs, fm, "")
		} else {
			avAdd(c, c, "d", peer, "", "", "", "", "", "", "", "")
		}
		k := len(av) - 1
		atProbe(k, atWaitFor(av[k]))
		tested = append(tested, c)
		total += 2 * atMB
		r := ar[k]
		switch {
		case isLeg(c) && r.OK: // a bond leg: never removed, only its speed sets the bar for a new path
			best = max(best, atScore(k))
			log(fmt.Sprintf("/%s (in the bond): %.1f down / %.1f up MB/s", c, r.Down, r.Up))
		case isLeg(c):
			log("/" + c + " (in the bond): failed, " + r.Why + "; it stays in the bond")
		case r.OK && bondWorth(atScore(k), best):
			added = append(added, c)
			log(fmt.Sprintf("/%s works now: %.1f down / %.1f up MB/s, adding it to the bond", c, r.Down, r.Up))
		case r.OK:
			log("/" + c + " works but is too slow next to the bond; not adding it")
		default:
			failed = append(failed, c)
			log("/" + c + " failed: " + r.Why)
		}
	}
	if len(added) > 0 {
		nw := cur + "+" + strings.Join(added, "+")
		ok := VCarrierList(nw) // never write/restart into a carrier list the engine refuses
		for _, a := range added {
			ok = ok && carrierOkHere(a)
		}
		if !ok {
			log(": '" + nw + "' is not a carrier list this engine can run; keeping the bond unchanged")
			added = nil
		} else {
			for _, a := range added {
				if candPeer[a] != "" {
					SetValue(n, "peer-"+a, candPeer[a])
				}
			}
			SetValue(n, "carrier", nw)
			log(": adding " + strings.Join(added, " ") + " to the bond (" + cur + " -> " + nw + "), restarting the tunnel")
			_ = Restart(Unit(n))
			Ok("Added " + strings.Join(added, " ") + " to '" + n + "' (bond now " + nw + "). The tunnel restarted.")
		}
	}
	if len(added) == 0 {
		msg := "No carrier to add: the bond keeps its legs"
		if prev != "" {
			msg += " (still failing: " + prev + ")"
		}
		Ok(msg + ".")
	}
	nf := bondFailNext(prev, cur, strings.Join(tested, " "), strings.Join(failed, " "))
	bondFailSet(n, nf)
	if nf != "" {
		log(": retrying next run: " + nf)
	}
	log(fmt.Sprintf(": probed %s (%d MB of test traffic)", strings.Join(tested, " "), total))
	return true
}

// bondRetestReverse re-tests a reverse bond (4.5.1; it was refused before). The exit server dials there, and its
// hidden reverse companion (NAME-r) already dials every reverse carrier of the auto plan, so a new leg needs no change
// on the exit server: this side only listens on that carrier's plan port. Candidates are probed like the carrier
// test's reverse rows; the bond's own legs are measured through the running tunnel, because a probe cannot listen
// where the tunnel listens. The running bond's speed per leg is the bar a new leg must reach 10 % of.
func bondRetestReverse(n, cur string, log func(string)) bool {
	tok, err := readAutoTok(n)
	if err != nil || tok.Auto == "" {
		Ok("'" + n + "' is a hand-made reverse bond: its exit server dials only the legs it was given, so there is no other carrier to try.")
		return true
	}
	legs := strings.Split(cur, "+")
	atAddr = hostOf(tok.Peer)
	prev := bondFailGet(n)
	type cand struct{ c, port string }
	var cands []cand
	if isIPv4(atAddr) && !slices.Contains(legs, "icmp") {
		cands = append(cands, cand{"icmp", ""})
	}
	for _, e := range strings.Split(planPart(tok.Auto, "r"), ",") {
		c, p := strings.SplitN(e, ":", 2)[0], planEntryPort(e)
		if c == "" || c == "icmp" || p == "" || slices.Contains(legs, c) || !CanBond(c) || !carrierOkHere(c) {
			continue
		}
		cands = append(cands, cand{c, p})
	}
	slices.SortStableFunc(cands, func(a, b cand) int { // last run's failures first: they are what a retest is for
		fa, fb := strings.Contains(","+prev+",", ","+a.c+","), strings.Contains(","+prev+",", ","+b.c+",")
		switch {
		case fa && !fb:
			return -1
		case fb && !fa:
			return 1
		}
		return 0
	})
	key := pskOf(mustRead(filepath.Join(P.Conf, n+".key")))
	kd, err := atPrep(key)
	if err != nil {
		Err("Could not prepare the test directory.")
		return false
	}
	defer kd.cleanup()
	atKeyFile, atTok = kd.dir+"/key", Token{Path: orStr(Cfg(n, "path"), "/wat"), Icmp: Cfg(n, "icmp-type")}
	defer func() { atKeyFile = "" }()
	atQuiet, atMB, atStop, atSkip, atAct = true, 1, false, "", ""
	av, ar = nil, nil
	bar, total := 0.0, 0
	if _, mp := SplitHP(Cfg(n, "metrics")); isDigits(mp) {
		if s, err := statsOf(n); err == nil && get(s, "alive") == "true" {
			avAdd("reverse bond "+cur+" (running)", cur, "r", atAddr, "", "", "", "", "", "", "", "")
			atMeasure(0, atoi(mp))
			total += 2 * atMB
			if ar[0].OK {
				bar = atScore(0) / float64(len(legs))
				log(fmt.Sprintf(" (reverse bond, running): %.1f down / %.1f up MB/s", ar[0].Down, ar[0].Up))
			}
		}
	}
	for _, c := range tinfo(n).Cars {
		st := "up"
		if c.Muted == "true" {
			st = "muted"
		} else if c.Alive != "true" {
			st = "down"
		}
		log("/" + c.Name + " (in the bond): " + st)
	}
	budget := atoi(ConfGet("bondretest-budget", ""))
	if budget <= 0 {
		budget = bondRetestBudgetMB
	}
	nfit := bondBudgetFit(len(cands), max(budget-total, 2))
	var added, addPort, failed, tested []string
	for _, x := range cands[:nfit] {
		if x.c == "icmp" {
			avAdd("icmp reverse", "icmp", "r", atAddr, "", "", "", "", "", "", "", "")
		} else {
			avAdd(x.c+" reverse", x.c, "r", JoinHP(atAddr, x.port), x.port, "", "", "", "", "", "", "")
		}
		k := len(av) - 1
		atProbe(k, atWaitFor(av[k]))
		tested = append(tested, x.c)
		total += 2 * atMB
		switch r := ar[k]; {
		case r.OK && bondWorth(atScore(k), bar):
			added, addPort = append(added, x.c), append(addPort, x.port)
			log(fmt.Sprintf("/%s works now: %.1f down / %.1f up MB/s, adding it to the bond", x.c, r.Down, r.Up))
		case r.OK:
			log("/" + x.c + " works but is too slow next to the bond; not adding it")
		default:
			failed = append(failed, x.c)
			log("/" + x.c + " failed: " + r.Why)
		}
	}
	if len(added) > 0 {
		nw := cur + "+" + strings.Join(added, "+")
		ok := VCarrierList(nw)
		for _, a := range added {
			ok = ok && carrierOkHere(a)
		}
		if !ok {
			log(": '" + nw + "' is not a carrier list this engine can run; keeping the bond unchanged")
			added = nil
		} else {
			for j, a := range added {
				if addPort[j] != "" { // the companion on the exit server dials this plan port
					SetValue(n, "listen-"+a, "\":"+addPort[j]+"\"")
					p2FWOpen(addPort[j] + "/" + p2Rproto(a))
				}
			}
			SetValue(n, "carrier", nw)
			log(": adding " + strings.Join(added, " ") + " to the reverse bond (" + cur + " -> " + nw + "), restarting the tunnel")
			_ = Restart(Unit(n))
			Ok("Added " + strings.Join(added, " ") + " to '" + n + "' (bond now " + nw + "). The tunnel restarted.")
		}
	}
	if len(added) == 0 {
		msg := "No carrier to add: the bond keeps its legs"
		if len(cands) == 0 {
			msg = "Every reverse carrier of this tunnel's plan is in the bond already"
		} else if prev != "" {
			msg += " (still failing: " + prev + ")"
		}
		Ok(msg + ".")
	}
	nf := bondFailNext(prev, cur, strings.Join(tested, " "), strings.Join(failed, " "))
	bondFailSet(n, nf)
	log(fmt.Sprintf(": probed %s (%d MB of test traffic)", orStr(strings.Join(tested, " "), "nothing new"), total))
	return true
}

// ---- the Bonding screen ----

func bondingMenu(n string) {
	r := Role(n)
	tok, terr := readAutoTok(n)
	isAuto := r == "Iran" && terr == nil && tok.Auto != ""
	sel := 0
	ClearScreen()
	for {
		cr := Cfg(n, "carrier")
		ti := tinfo(n)
		brVis := bondRetestVisible(r, cr)
		items := []Item{{Key: "m", Label: "Bond mode", Desc: orStr(Cfg(n, "bond-mode"), "balanced")}}
		acts := []string{"mode"}
		if brVis {
			items = append(items, Item{Key: "r", Label: "Auto-retest", Desc: bondRetestGet(n) + GRY + " · re-test blocked paths" + RST})
			acts = append(acts, "retest")
		}
		items = append(items,
			Item{Key: "t", Label: "Mute or unmute a path"},
			Item{Key: "a", Label: "Add a carrier", Desc: "auto tunnels on the entry server"},
			Item{Key: "v", Label: "Add a reverse leg", Desc: "the exit server dials in on tcp/tls/ws/...; paired tunnels"},
			Item{Key: "d", Label: "Remove a carrier", Desc: "auto tunnels on the entry server"})
		acts = append(acts, "mute", "add", "addrev", "del")
		i, k := Choose(func(w io.Writer) { Title(w, "Bonding", n+" · "+cr); bondPaths(w, ti) }, items, &sel,
			[]string{"⏎", "change", "esc", "back"}, 2*time.Second)
		if i < 0 {
			if k == "esc" || k == "q" || k == "eof" {
				return
			}
			continue // tick: redraw the live path table
		}
		fmt.Fprintln(Stdout)
		restart := func(q string) {
			if Confirm(q, true) {
				step("Restarting "+Unit(n), func() bool { return Restart(Unit(n)) == nil })
			}
		}
		switch acts[i] {
		case "retest":
			Hint("Re-tests every leg plus the last failures; never removes a working leg. A carrier that works again is added only when it reaches 10 % of the best working leg.")
			if AskOK("Re-test: off, 30m, 1h, 6h or daily-offpeak", bondRetestGet(n), func(s string) bool {
				if bondRetestOK(s) == "" {
					Err("Use off, 30m, 1h, 6h or daily-offpeak.")
					return false
				}
				return true
			}) {
				bondRetestSet(n, ReplyV)
			}
		case "mute":
			if len(ti.Cars) == 0 {
				Hint("No path data: the tunnel is stopped or has one carrier.")
				break
			}
			names := make([]Item, len(ti.Cars))
			for j, c := range ti.Cars {
				st := "up"
				if c.Muted == "true" {
					st = "muted"
				} else if c.Alive != "true" {
					st = "down"
				}
				names[j] = Item{Label: c.Name, Desc: st}
			}
			ps := 0
			ClearScreen()
			j, _ := Choose(func(w io.Writer) { Title(w, "Mute or unmute", n) }, names, &ps, []string{"⏎", "toggle", "esc", "back"}, 0)
			if j >= 0 {
				want := "mute"
				if ti.Cars[j].Muted == "true" {
					want = "unmute"
				}
				carrierToggle(want, n, ti.Cars[j].Name)
			}
		case "mode":
			modes := []Item{
				{Label: "balanced", Desc: "weighted round-robin by path capacity"},
				{Label: "active-backup", Desc: "all on the primary path, fast cutover to the next"},
				{Label: "replicate", Desc: "datagrams on every path, for zero loss"},
				{Label: "adaptive", Desc: "one path, moves to a clearly better one slowly, to the next on failure"},
			}
			ms := 0
			ClearScreen()
			j, _ := Choose(func(w io.Writer) { Title(w, "Bond mode", n) }, modes, &ms, []string{"⏎", "set", "esc", "back"}, 0)
			if j < 0 {
				continue
			}
			SetValue(n, "bond-mode", modes[j].Label)
			Ok("Set bond-mode: " + modes[j].Label)
			restart("Restart '" + n + "' to apply the mode?")
		case "addrev":
			Hint("A reverse leg runs the other way: the exit server dials this server. With the direct legs in the same bond, the tunnel keeps going when one direction is blocked.")
			if !AskOK("Carrier for the reverse leg ("+strings.Join(revLegBases, ", ")+")", "tls", func(s string) bool { return slices.Contains(revLegBases, s) }) {
				continue
			}
			if err := bondAddReverse(n, ReplyV, func(s string) { Say("  " + s) }); err != nil {
				Err(err.Error())
			} else {
				Ok("Added the " + ReplyV + "-rev leg.")
			}
		case "add":
			if !isAuto {
				Warn("Adding a carrier here is for auto tunnels on the entry server: the plan already made the exit server listen on every type.")
				Hint("A hand-made bond needs peer-<carrier> and listen-<carrier> in Advanced YAML (tunnel page, o).")
				Hint("To get a bond the easy way: make an auto tunnel on the exit server, then join the tested types on the entry server (tunnel page, m).")
				break
			}
			pd := planPart(tok.Auto, "d")
			if !AskOK("Carrier to add (in the plan: "+orStr(pd, "none")+")", "tls", func(s string) bool { return s != "" }) {
				continue
			}
			nc := ReplyV
			switch {
			case !CarrierOK(nc):
				Err("Unknown carrier '" + nc + "' (use icmp, udp, tcp, tls, ws, wss, h2, h2c, grpc, gre or ipip).")
			case !CanBond(nc):
				Err(nc + " works as a single carrier only (the engine refuses it in a '+'-bond).")
			case strings.Contains("+"+cr+"+", "+"+nc+"+"):
				Warn("Carrier '" + nc + "' is already in carrier list '" + cr + "'.")
			case nc == "icmp":
				if strings.Contains(tok.Peer, ":") && !isIPv4(tok.Peer) {
					Err("icmp requires an IPv4/hostname peer.")
					break
				}
				SetValue(n, "peer-icmp", tok.Peer)
				SetValue(n, "carrier", cr+"+icmp")
				dropUnusableCounts(n)
				Ok("Updated carrier: " + Cfg(n, "carrier"))
				restart("Restart '" + n + "' to apply the new bond?")
			default:
				p := planPort(pd, nc)
				if p == "" {
					Err("Carrier '" + nc + "' is not in this tunnel's auto plan, so the exit server does not listen for it.")
					break
				}
				SetValue(n, "peer-"+nc, JoinHP(tok.Peer, p))
				SetValue(n, "carrier", cr+"+"+nc)
				dropUnusableCounts(n)
				Ok("Updated carrier: " + Cfg(n, "carrier"))
				if !IsPool(nc) && Cfg(n, "fake-sni")+Cfg(n, "pool-rotate")+Cfg(n, "pool-rotate-bytes") != "" {
					Warn("The " + nc + " leg carries no fake-SNI or rotation: only tcp/tls/ws/wss/h2/h2c/grpc legs are disguised.")
				}
				restart("Restart '" + n + "' to apply the new bond?")
			}
		case "del":
			if legs := strings.Split(cr, "+"); len(legs) > 1 && slices.ContainsFunc(legs, func(l string) bool { return strings.HasSuffix(l, "-rev") }) {
				// a reverse leg lives on both servers: offer those here, any tunnel (paired)
				var revs []Item
				for _, l := range legs {
					if strings.HasSuffix(l, "-rev") {
						revs = append(revs, Item{Label: l, Desc: "reverse leg, removed on both servers"})
					}
				}
				if isAuto {
					revs = append(revs, Item{Label: "another leg", Desc: "a direct leg of the auto plan"})
				}
				rs := 0
				ClearScreen()
				j, _ := Choose(func(w io.Writer) { Title(w, "Remove a carrier", n+" · "+cr) }, revs, &rs, []string{"⏎", "remove", "esc", "back"}, 0)
				if j < 0 {
					continue
				}
				if revs[j].Label != "another leg" {
					if err := bondDelReverse(n, revs[j].Label); err != nil {
						Err(err.Error())
					} else {
						Ok("Removed " + revs[j].Label + "; " + n + " runs on " + Cfg(n, "carrier") + ".")
					}
					break
				}
			}
			if !isAuto {
				Warn("Removing a carrier here is for auto tunnels on the entry server; for a hand-made bond edit the YAML (tunnel page, o).")
				break
			}
			legs := strings.Split(cr, "+")
			if len(legs) < 2 {
				Err("Cannot remove the only carrier.")
				break
			}
			li := make([]Item, len(legs))
			for j, l := range legs {
				li[j] = Item{Label: l}
			}
			ls := 0
			ClearScreen()
			j, _ := Choose(func(w io.Writer) { Title(w, "Remove a carrier", n+" · "+cr) }, li, &ls, []string{"⏎", "remove", "esc", "back"}, 0)
			if j < 0 {
				continue
			}
			rc := legs[j]
			SetValue(n, "carrier", strings.Join(append(legs[:j:j], legs[j+1:]...), "+"))
			UnsetValue(n, "peer-"+rc)
			Ok("Updated carrier: " + Cfg(n, "carrier"))
			restart("Restart '" + n + "' to apply?")
		}
		Pause()
		ClearScreen()
	}
}

var bondModes = []string{"balanced", "active-backup", "replicate", "adaptive"}

// bondModeSet writes bond-mode and restarts the tunnel (the Bonding screen's "Bond mode", unattended).
func bondModeSet(n, m string) error {
	if !slices.Contains(bondModes, m) {
		return fmt.Errorf("Bond mode is one of: %s.", strings.Join(bondModes, ", "))
	}
	if !isBond(Cfg(n, "carrier")) {
		return fmt.Errorf("'%s' has one carrier; a bond mode needs two or more (carrier a+b).", n)
	}
	SetValue(n, "bond-mode", m)
	Ok("Set bond-mode: " + m)
	if err := Restart(Unit(n)); err != nil {
		return fmt.Errorf("Restart %s: %v", Unit(n), err)
	}
	return nil
}

// bondPaths draws the live per-path table of a bond.
func bondPaths(w io.Writer, ti *tunnelInfo) {
	if len(ti.Cars) == 0 {
		hintLine(w, "No path data: the tunnel is stopped or has one carrier.")
		fmt.Fprintln(w)
		return
	}
	fmt.Fprintf(w, "  %s%-12s %-8s %8s %7s %6s%s\n", GRY, "path", "state", "rtt", "loss", "share", RST)
	for _, c := range ti.Cars {
		col, dot, st := GRN, "●", "up"
		if c.Muted == "true" {
			col, dot, st = GRY, "○", "muted"
		} else if c.Alive != "true" {
			col, dot, st = RED, "○", "down"
		}
		fmt.Fprintf(w, "  %-12s %s%s %-6s%s %5.0f ms %6.1f%% %5.0f%%\n", c.Name, col, dot, st, RST,
			parseF(c.RTT), parseF(c.Loss)*100, parseF(c.Share)*100)
	}
	fmt.Fprintln(w)
}

// tokPath is the exit server's URL path as the tunnel's tokens carry it ("" = the shared default /wat).
func tokPath(n string) string {
	if t, err := readAutoTok(n); err == nil && t.Path != "" {
		return t.Path
	}
	if t, err := readTokFile(n); err == nil {
		return t.Path
	}
	return ""
}
