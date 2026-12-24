package mgr

import (
	"fmt"
	"slices"
	"strings"

	"github.com/JohnWatsoon/WatTunnel/wat"
)

// TuneLive is Auto tune (4.0.11): it keeps the tunnel's carrier and re-measures it with other values of the settings
// that change its speed (liveKnobs), keeping one only when it wins a back-to-back check. No other carrier is tested.
// Each try restarts the tunnel, so open connections drop for a few seconds per try. A reverse tunnel's conns live on
// Kharej (the dialing side) and are set there through the pairing; the rest is this side's config.
//
// Until 5.0.0 the current setting was measured once, warm, without a restart, against candidates measured right after
// one, with 8 MB split over every session and stream: ramp-up decided the result and the default nearly always won.
// On a reverse tunnel no connection count was measured at all: changing it restarted only the exit side, this side went
// on saying "alive" for the dead session, and the speed test was cut when it noticed 4 s later (field 2026-12-24).
func TuneLive(name string) error {
	if Role(name) != "Iran" {
		return fmt.Errorf("auto tune runs on the entry side")
	}
	car, rev := Cfg(name, "carrier"), IsReverse(name)
	kind := car
	switch {
	case rev:
		kind = "reverse"
	case strings.Contains(car, "+"):
		kind = "bond"
	}
	hp := wat.HostProfile()
	knobs := liveKnobs(kind, car, hp)
	if knobs == "" {
		Ok(car + " has no setting to tune; nothing changed.")
		return nil
	}
	remote := func(k string) bool { return rev && k == "conns" } // the dialing side holds it
	needTwin := rev && strings.Contains(knobs, "conns:")
	if needTwin && !IsPaired(name) {
		return fmt.Errorf("a reverse tunnel's connections are set on the exit server, and %s is not paired", name)
	}
	twin, twinConns := "", ""
	if needTwin {
		if twin = KharejTwin(name, nil); twin == "" {
			return fmt.Errorf("could not tell which tunnel on the exit server is %s's other side", name)
		}
		// the number it has there now. A tunnel's own pairing lists just its own unit, so it is asked first
		found := false
		for _, via := range []string{name, otherVia(name)} {
			if via == "" || found {
				continue
			}
			doc, _ := scepterFetchDocOr(via)
			for _, t := range doc.Tunnels {
				if t.Name == twin {
					twinConns, found = t.Conns, true // "" = automatic, or an exit server before 5.0.0, which does not tell
				}
			}
		}
		if !found {
			return fmt.Errorf("the exit server did not say how %s is set, nothing changed", twin)
		}
	}
	touched := false // the setting under test was changed somewhere, so it has to be put back
	// edit changes the exit half, which restarts it, and then restarts this half: only a new session here says honestly
	// whether the link is back. Another pairing to the same exit server goes first, since a try that failed took this
	// tunnel's own link down.
	edit := func(args map[string]any) (err error) {
		args["name"] = twin
		for _, via := range []string{otherVia(name), name} {
			if via == "" {
				continue
			}
			var refused string
			if _, refused, err = KharejCall(via, "tunnel.edit", args); err == nil && refused == "" {
				touched = true
				return Restart(Unit(name))
			}
			if err == nil {
				err = fmt.Errorf("%s", refused)
			} else {
				touched = true // the answer is missing: it may have been done
			}
		}
		return err
	}
	set := func(k, v string) error {
		if remote(k) {
			return edit(map[string]any{"set": map[string]string{k: v}})
		}
		touched = true
		if err := SetValue(name, k, v); err != nil {
			return err
		}
		return Restart(Unit(name))
	}
	reset := func(k, orig string) error { // back to the value the tunnel came with
		if orig != "" {
			return set(k, orig)
		}
		if remote(k) {
			return edit(map[string]any{"drop": []string{k}})
		}
		touched = true
		if err := UnsetValue(name, k); err != nil {
			return err
		}
		return Restart(Unit(name))
	}
	mbDown, mbUp := 0, 0
	// score measures the running setting the same way every time: link up, settle, one transfer thrown away to open the
	// windows, then both directions for about tuneSecs each. A failed transfer ends it: more megabytes over a link that
	// just failed only keep it busy.
	score := func() float64 {
		if !waitLink(name, 25) {
			return 0
		}
		timeSleep(2000)
		d, _ := SpeedTestOnce(name, "down", 8)
		if !d.OK {
			return tuneNoTest
		}
		if mbDown == 0 {
			u, _ := SpeedTestOnce(name, "up", 8)
			if !u.OK {
				return tuneNoTest
			}
			mbDown, mbUp = atProbeMB(d.MBps, tuneSecs, tuneMaxMB), atProbeMB(u.MBps, tuneSecs, tuneMaxMB)
		}
		if d, _ = SpeedTestOnce(name, "down", mbDown); !d.OK {
			return tuneNoTest
		}
		u, _ := SpeedTestOnce(name, "up", mbUp)
		if !u.OK {
			return tuneNoTest
		}
		return d.MBps + u.MBps
	}
	type knob struct {
		k, orig string
		vals    []string
	}
	var plan []knob
	var shown []string
	total := 0
	for _, kv := range strings.Fields(knobs) {
		k, vals, _ := strings.Cut(kv, ":")
		kn := knob{k: k}
		if kn.orig = Cfg(name, k); remote(k) {
			kn.orig = twinConns
		}
		for _, v := range strings.Split(vals, ",") {
			// with no value set the engine picks one itself: trying that same number again is no test
			if v != kn.orig && !(kn.orig == "" && v == liveAuto(k, kind, hp, atoi(Cfg(name, "sessions")))) {
				kn.vals = append(kn.vals, v)
			}
		}
		if len(kn.vals) > 0 {
			plan = append(plan, kn)
			shown = append(shown, k+":"+strings.Join(kn.vals, ","))
			total += 1 + len(kn.vals) + 2*tuneRechecks
		}
	}
	Say(fmt.Sprintf("  Tuning %s on %s: %s", name, car, strings.Join(shown, " ")))
	tuneEmit("TUNEPLAN=%s|%s", car, strings.Join(shown, " "))
	var changed, left []string
	step, noResult, gain, last := 0, 0, 1.0, 0.0
	for _, kn := range plan {
		k, first := kn.k, true
		sessions, conns := atoi(Cfg(name, "sessions")), atoi(Cfg(name, "conns")) // as the steps before this one left them
		auto := liveAuto(k, kind, hp, sessions)
		if kn.orig != "" {
			auto = ""
		}
		tuneEmit("TUNECUR=%s|%s|%s", k, kn.orig, auto)
		vals := liveVals(k, kind, kn.vals, hp, sessions, conns)
		for _, v := range kn.vals {
			if slices.Contains(vals, v) {
				continue
			}
			total--
			if v != auto { // the automatic number is not skipped: it runs as "now"
				Say(fmt.Sprintf("  %s %s: skipped, all sessions together stay at %d connections or fewer", k, v, wat.MaxAutoConns))
				tuneEmit("TUNEROW=%s|%s|-1", k, v)
			}
		}
		if len(vals) == 0 {
			continue
		}
		label := func(v string) string {
			if v == "" {
				return "now"
			}
			return v
		}
		touched = false
		res := tuneSearch(vals, func(v string) float64 {
			step++
			tuneEmit("TUNESTEP=%d/%d", step, total)
			tuneEmit("TUNENOW=%s|%s", k, label(v))
			var err error
			if v == "" {
				err = reset(k, kn.orig)
			} else {
				err = set(k, v)
			}
			if err != nil {
				noResult++
				Warn(k + " " + label(v) + ": " + err.Error())
				tuneEmit("TUNEROW=%s|%s|-1", k, label(v))
				return -1
			}
			s := score()
			switch s {
			case 0:
				Say(fmt.Sprintf("  %s %s: the link did not come up", k, label(v)))
			case tuneNoTest:
				Say(fmt.Sprintf("  %s %s: linked, but the speed test failed", k, label(v)))
			default:
				Say(fmt.Sprintf("  %s %s: %.1f MB/s down+up", k, label(v), s))
			}
			tuneEmit("TUNEROW=%s|%s|%.1f", k, label(v), s)
			if s <= 0 {
				noResult++
			} else if v == "" && first && last == 0 {
				tuneEmit("TUNEBASE=%.1f", s)
			}
			first = false
			return s
		})
		if len(res.left) > 0 {
			left = append(left, k+" "+strings.Join(res.left, ", "))
			tuneEmit("TUNELEFT=%s|%s", k, strings.Join(res.left, ","))
		}
		if res.keep == "" {
			was := orStr(kn.orig, "automatic")
			if touched {
				err := reset(k, kn.orig)
				if err != nil {
					waitLink(name, 25)
					err = reset(k, kn.orig)
				}
				if err != nil {
					return fmt.Errorf("could not put %s back to %s: %v", k, was, err)
				}
			}
			if res.none {
				if !waitLink(name, 25) {
					return fmt.Errorf("Auto tune stopped: %s has no link. %s is back to %s", name, k, was)
				}
				if touched {
					return fmt.Errorf("Auto tune stopped: two tries in a row got no result. %s is back to %s and %s is linked", k, was, name)
				}
				continue // refused before anything changed: the other settings can still be tried
			}
			last = res.best
			tuneEmit("TUNEKEEP=%s|%s|%.1f", k, res.keep, res.best)
			continue
		}
		last = res.best
		tuneEmit("TUNEKEEP=%s|%s|%.1f", k, res.keep, res.best)
		changed = append(changed, k+" "+res.keep)
		if res.cur > 0 {
			gain *= res.best / res.cur
		}
		Say(fmt.Sprintf("  keeping %s %s: %.1f against %.1f MB/s, tried in turns", k, res.keep, res.best, res.cur))
		if err := set(k, res.keep); err != nil {
			return err
		}
	}
	if !waitLink(name, 25) {
		return fmt.Errorf("%s has not linked again after the last restart: check it", name)
	}
	if last == 0 {
		return fmt.Errorf("no setting of %s could be tried, nothing changed", name)
	}
	tuneEmit("TUNEGAIN=%.3f", gain)
	tuneEmit("TUNEDONE=%.1f|%s", last, strings.Join(changed, ", "))
	if noResult > 0 {
		Warn(fmt.Sprintf("%d tries got no result and count as slower.", noResult))
	}
	if len(left) > 0 {
		Warn("Two tries in a row got no result, so these were not tested: " + strings.Join(left, "; "))
	}
	if len(changed) == 0 && len(left) > 0 {
		Ok(fmt.Sprintf("%s keeps its settings (%.1f MB/s): nothing that was tested beat them by %d %%", car, last, tuneMargin))
		return nil
	}
	if len(changed) == 0 {
		Ok(fmt.Sprintf("%s already runs at its fastest settings (%.1f MB/s): nothing beat them by %d %% in repeated tries", car, last, tuneMargin))
		return nil
	}
	Ok(fmt.Sprintf("Tuned %s: %s (%.1f MB/s down+up, %.0f %% faster)", car, strings.Join(changed, ", "), last, (gain-1)*100))
	return nil
}

const (
	tuneSecs     = 4.0 // each direction of one measurement lasts about this long
	tuneMaxMB    = 256 // the exit server's cap for one stream
	tuneRechecks = 2   // extra runs of the best candidate and of the current setting, in turns
	tuneMargin   = 5   // percent the candidate's median must win by
	tuneMaxFails = 2   // tries in a row without a result that end a search: each one cuts the tunnel's users off
	tuneNoTest   = -2  // score: linked, but the speed test failed (0 = no link, -1 = the value could not be set)
)

type tuneResult struct {
	keep      string   // the value to keep, "" = the current one
	none      bool     // nothing could be measured at all, the current setting included
	left      []string // the values the search did not get to, after tuneMaxFails tries without a result
	best, cur float64  // the median of the setting that stays, and of the current one
}

// tuneSearch finds the value that beats the current setting (""). Every value is measured once; the best one then
// meets the current setting again in turns, so a route that gets faster or slower meanwhile hits both, and the medians
// decide. measure answers 0 or less for a setting that did not work; tuneMaxFails of those in a row end the search.
func tuneSearch(vals []string, measure func(v string) float64) tuneResult {
	fails := 0
	try := func(v string) float64 {
		s := measure(v)
		if fails++; s > 0 {
			fails = 0
		}
		return max(s, 0)
	}
	cur := []float64{try("")}
	top, topScore := "", 0.0
	var left []string
	for i, v := range vals {
		if fails >= tuneMaxFails {
			left = vals[i:]
			break
		}
		if s := try(v); s > topScore {
			top, topScore = v, s
		}
	}
	stay := tuneResult{best: cur[0], cur: cur[0], none: cur[0] == 0, left: left}
	// 10 % behind after one run each: not worth the restarts of a second look
	if top == "" || topScore < cur[0]*0.9 {
		return stay
	}
	cand := []float64{topScore}
	fails = 0
	for i := 0; i < 2*tuneRechecks; i++ {
		if fails >= tuneMaxFails {
			return stay
		}
		if i%4 == 0 || i%4 == 3 { // now, top, top, now
			cur = append(cur, try(""))
		} else {
			cand = append(cand, try(top))
		}
	}
	c, n := median(cur), median(cand)
	if n > c*(1+tuneMargin/100.0) {
		return tuneResult{keep: top, best: n, cur: c, left: left}
	}
	return tuneResult{best: c, cur: c, left: left}
}

func median(v []float64) float64 {
	s := slices.Sorted(slices.Values(v))
	return s[len(s)/2]
}

// liveKnobs is what Auto tune tries for a carrier. It is wider than the carrier test's own list (atTuneKnobs), which
// has to stay short because it runs after every test. Every setting works against an exit server of any version.
func liveKnobs(kind, carrier string, hp wat.HardwareProfile) string {
	win := "win-max:"
	for _, mb := range []int{8, 16, 32, 64} {
		if hp.TotalRAMMB == 0 || mb <= hp.TotalRAMMB/64 { // a window is memory per busy stream
			win += fmt.Sprintf("%d,", mb)
		}
	}
	win = strings.TrimSuffix(win, ",")
	if strings.HasSuffix(win, ":") {
		win = ""
	}
	var out string
	switch kind {
	case "reverse":
		if carrier == "icmp" || carrier == "udp" {
			return win
		}
		return strings.TrimSpace("conns:4,8,16,24,32,48 " + win) // only conns is set on the exit server
	case "bond":
		out = "conns:4,8,16,32"
	case "tcp", "tls", "ws", "wss", "h2", "h2c", "grpc":
		out = "sessions:1,2,4,8 conns:4,8,16,24,32,48,64 mtu:8192,16384"
	case "udp":
		out = "sessions:1,2,4 mtu:1200 udp-hop:12 batch:off"
	case "icmp":
		out = "mtu:1000,1400 batch:off"
	default:
		return win // a raw or shaped carrier: its packet size and batching belong to its shape
	}
	return strings.TrimSpace(out + " " + win)
}

// liveVals is VALS without those that make no sense next to the SESSIONS and CONNS the tunnel runs now (0 = not set):
// the exit server takes a limited number of connections from one address, and all sessions share it.
func liveVals(k, kind string, vals []string, hp wat.HardwareProfile, sessions, conns int) []string {
	auto := ""
	if k == "sessions" && sessions < 1 || k == "conns" && conns < 1 {
		auto = liveAuto(k, kind, hp, sessions)
	}
	if sessions < 1 {
		sessions = max(1, atoi(liveAuto("sessions", kind, hp, 0)))
	}
	return slices.DeleteFunc(slices.Clone(vals), func(v string) bool {
		s, c := sessions, conns
		switch k {
		case "sessions":
			s = atoi(v)
		case "conns":
			c = atoi(v)
		default:
			return false
		}
		return v == auto || IsPool(kind) && s*c > wat.MaxAutoConns
	})
}

// liveAuto is the number the engine uses for a key that is not set, "" when it is not known here (a bond splits its
// connections between the legs, a reverse tunnel's are dialed by the exit server). SESSIONS is the tunnel's own setting,
// 0 when it has none: the pool of each session gets smaller with more of them.
func liveAuto(k, kind string, hp wat.HardwareProfile, sessions int) string {
	switch {
	case k == "win-max":
		return fmt.Sprint(hp.WinCap >> 20)
	case kind == "bond" || kind == "reverse":
		return ""
	case k == "sessions":
		return fmt.Sprint(hp.DefaultSessions)
	case k == "conns":
		if sessions < 1 {
			sessions = hp.DefaultSessions
		}
		return fmt.Sprint(hp.ConnsFor(sessions))
	}
	return ""
}

// tuneEmit prints the panel's machine lines (TUNEPLAN=car|knobs, TUNESTEP=run/most runs, TUNEBASE=first
// score, TUNECUR=key|value now|the engine's own number when none is set, TUNENOW=key|value under test ("now" = the
// current one), TUNEROW=key|value|score (0: no link, -1: could not set, -2: the speed test failed; a value measured again sends a new row), TUNEKEEP=key|value
// kept|score, TUNELEFT=key|values that were not tried after two failures, TUNEGAIN=factor over the old settings, TUNEDONE=score|changes) for the Auto tune card; a terminal never sees them.
func tuneEmit(f string, a ...any) {
	if machineOut() {
		fmt.Fprintf(Stdout, f+"\n", a...)
	}
}
