package mgr

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/JohnWatsoon/WatTunnel/wat"
)

// TuneLive is Auto tune (4.0.11): it keeps the tunnel's carrier and re-measures it with other values of the settings
// that change its speed (liveKnobs), keeping one only when it wins a back-to-back check. No other carrier is tested.
// Each try restarts the tunnel, so open connections drop for a few seconds per try. A reverse tunnel's conns live on
// Kharej (the dialing side) and are set there through the pairing; the rest is this side's config.
//
// Until 5.0.0 the current setting was measured once, warm, without a restart, against candidates measured right after
// one, with 8 MB split over every session and stream: ramp-up decided the result and the default nearly always won.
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
	twin := ""
	if needTwin {
		if twin = KharejTwin(name, nil); twin == "" {
			return fmt.Errorf("could not tell which tunnel on the exit server is %s's other side", name)
		}
	}
	set := func(k, v string) error {
		if remote(k) {
			_, refused, err := KharejCall(name, "tunnel.edit", map[string]any{"name": twin, "set": map[string]string{k: v}})
			if err == nil && refused != "" {
				err = fmt.Errorf("Exit server refused: %s", refused)
			}
			return err
		}
		if err := SetValue(name, k, v); err != nil {
			return err
		}
		return Restart(Unit(name))
	}
	reset := func(k, orig string) error { // back to the value the tunnel came with
		if remote(k) { // Kharej's old value is not known here: the default is what every candidate is compared with
			_, refused, err := KharejCall(name, "tunnel.edit", map[string]any{"name": twin, "drop": []string{k}})
			if err == nil && refused != "" {
				err = fmt.Errorf("Exit server refused: %s", refused)
			}
			return err
		}
		if orig != "" {
			return set(k, orig)
		}
		if err := UnsetValue(name, k); err != nil {
			return err
		}
		return Restart(Unit(name))
	}
	mbDown, mbUp := 0, 0
	// score measures the running setting the same way every time: link up, settle, one transfer thrown away to open the
	// windows, then both directions for about tuneSecs each.
	score := func() float64 {
		if !waitLink(name, 25) {
			return 0
		}
		time.Sleep(2 * time.Second)
		d, _ := SpeedTestOnce(name, "down", 8)
		if mbDown == 0 {
			u, _ := SpeedTestOnce(name, "up", 8)
			if !d.OK || !u.OK {
				return 0
			}
			mbDown, mbUp = atProbeMB(d.MBps, tuneSecs, tuneMaxMB), atProbeMB(u.MBps, tuneSecs, tuneMaxMB)
		}
		d, _ = SpeedTestOnce(name, "down", mbDown)
		u, _ := SpeedTestOnce(name, "up", mbUp)
		if !d.OK || !u.OK {
			return 0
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
		if !remote(k) {
			kn.orig = Cfg(name, k)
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
	var changed []string
	step, gain, last := 0, 1.0, 0.0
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
				Warn(k + " " + label(v) + ": " + err.Error())
				tuneEmit("TUNEROW=%s|%s|-1", k, label(v))
				return -1
			}
			s := score()
			Say(fmt.Sprintf("  %s %s: %.1f MB/s down+up", k, label(v), s))
			tuneEmit("TUNEROW=%s|%s|%.1f", k, label(v), s)
			if v == "" && first && last == 0 {
				tuneEmit("TUNEBASE=%.1f", s)
			}
			first = false
			return s
		})
		last = res.best
		tuneEmit("TUNEKEEP=%s|%s|%.1f", k, res.keep, res.best)
		if res.keep == "" {
			if err := reset(k, kn.orig); err != nil {
				return fmt.Errorf("could not put %s back: %v", k, err)
			}
			continue
		}
		changed = append(changed, k+" "+res.keep)
		if res.cur > 0 {
			gain *= res.best / res.cur
		}
		Say(fmt.Sprintf("  keeping %s %s: %.1f against %.1f MB/s, tried in turns", k, res.keep, res.best, res.cur))
		if err := set(k, res.keep); err != nil {
			return err
		}
	}
	waitLink(name, 25)
	tuneEmit("TUNEGAIN=%.3f", gain)
	tuneEmit("TUNEDONE=%.1f|%s", last, strings.Join(changed, ", "))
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
)

type tuneResult struct {
	keep      string  // the value to keep, "" = the current one
	best, cur float64 // the median of the setting that stays, and of the current one
}

// tuneSearch finds the value that beats the current setting (""). Every value is measured once; the best one then
// meets the current setting again in turns, so a route that gets faster or slower meanwhile hits both, and the medians
// decide. measure answers 0 or less for a setting that did not work.
func tuneSearch(vals []string, measure func(v string) float64) tuneResult {
	cur := []float64{measure("")}
	top, topScore := "", 0.0
	for _, v := range vals {
		if s := measure(v); s > topScore {
			top, topScore = v, s
		}
	}
	// 10 % behind after one run each: not worth the restarts of a second look
	if top == "" || topScore < cur[0]*0.9 {
		return tuneResult{best: cur[0], cur: cur[0]}
	}
	cand := []float64{topScore}
	for i := 0; i < tuneRechecks; i++ {
		if i%2 == 0 {
			cur = append(cur, measure(""))
			cand = append(cand, measure(top))
		} else {
			cand = append(cand, measure(top))
			cur = append(cur, measure(""))
		}
	}
	c, n := median(cur), median(cand)
	if n > c*(1+tuneMargin/100.0) {
		return tuneResult{keep: top, best: n, cur: c}
	}
	return tuneResult{best: c, cur: c}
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
// current one), TUNEROW=key|value|score (-1: could not set; a value measured again sends a new row), TUNEKEEP=key|value
// kept|score, TUNEGAIN=factor over the old settings, TUNEDONE=score|changes) for the Auto tune card; a terminal never sees them.
func tuneEmit(f string, a ...any) {
	if machineOut() {
		fmt.Fprintf(Stdout, f+"\n", a...)
	}
}
