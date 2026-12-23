package mgr

import (
	"fmt"
	"strings"
)

// TuneLive is Auto tune (4.0.11): it keeps the tunnel's carrier and re-measures it with each value of that
// carrier's tuning settings (sessions, conns), keeping the fastest. No other carrier is tested. Each try restarts
// the tunnel, so open connections drop for a few seconds per try. A reverse tunnel's conns live on Kharej (the
// dialing side) and are set there through the pairing; the rest is this side's config.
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
	knobs := atTuneKnobs(kind, car)
	if knobs == "" {
		Ok(car + " has no sessions or connections setting to tune; nothing changed.")
		return nil
	}
	if rev && !IsPaired(name) {
		return fmt.Errorf("a reverse tunnel's connections are set on the exit server, and %s is not paired", name)
	}
	twin := ""
	if rev {
		if twin = KharejTwin(name, nil); twin == "" {
			return fmt.Errorf("could not tell which tunnel on the exit server is %s's other side", name)
		}
	}
	set := func(k, v string) error {
		if rev {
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
	score := func() float64 {
		if !waitLink(name, 25) {
			return 0
		}
		d, _ := SpeedTestOnce(name, "down", 8)
		u, _ := SpeedTestOnce(name, "up", 8)
		if !d.OK || !u.OK {
			return 0
		}
		return d.MBps + u.MBps
	}
	Say(fmt.Sprintf("  Tuning %s on %s: %s", name, car, knobs))
	tuneEmit("TUNEPLAN=%s|%s", car, knobs)
	tuneEmit("TUNENOW=now|")
	base := score()
	Say(fmt.Sprintf("  now: %.1f MB/s down+up", base))
	tuneEmit("TUNEBASE=%.1f", base)
	var changed []string
	chosenSessions := atoi(Cfg(name, "sessions"))
	if chosenSessions < 1 {
		chosenSessions = 1
	}
	for _, kv := range strings.Fields(knobs) {
		k, vals, _ := strings.Cut(kv, ":")
		orig := Cfg(name, k) // "" for a reverse tunnel (Kharej holds it) or an engine default
		best, keep := base, ""
		tuneEmit("TUNECUR=%s|%s", k, orig)
		for _, v := range strings.Split(vals, ",") {
			if v == orig {
				continue
			}
			if k == "conns" && atTuneSkipConn(chosenSessions, atoi(v)) {
				continue
			}
			tuneEmit("TUNENOW=%s|%s", k, v)
			if err := set(k, v); err != nil {
				Warn(k + " " + v + ": " + err.Error())
				tuneEmit("TUNEROW=%s|%s|-1", k, v)
				continue
			}
			s := score()
			Say(fmt.Sprintf("  %s %s: %.1f MB/s", k, v, s))
			tuneEmit("TUNEROW=%s|%s|%.1f", k, v, s)
			if s > best*1.1 { // 10 %: below that it is noise between two runs
				best, keep = s, v
			}
		}
		tuneEmit("TUNEKEEP=%s|%s|%.1f", k, keep, best)
		if k == "sessions" && keep != "" {
			if n := atoi(keep); n >= 1 {
				chosenSessions = n
			}
		}
		switch {
		case keep != "":
			changed = append(changed, k+" "+keep)
			base = best
			if err := set(k, keep); err != nil {
				return err
			}
		case rev: // Kharej's old value is not known here: the default is the safe way back
			_, _, _ = KharejCall(name, "tunnel.edit", map[string]any{"name": twin, "drop": []string{k}})
		case orig != "":
			_ = set(k, orig)
		default:
			_ = UnsetValue(name, k)
			_ = Restart(Unit(name))
		}
	}
	waitLink(name, 25)
	tuneEmit("TUNEDONE=%.1f|%s", base, strings.Join(changed, ", "))
	if len(changed) == 0 {
		Ok(fmt.Sprintf("%s already runs at its fastest settings (%.1f MB/s)", car, base))
		return nil
	}
	Ok(fmt.Sprintf("Tuned %s: %s (%.1f MB/s down+up)", car, strings.Join(changed, ", "), base))
	return nil
}

// tuneEmit prints the panel's machine lines (TUNEPLAN=car|knobs, TUNEBASE=score, TUNECUR=key|value now,
// TUNENOW=key|value under test, TUNEROW=key|value|score (-1: could not set), TUNEKEEP=key|value kept|score,
// TUNEDONE=score|changes) for the Auto tune card; a terminal never sees them.
func tuneEmit(f string, a ...any) {
	if machineOut() {
		fmt.Fprintf(Stdout, f+"\n", a...)
	}
}
