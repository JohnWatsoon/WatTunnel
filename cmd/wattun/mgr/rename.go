package mgr

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var renameNameRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)

// RenameTunnel gives tunnel OLD the name NEW on this server (4.0.11): its unit and hidden helpers (OLD-r,
// OLD-e-SHAPE) stop, every file named after them moves (config, key, token, auto plan, counters), paths inside
// the configs follow, and the units start again under the new name if they ran. The other server keeps its own
// name for its side; the pairing finds it by itself.
func RenameTunnel(old, nw string) error {
	switch {
	case !cfgFileExists(old):
		return fmt.Errorf("no tunnel %s", old)
	case !renameNameRe.MatchString(nw) || strings.HasSuffix(nw, "-r") || strings.Contains(nw, "-e-"):
		return fmt.Errorf("name: letters, digits, - and _, up to 32, not ending in -r")
	case old == nw:
		return fmt.Errorf("that is its name already")
	case cfgFileExists(nw) || cfgFileExists(nw+"-r") || len(extListenerNames(nw)) > 0:
		return fmt.Errorf("a tunnel called %s exists already", nw)
	}
	units := []string{old}
	if cfgFileExists(old + "-r") {
		units = append(units, old+"-r")
	}
	units = append(units, extListenerNames(old)...)
	type st struct{ active, enabled bool }
	was := map[string]st{}
	for _, u := range units {
		was[u] = st{IsActive(Unit(u)), IsEnabled(Unit(u))}
		_ = p2Systemctl("disable", "--now", Unit(u)) // stopped first: the engine writes its counters on exit
	}
	bondEvery := ""
	if fileExists(filepath.Join(unitDir(), bondRetestUnit(old)+".timer")) {
		bondEvery = bondRetestGet(old)
	}
	bondRetestDisable(old)
	to := func(u string) string { return nw + strings.TrimPrefix(u, old) }
	for _, u := range units {
		for _, dir := range []string{P.Conf, P.Run} {
			ms, _ := filepath.Glob(filepath.Join(dir, u+".*"))
			for _, m := range ms {
				dst := filepath.Join(dir, to(u)+strings.TrimPrefix(filepath.Base(m), u))
				if err := os.Rename(m, dst); err != nil {
					return fmt.Errorf("moving %s: %v (the tunnel is stopped; move it back by hand)", m, err)
				}
			}
		}
		f := filepath.Join(P.Conf, to(u)+".yml")
		if b, err := os.ReadFile(f); err == nil { // key-file and other paths name the old files
			s := string(b)
			for _, x := range []string{u, old} { // helpers (-r, -e-*) read the parent's key: both move
				s = strings.ReplaceAll(s, filepath.Join(P.Conf, x)+".", filepath.Join(P.Conf, to(x))+".")
			}
			_ = atomicWrite(f, []byte(s), 0o600)
		}
		if ax := filepath.Join(P.Conf, to(u)+".autoext"); autoExtParent(to(u)) == old { // a shaped helper names its parent
			_ = atomicWrite(ax, []byte(nw+"\n"), 0o600)
		}
	}
	for _, u := range units {
		if was[u].enabled {
			_ = p2Systemctl("enable", Unit(to(u)))
		}
		if was[u].active {
			_ = p2Systemctl("start", Unit(to(u)))
		}
	}
	if bondEvery != "" {
		bondRetestEnable(nw, bondEvery)
	}
	pruneTunnelCaches(old)
	Ok("Tunnel '" + old + "' is now '" + nw + "'.")
	return nil
}
