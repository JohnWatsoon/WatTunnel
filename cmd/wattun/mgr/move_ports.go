package mgr

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// MovePorts moves the port mappings SPECS (as YmlMaps lists them) from Iran tunnel FROM to Iran tunnel TO (4.0.3).
// The Kharej side of TO must allow each target port: a paired TO gets the missing ones added to its Kharej
// allowlist first (tunnel.edit restarts that unit); an unpaired one must already allow them. Then FROM drops the
// ports before TO takes them, since both cannot listen on one public port, and FROM gets them back if TO's write fails.
func MovePorts(from, to string, specs []string) error {
	if from == to {
		return fmt.Errorf("pick another tunnel")
	}
	if !cfgFileExists(from) || !cfgFileExists(to) || Role(from) != "Iran" || Role(to) != "Iran" {
		return fmt.Errorf("ports move between the entry tunnels")
	}
	a, b := YmlMaps(from), YmlMaps(to)
	move := map[string]bool{}
	for _, s := range specs {
		n, err := NormSpec(s)
		if err != nil {
			return fmt.Errorf("%q: %v", s, err)
		}
		for _, x := range n {
			move[x] = true
		}
	}
	var keep, moved []string
	for _, m := range a {
		if move[m] {
			moved = append(moved, m)
			delete(move, m)
		} else {
			keep = append(keep, m)
		}
	}
	if len(move) > 0 || len(moved) == 0 {
		return fmt.Errorf("%s does not forward those ports", from)
	}
	if len(keep) == 0 {
		return fmt.Errorf("%s needs at least one port left", from)
	}
	for _, m := range moved {
		for _, x := range b {
			if SpecL(x) == SpecL(m) && SpecP(x) == SpecP(m) {
				return fmt.Errorf("%s already listens on port %s", to, SpecL(m))
			}
		}
	}
	if err := allowOnKharej(to, moved); err != nil {
		return err
	}
	if err := WritePorts(from, keep); err != nil {
		return err
	}
	if err := WritePorts(to, append(b, moved...)); err != nil {
		_ = WritePorts(from, a)
		return err
	}
	return nil
}

// AllowMissingOnKharej adds any target ports of paired entry tunnel N that its exit side does not yet allow (4.5.7).
func AllowMissingOnKharej(n string) error {
	if !cfgFileExists(n) || Role(n) != "Iran" {
		return fmt.Errorf("only entry tunnels have ports to allow on an exit server")
	}
	return allowOnKharej(n, YmlMaps(n))
}

// allowOnKharej makes sure Kharej's side of tunnel N allows the target ports of MAPS.
func allowOnKharej(n string, maps []string) error {
	cur, paired, twin := "", IsPaired(n), n
	if paired {
		doc, err := scepterFetchDocOr(n)
		if err != nil {
			return fmt.Errorf("cannot reach the exit server for %s: %v", n, err)
		}
		names := []string{}
		for _, r := range doc.Tunnels {
			names = append(names, r.Name)
		}
		twin = KharejTwin(n, names)
		found := false
		for _, r := range doc.Tunnels {
			if r.Name == twin {
				cur, found = r.Ports, true
			}
		}
		if !found {
			return fmt.Errorf("could not tell which tunnel on the exit server is %s's other side", n)
		}
		// an exit server before 4.5.3 sends no ports for the tunnel that carries the pairing itself, which read
		// as "every port allowed": take the token's list then, so the moved ports are really added (field 4.5.2)
		if cur == "" {
			if tok, err := ReadToken(TokenOf(n)); err == nil {
				cur = tok.Ports
			}
			if tok, err := readAutoTok(n); cur == "" && err == nil {
				cur = tok.Ports
			}
		}
	} else if tok, err := ReadToken(TokenOf(n)); err == nil {
		cur = tok.Ports
	}
	var add []string
	for _, t := range strings.Split(MapsAllowStr(maps), ",") {
		if !allowHas(cur, t) {
			add = append(add, t)
		}
	}
	if len(add) == 0 {
		return nil
	}
	if !paired {
		return fmt.Errorf("The exit server's side of %s does not allow port %s; add it there first (the exit console: the tunnel's ports)", n, strings.Join(add, ", "))
	}
	next := strings.Join(add, ",")
	if c := strings.Trim(cur, ", "); c != "" {
		next = c + "," + next
	}
	_, refused, err := KharejCall(n, "tunnel.edit", map[string]any{"name": twin, "ports": next})
	if err != nil {
		return err
	}
	if refused != "" {
		return fmt.Errorf("%s", refused)
	}
	return nil
}

// allowHas: does the Kharej allowlist LIST ("443,2000-2010,53/udp"; empty = every port) admit target T ("443",
// "53/udp")?
func allowHas(list, t string) bool {
	if strings.TrimSpace(list) == "" {
		return true
	}
	port, proto, _ := strings.Cut(t, "/")
	p, _ := strconv.Atoi(port)
	for _, e := range strings.Split(list, ",") {
		e = strings.TrimSpace(e)
		ep, eproto, _ := strings.Cut(e, "/")
		if eproto != proto {
			continue
		}
		lo, hi, isRange := strings.Cut(ep, "-")
		l, _ := strconv.Atoi(lo)
		h := l
		if isRange {
			h, _ = strconv.Atoi(hi)
		}
		if p >= l && p <= h {
			return true
		}
	}
	return false
}

var (
	twinMu sync.Mutex
	twins  = map[string]string{}
)

// KharejTwin is the name of Iran tunnel N's other side on Kharej. The two names often differ (the wizard's
// defaults are "iran" and "kharej"). A 4.0.11+ Kharej names its tunnel in the hello; that name is checked against
// Kharej's list for this pairing, which may hold the reverse half "NAME-r" instead (4.0.12). Without a hello
// name: the same name when Kharej has it, else Kharej's only tunnel, else N. NAMES are Kharej's tunnels (fetched
// when nil).
func KharejTwin(n string, names []string) string {
	twinMu.Lock()
	t := twins[n]
	twinMu.Unlock()
	// the cache predates a switch between direct and reverse: a reverse tunnel's other side is NAME-r, a direct
	// one's is NAME. A stale "tunnel" sent moved ports to the wrong allowlist and every one was refused (field 4.5.3)
	if b, ok := strings.CutSuffix(t, "-r"); ok && !IsReverse(n) && (names == nil || slices.Contains(names, b)) {
		t = b
	} else if !ok && t != "" && IsReverse(n) && slices.Contains(names, t+"-r") {
		t += "-r"
	}
	if t != "" && (names == nil || slices.Contains(names, t)) { // gone from the list: renamed or deleted on Kharej
		return t
	}
	t = ""
	own := names == nil
	if cl, err := scepterDial(n); err == nil {
		if r, err := cl.Call("scepter.hello", nil); err == nil && r.Code == scepterCodeOK {
			if h, ok := r.Params["host"].(map[string]any); ok {
				t, _ = h["tunnel"].(string)
			}
		}
		if own {
			doc, _ := scepterFetchDoc(cl)
			for _, r := range doc.Tunnels {
				names = append(names, r.Name)
			}
		}
	}
	if t = twinOf(t, names, IsReverse(n)); t != "" {
		if own || !IsReverse(n) { // a caller's list may hide the -r halves, which only a reverse tunnel needs
			twinMu.Lock()
			twins[n] = t
			twinMu.Unlock()
		}
		return t
	}
	return twinByList(n, names)
}

// twinOf matches Kharej's hello name HELLO to its listed tunnels: the name itself, else its reverse half, else
// the one listed tunnel of that family. "" = no match (an empty list trusts the hello).
func twinOf(hello string, names []string, rev bool) string {
	switch {
	case hello == "":
		return ""
	case rev && slices.Contains(names, hello+"-r"): // a reverse tunnel's Kharej side is the dialer, NAME-r
		return hello + "-r"
	case len(names) == 0 || slices.Contains(names, hello):
		return hello
	case slices.Contains(names, hello+"-r"):
		return hello + "-r"
	}
	var fam []string
	for _, x := range names {
		if strings.HasPrefix(x, hello+"-") {
			fam = append(fam, x)
		}
	}
	if len(fam) == 1 {
		return fam[0]
	}
	return ""
}

func twinByList(n string, names []string) string {
	if slices.Contains(names, n) {
		return n
	}
	if len(names) == 1 {
		return names[0]
	}
	return n
}

// PortsNotAllowed is the target ports of entry tunnel N that ALLOW, the exit side's allowlist ("" = every port),
// does not hold: users connect to them and the exit server cuts them at once, while the tunnel itself shows Up
// (4.5.5; field report: a tunnel built from the pairing token allowed only port 1).
func PortsNotAllowed(n, allow string) []string {
	if strings.TrimSpace(allow) == "" {
		return nil
	}
	var out []string
	for _, t := range strings.Split(MapsAllowStr(YmlMaps(n)), ",") {
		if t != "" && !allowHas(allow, t) {
			out = append(out, t)
		}
	}
	return out
}
