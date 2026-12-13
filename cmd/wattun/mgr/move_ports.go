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

// hostLink returns an active pairing link tunnel to the same Kharej host as N ("" if none). Routing
// allowOnKharej through the host link edits the parent tunnel (which propagates to -r and -e-* siblings even
// on older < 4.6.1 exit servers) and matches the exact tunnel list the web panel checks for "Ports refused".
func hostLink(n string) string {
	host := PairHost(n)
	if host == "" {
		return ""
	}
	for _, l := range IranLinks() {
		if l != n && PairHost(l) == host && IsActive(Unit(l)) {
			return l
		}
	}
	return ""
}

// allowOnKharej makes sure Kharej's side of tunnel N allows the target ports of MAPS.
func allowOnKharej(n string, maps []string) error {
	cur, paired, twin, via := "", IsPaired(n), n, n
	if paired {
		// Prefer the host's pairing link so we edit the parent tunnel (and stay in sync with tunnels.list),
		// falling back to tunnel N's own channel when there is no link or the link does not list N's twin.
		var doc scepterDoc
		var err error
		if lk := hostLink(n); lk != "" {
			if d, lerr := scepterFetchDocOr(lk); lerr == nil {
				var lnames []string
				for _, r := range d.Tunnels {
					lnames = append(lnames, r.Name)
				}
				ltwin := KharejTwin(n, lnames)
				for _, r := range d.Tunnels {
					if r.Name == ltwin {
						doc, via, twin = d, lk, ltwin
						break
					}
				}
			}
		}
		if via == n {
			doc, err = scepterFetchDocOr(n)
			if err != nil {
				return fmt.Errorf("cannot reach the exit server for %s: %v", n, err)
			}
			names := []string{}
			for _, r := range doc.Tunnels {
				names = append(names, r.Name)
			}
			twin = KharejTwin(n, names)
		}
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
		if t != "" && !allowHas(cur, t) {
			add = append(add, t)
		}
	}
	if len(add) == 0 {
		return nil
	}
	if !paired {
		return fmt.Errorf("The exit server's side of %s does not allow port %s; add it there first (the exit console: the tunnel's ports)", n, strings.Join(add, ", "))
	}
	var cleanCur []string
	for _, e := range strings.Split(cur, ",") {
		if i := strings.Index(e, "#"); i >= 0 {
			e = e[:i]
		}
		if e = strings.Trim(strings.TrimSpace(e), `"'`); e != "" {
			cleanCur = append(cleanCur, e)
		}
	}
	next := strings.Join(append(cleanCur, add...), ",")
	_, refused, err := KharejCall(via, "tunnel.edit", map[string]any{"name": twin, "ports": next})
	if err != nil {
		return err
	}
	if refused != "" {
		return fmt.Errorf("%s", refused)
	}
	return nil
}

// allowHas: does the Kharej allowlist LIST ("443,2000-2010,53/udp"; empty = every port) admit target T ("443",
// "53/udp")? Accepts every server-valid form: /tcp (same as bare), /udp, /both, listen:target mappings,
// target ranges, quotes, case variations and inline # comments (4.6.1).
func allowHas(list, t string) bool {
	if strings.TrimSpace(list) == "" {
		return true
	}
	port, proto, _ := strings.Cut(strings.ToLower(strings.TrimSpace(t)), "/")
	if proto == "tcp" {
		proto = ""
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return false
	}
	for _, e := range strings.Split(list, ",") {
		if i := strings.Index(e, "#"); i >= 0 {
			e = e[:i]
		}
		e = strings.ToLower(strings.Trim(strings.TrimSpace(e), `"'`))
		if e == "" {
			continue
		}
		ep, eproto, _ := strings.Cut(e, "/")
		both := eproto == "both" || eproto == "tcp+udp" || eproto == "udp+tcp" || eproto == "tcpudp" || eproto == "udptcp"
		if !both {
			if eproto == "tcp" {
				eproto = ""
			}
			if eproto != proto {
				continue
			}
		}
		// listen:target (or listenLo-listenHi:targetLo-targetHi): server allowlist checks the target side
		if _, tgt, mapped := strings.Cut(ep, ":"); mapped {
			ep = strings.TrimSpace(tgt)
		}
		lo, hi, isRange := strings.Cut(ep, "-")
		l, err1 := strconv.Atoi(strings.TrimSpace(lo))
		if err1 != nil || l < 1 {
			continue
		}
		h := l
		if isRange {
			var err2 error
			h, err2 = strconv.Atoi(strings.TrimSpace(hi))
			if err2 != nil || h < l {
				continue
			}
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
	hello := ""
	own := names == nil
	if cl, err := scepterDial(n); err == nil {
		if r, err := cl.Call("scepter.hello", nil); err == nil && r.Code == scepterCodeOK {
			if h, ok := r.Params["host"].(map[string]any); ok {
				hello, _ = h["tunnel"].(string)
			}
		}
		if own {
			doc, _ := scepterFetchDoc(cl)
			for _, r := range doc.Tunnels {
				names = append(names, r.Name)
			}
		}
	}
	if t = twinOf(hello, names, IsReverse(n)); t != "" {
		if own || !IsReverse(n) { // a caller's list may hide the -r halves, which only a reverse tunnel needs
			twinMu.Lock()
			twins[n] = t
			twinMu.Unlock()
		}
		return t
	}
	// 4.6.2: if Kharej explicitly named this tunnel's own exit unit in scepter.hello and it is NOT in names
	// (e.g. names came from a different non-link tunnel's single-item tunnels.list), NEVER fall through to
	// twinByList and attach an unrelated tunnel's allowlist to N.
	if hello != "" {
		return hello
	}
	return twinByList(n, names)
}

// CachedKharejTwin resolves Iran tunnel N's exit twin against NAMES without dialing N's scepter socket (used
// for stopped/inactive tunnels in the web panel so Delete still knows which exit tunnel to remove, 4.6.3).
func CachedKharejTwin(n string, names []string) string {
	if len(names) == 0 {
		return ""
	}
	twinMu.Lock()
	t := twins[n]
	twinMu.Unlock()
	if m := twinOf(t, names, IsReverse(n)); m != "" {
		return m
	}
	if m := twinOf(n, names, IsReverse(n)); m != "" {
		return m
	}
	return ""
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
	// an older exit server reporting a shaped helper (NAME-e-l2tpv3) maps to parent NAME when listed
	if i := strings.Index(hello, "-e-"); i > 0 && slices.Contains(names, hello[:i]) {
		return hello[:i]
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
