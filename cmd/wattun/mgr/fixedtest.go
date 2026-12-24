package mgr

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// fixedTest is the carrier test of a tunnel made with one fixed carrier (4.1.1). Its Kharej side listens on
// that one carrier only, so there is nothing else to test against. Through the pairing Kharej makes a second,
// auto tunnel with the same ports (every carrier at once, the test plan in its token); the normal carrier test
// runs against that. A pick moves this tunnel onto the new Kharej tunnel (its key, the picked carrier) and the
// old Kharej half goes; no pick, or a failed switch, removes the new one again and nothing changed.
type fixedTest struct {
	name, oldTwin, newTwin string
	raw                    string // the test tunnel's token as Kharej gave it, kept as NAME.auto
	tok                    Token
	adopted                bool
}

// exitTest is one line of NAME.exittest: a tunnel this server still has to delete on the exit server. A test that
// dies (a crash, a lost link) cannot remove its own test tunnel, and a plain pairing does not list it, so the name
// is written down before the tunnel is made. The next test and auto-heal delete what is still in the file.
type exitTest struct{ tunnel, pair string }

func exitTests(name string) (out []exitTest) {
	for _, l := range strings.Split(mustRead(filepath.Join(P.Conf, name+".exittest")), "\n") {
		if f := strings.Fields(l); len(f) == 2 {
			out = append(out, exitTest{f[0], f[1]})
		}
	}
	return out
}

func saveExitTests(name string, list []exitTest) error {
	f := filepath.Join(P.Conf, name+".exittest")
	if len(list) == 0 {
		_ = os.Remove(f)
		return nil
	}
	var b strings.Builder
	for _, t := range list {
		b.WriteString(t.tunnel + " " + t.pair + "\n")
	}
	return atomicWrite(f, []byte(b.String()), 0o600)
}

func addExitTest(name, tunnel, pair string) error {
	return saveExitTests(name, append(exitTests(name), exitTest{tunnel, orStr(pair, "-")}))
}

func dropExitTest(name, tunnel string) {
	_ = saveExitTests(name, slices.DeleteFunc(exitTests(name), func(t exitTest) bool { return t.tunnel == tunnel }))
}

// deleteExitTest deletes TUNNEL on the exit server and forgets it once it is gone there. "self" means NAME itself
// runs on it by now, so it is no leftover: that delete is never sent through another tunnel, which would obey.
func deleteExitTest(name, tunnel string) error {
	p, code, err := kharejCall(name, "tunnel.delete", map[string]any{"name": tunnel, "confirm": tunnel}, false)
	if err != nil {
		return err
	}
	if _, self := p["self"]; code != scepterCodeOK && code != scepterCodeNotFound && !self {
		return errors.New(KharejRefusal(code, p))
	}
	dropExitTest(name, tunnel)
	return nil
}

// sweepExitTests deletes what earlier tests of NAME left on the exit server. The caller holds NAME's test lock.
func sweepExitTests(name string) {
	left := exitTests(name)
	if len(left) == 0 {
		return
	}
	doc, err := scepterFetchDocOr(name)
	if err != nil {
		return // no link now: the next pass tries again
	}
	live := KharejTwin(name, nil)
	if live == "" {
		return
	}
	for _, t := range left {
		if t.tunnel == strings.TrimSuffix(live, "-r") || t.pair != orStr(doc.PairUUID, "-") {
			dropExitTest(name, t.tunnel) // NAME runs on it, or NAME was moved to another exit server
		} else if deleteExitTest(name, t.tunnel) == nil {
			envLogger("wattun-heal", "removed "+t.tunnel+" on the exit server: a carrier test of "+name+" had left it there")
		}
	}
}

// sweepAllExitTests is sweepExitTests for every tunnel without a running test (auto-heal, every 5 minutes).
func sweepAllExitTests() {
	fs, _ := filepath.Glob(filepath.Join(P.Conf, "*.exittest"))
	for _, f := range fs {
		n := strings.TrimSuffix(filepath.Base(f), ".exittest")
		if !fileExists(filepath.Join(P.Conf, n+".yml")) {
			_ = os.Remove(f)
			continue
		}
		if unlock, ok := lockTest(n); ok {
			sweepExitTests(n)
			unlock()
		}
	}
}

// lockTest allows one carrier test per tunnel at a time. The kernel drops the lock when the test's process dies.
func lockTest(name string) (unlock func(), ok bool) {
	_ = os.MkdirAll(P.Run, 0o755)
	f, ok := flockFile(filepath.Join(P.Run, name+".test.lock"))
	return func() { _ = f.Close() }, ok
}

var autoTwinRe = regexp.MustCompile(`(-auto[0-9]+)?(-r)?$`)

// testTunnelName is a new name for the test tunnel of the exit server's TWIN: "Gaming-auto4821". Random, because a
// plain pairing lists only its own tunnel: the names already taken there are not visible from here.
func testTunnelName(twin string) string {
	base := autoTwinRe.ReplaceAllString(twin, "")
	if len(base) > 23 { // 32 is the longest name an exit server takes
		base = base[:23]
	}
	return fmt.Sprintf("%s-auto%d", base, 1000+randU16()%9000)
}

func fixedTestOpen(name string) (*fixedTest, error) {
	if !IsPaired(name) {
		return nil, fmt.Errorf("%s was made with one carrier (%s) and is not paired with its exit server, so this server cannot ask the exit server to open the other carriers for a test. Pair it (exit servers, Add the exit server) and test again", name, orStr(Cfg(name, "carrier"), "?"))
	}
	doc, err := scepterFetchDocOr(name)
	if err != nil {
		return nil, fmt.Errorf("cannot reach the exit server for %s: %v", name, err)
	}
	var names []string
	for _, r := range doc.Tunnels {
		names = append(names, r.Name)
	}
	twin := KharejTwin(name, names)
	ports := ""
	for _, r := range doc.Tunnels {
		if r.Name == twin {
			ports = r.Ports
		}
	}
	if twin == "" {
		return nil, fmt.Errorf("could not tell which tunnel on the exit server is %s's other side", name)
	}
	if ports == "" { // the exit side has no allowlist of its own
		ports = MapsAllowStr(YmlMaps(name))
	}
	sweepExitTests(name)
	f := &fixedTest{name: name, oldTwin: twin}
	for try := 0; ; try++ {
		f.newTwin = testTunnelName(twin)
		Hint("The exit server opens every carrier for " + name + " as " + f.newTwin + " (its own tunnel " + twin + " keeps running) ...")
		if NonInteractive {
			fmt.Fprintf(Stdout, "KHAREJ_TEST=%s\n", f.newTwin)
		}
		if err := addExitTest(name, f.newTwin, doc.PairUUID); err != nil {
			return nil, err
		}
		_, f.raw, err = KharejCreate(name, f.newTwin, "auto", ports, "")
		var no *kharejRefused
		if errors.As(err, &no) && try < 3 {
			if no.code == scepterCodeNameTaken { // someone else's tunnel: never delete it, take another name
				dropExitTest(name, f.newTwin)
				continue
			}
			if no.code == scepterCodeRate && no.params["resource"] == "create" {
				dropExitTest(name, f.newTwin)
				Hint("The exit server takes one new tunnel every 10 s, waiting ...")
				timeSleep(11000)
				continue
			}
		}
		break
	}
	if err == nil {
		if f.tok, err = ReadToken(f.raw); err == nil && f.tok.Auto != "" {
			f.tok = ip6Tok(name, f.tok)
			return f, nil
		}
		err = fmt.Errorf("its test tunnel has no test plan (update the exit server to 3.6.1 or newer)")
	}
	var no *kharejRefused
	if errors.As(err, &no) && no.code != scepterCodeInternal {
		dropExitTest(name, f.newTwin) // refused before anything was made there
	} else {
		f.close()
	}
	return nil, fmt.Errorf("The exit server could not open the carriers for the test: %v", err)
}

// close removes the test tunnel on Kharej unless this tunnel moved onto it.
func (f *fixedTest) close() {
	if f.adopted {
		return
	}
	err := deleteExitTest(f.name, f.newTwin)
	if err != nil { // a failed switch has just restarted this tunnel: wait for its link
		if err = waitPaired(f.name, exitTestWait); err == nil {
			err = deleteExitTest(f.name, f.newTwin)
		}
	}
	if err != nil {
		Warn(fmt.Sprintf("The test tunnel %s is still on the exit server (%v). This server deletes it by itself once the link is back.", f.newTwin, err))
	}
}

var exitTestWait = 45 * time.Second

// sharedSide counts the other servers on the old exit tunnel, by the addresses its clients come from. 0 when that
// cannot be told: through a CDN the addresses are its edges, and an exit server before 5.0.2 does not send them.
func (f *fixedTest) sharedSide() int {
	host, _ := SplitHP(f.tok.Peer)
	if p := Cfg(f.name, "peer"); !strings.Contains(p, host) && !strings.Contains(p, mainHost(host)) {
		return 0
	}
	p, _, err := kharejCall(f.name, "tunnel.stats", map[string]any{"name": f.oldTwin}, false)
	if err != nil {
		return 0
	}
	ips := map[string]bool{}
	list, _ := p["clients"].([]any)
	for _, c := range list {
		m, _ := c.(map[string]any)
		ip, _ := m["ip"].(string)
		if age, _ := m["age_ms"].(float64); ip != "" && age < 60000 {
			ips[ip] = true
		}
	}
	return max(len(ips)-1, 0)
}

// adopt switches this tunnel to the picked carrier of the test tunnel: its key, then the variant through
// autoApply with a verified link. A dead link restores the old config and key, and the old Kharej half
// was never touched. On success the auto token is kept (NAME.auto), so Change carrier and later tests work
// like on any auto tunnel, and the old Kharej half is deleted, unless another entry server uses it too.
func (f *fixedTest) adopt(ch atChoice, tuneKeys []string) error {
	n := f.name
	yml := filepath.Join(P.Conf, n+".yml")
	kf := filepath.Join(P.Conf, n+".key")
	oldYml, err := os.ReadFile(yml)
	if err != nil {
		return err
	}
	oldKey, keyErr := os.ReadFile(kf)
	restore := func() {
		_ = atomicWrite(yml, oldYml, 0o600)
		if keyErr == nil {
			_ = atomicWrite(kf, oldKey, 0o600)
		} else {
			os.Remove(kf)
		}
		_ = Restart(Unit(n))
	}
	shared := f.sharedSide() // asked now: after the switch the pairing answers for the new tunnel only
	// the new key in this tunnel's own key file: a shared key-file (rws1: /etc/icmpx/wat.key) stays untouched
	if err := atomicWrite(kf, []byte(f.tok.Key+"\n"), 0o600); err != nil {
		return err
	}
	_ = UnsetValue(n, "key")
	_ = SetValue(n, "key-file", kf)
	// written first, so a crash in the middle leaves no unknown tunnel: the sweep keeps the one NAME runs on
	pair := "-"
	for _, t := range exitTests(n) {
		if t.tunnel == f.newTwin {
			pair = t.pair
		}
	}
	if shared == 0 {
		_ = addExitTest(n, f.oldTwin, pair)
	}
	saved := atVerify
	atVerify = true
	err = autoApply(n, ch, tuneKeys)
	atVerify = saved
	if err != nil {
		restore()
		dropExitTest(n, f.oldTwin)
		return fmt.Errorf("%s did not link on %s, so it stays as it was: %v", n, ch.Label, err)
	}
	if err := atomicWrite(filepath.Join(P.Conf, n+".auto"), []byte(f.raw+"\n"), 0o600); err != nil {
		Warn("Could not save " + n + ".auto: " + err.Error())
	}
	f.adopted = true
	dropExitTest(n, f.newTwin)
	twinMu.Lock()
	delete(twins, n)
	twinMu.Unlock()
	if shared > 0 {
		Ok(n + " now runs on the exit server's " + f.newTwin + ".")
		Warn(fmt.Sprintf("Its old side %s stays there: %d other server(s) still use it. Delete it on the exit server when none does.", f.oldTwin, shared))
	} else if err := deleteExitTest(n, f.oldTwin); err != nil {
		Warn(fmt.Sprintf("%s now runs on the exit server's %s; its old side %s is still there (%v). This server deletes it by itself within minutes.", n, f.newTwin, f.oldTwin, err))
	} else {
		Ok(n + " now runs on the exit server's " + f.newTwin + "; the old side " + f.oldTwin + " was removed.")
	}
	return nil
}
