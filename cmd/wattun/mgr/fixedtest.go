package mgr

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
	if twin == "" || ports == "" {
		return nil, fmt.Errorf("could not tell which tunnel on the exit server is %s's other side", name)
	}
	nw := ""
	for i := 1; i < 50 && nw == ""; i++ {
		c := fmt.Sprintf("%s-auto%d", strings.TrimSuffix(twin, "-r"), i)
		if len(c) <= 32 && !slices.Contains(names, c) && !slices.Contains(names, c+"-r") {
			nw = c
		}
	}
	if nw == "" {
		return nil, fmt.Errorf("no free name on the exit server for the test tunnel")
	}
	Hint("The exit server opens every carrier for " + name + " as " + nw + " (its own tunnel " + twin + " keeps running) ...")
	if NonInteractive {
		fmt.Fprintf(Stdout, "KHAREJ_TEST=%s\n", nw)
	}
	raw, err := KharejCreate(name, nw, "auto", ports, "")
	if err != nil {
		return nil, fmt.Errorf("The exit server could not open the carriers for the test: %v", err)
	}
	tok, err := ReadToken(raw)
	if err != nil || tok.Auto == "" {
		ft := &fixedTest{name: name, newTwin: nw}
		ft.close()
		return nil, fmt.Errorf("The exit server's test tunnel has no test plan (update the exit server to 3.6.1 or newer)")
	}
	return &fixedTest{name: name, oldTwin: twin, newTwin: nw, raw: raw, tok: tok}, nil
}

// close removes the test tunnel on Kharej unless this tunnel moved onto it.
func (f *fixedTest) close() {
	if f.adopted {
		return
	}
	if _, refused, err := KharejCall(f.name, "tunnel.delete", map[string]any{"name": f.newTwin, "confirm": f.newTwin}); err != nil || refused != "" {
		Warn(fmt.Sprintf("Could not remove the test tunnel %s on the exit server (%v %s): delete it there.", f.newTwin, err, refused))
	}
}

// adopt switches this tunnel to the picked carrier of the test tunnel: its key, then the variant through
// autoApply with a verified link. A dead link restores the old config and key, and the old Kharej half
// was never touched. On success the auto token is kept (NAME.auto), so Change carrier and later tests work
// like on any auto tunnel, and the old Kharej half is deleted.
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
	// the new key in this tunnel's own key file: a shared key-file (rws1: /etc/icmpx/wat.key) stays untouched
	if err := atomicWrite(kf, []byte(f.tok.Key+"\n"), 0o600); err != nil {
		return err
	}
	_ = UnsetValue(n, "key")
	_ = SetValue(n, "key-file", kf)
	saved := atVerify
	atVerify = true
	err = autoApply(n, ch, tuneKeys)
	atVerify = saved
	if err != nil {
		restore()
		return fmt.Errorf("%s did not link on %s, so it stays as it was: %v", n, ch.Label, err)
	}
	if err := atomicWrite(filepath.Join(P.Conf, n+".auto"), []byte(f.raw+"\n"), 0o600); err != nil {
		Warn("Could not save " + n + ".auto: " + err.Error())
	}
	f.adopted = true
	twinMu.Lock()
	delete(twins, n)
	twinMu.Unlock()
	if _, refused, err := KharejCall(n, "tunnel.delete", map[string]any{"name": f.oldTwin, "confirm": f.oldTwin}); err != nil || refused != "" {
		Warn(fmt.Sprintf("%s now runs on the exit server's %s; its old side %s could not be removed (%v %s): delete it on the exit server.", n, f.newTwin, f.oldTwin, err, refused))
	} else {
		Ok(n + " now runs on the exit server's " + f.newTwin + "; the old side " + f.oldTwin + " was removed.")
	}
	return nil
}
