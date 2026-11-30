package mgr

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Rename moves every file of the tunnel and its helper units and points key-file at the moved key.
func TestRenameTunnel(t *testing.T) {
	oldP, oldSys := P, p2Systemctl
	defer func() { P, p2Systemctl = oldP, oldSys }()
	P.Conf, P.Run = t.TempDir(), t.TempDir()
	p2Systemctl = func(...string) error { return nil }
	w := func(n, s string) {
		if err := os.WriteFile(filepath.Join(P.Conf, n), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w("iran.yml", "mode: client\nkey-file: "+filepath.Join(P.Conf, "iran.key")+"\n")
	w("iran.key", "k\n")
	w("iran.auto", "a\n")
	w("iran.yml.totals.json", "{}")
	w("iran-e-gre.yml", "mode: server\nkey-file: "+filepath.Join(P.Conf, "iran.key")+"\n") // helpers use the parent's key
	w("iran-e-gre.autoext", "iran\n")
	w("iran-r.yml", "mode: server\nkey-file: "+filepath.Join(P.Conf, "iran.key")+"\n")
	w("iranx.yml", "mode: client\n")                // another tunnel whose name starts the same: untouched
	if got := autoExtNames("iran"); len(got) != 1 { // .autoext ends in a newline (the Go port missed it before 4.0.12)
		t.Fatalf("autoExtNames = %v, want [iran-e-gre]", got)
	}
	if err := RenameTunnel("iran", "home"); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"home.yml", "home.key", "home.auto", "home.yml.totals.json", "home-e-gre.yml", "iranx.yml"} {
		if _, err := os.Stat(filepath.Join(P.Conf, f)); err != nil {
			t.Fatalf("%s missing", f)
		}
	}
	for _, f := range []string{"iran.yml", "iran.key", "iran-e-gre.yml"} {
		if _, err := os.Stat(filepath.Join(P.Conf, f)); err == nil {
			t.Fatalf("%s still there", f)
		}
	}
	b, _ := os.ReadFile(filepath.Join(P.Conf, "home.yml"))
	if !strings.Contains(string(b), filepath.Join(P.Conf, "home.key")) {
		t.Fatalf("key-file not moved: %s", b)
	}
	for _, h := range []string{"home-e-gre.yml", "home-r.yml"} {
		if b, _ := os.ReadFile(filepath.Join(P.Conf, h)); !strings.Contains(string(b), filepath.Join(P.Conf, "home.key")) {
			t.Fatalf("%s still reads the old key: %s", h, b)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(P.Conf, "home-e-gre.autoext")); strings.TrimSpace(string(b)) != "home" {
		t.Fatalf("autoext names %q, want home", b)
	}
	if RenameTunnel("home", "iranx") == nil || RenameTunnel("home", "bad name") == nil {
		t.Fatal("taken or bad names must be refused")
	}
}

// A helper whose auto tunnel is gone is an orphan for heal to remove (4.1.2); one with a live parent is not.
func TestOrphanHelpers(t *testing.T) {
	oldP := P
	defer func() { P = oldP }()
	P.Conf = t.TempDir()
	w := func(n, s string) { os.WriteFile(filepath.Join(P.Conf, n), []byte(s), 0o600) }
	w("live.yml", "mode: server\n")
	w("live-e-gre.yml", "mode: server\n")
	w("live-e-gre.autoext", "live\n")
	w("gone-e-gre.yml", "mode: server\n")
	w("gone-e-gre.autoext", "gone\n")
	if got := orphanHelpers(); len(got) != 1 || got[0] != "gone-e-gre" {
		t.Fatalf("orphanHelpers = %v, want [gone-e-gre]", got)
	}
}
