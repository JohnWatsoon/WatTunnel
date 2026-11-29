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
	w("iran-e-gre.yml", "mode: client\n")
	w("iranx.yml", "mode: client\n") // another tunnel whose name starts the same: untouched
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
	if RenameTunnel("home", "iranx") == nil || RenameTunnel("home", "bad name") == nil {
		t.Fatal("taken or bad names must be refused")
	}
}
