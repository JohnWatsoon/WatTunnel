package main

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/JohnWatsoon/WatTunnel/cmd/wattun/mgr"
)

// The engine is the one judge of which carriers may join a '+'-bond. The manager's pickers (mgr.CanBond) and the
// panel's (pages.js SHAPED + NOBOND) must agree with it exactly: in 4.5.0 they did not know spray and ptcp were
// single-carrier, an auto plan bonded spray, and the new tunnel never started (field report 2026-12-05).
func engineBondRefused(n string) bool {
	other := "udp"
	if n == "udp" {
		other = "tcp"
	}
	return shapedBondCarrier([]string{other, n}) != ""
}

func TestBondRuleMatchesEngine(t *testing.T) {
	for _, n := range carrierNames {
		if got, want := mgr.CanBond(n), !engineBondRefused(n); got != want {
			t.Errorf("%s: manager CanBond=%v, engine accepts it in a bond=%v", n, got, want)
		}
	}
}

func TestPanelBondRuleMatchesEngine(t *testing.T) {
	js, err := os.ReadFile("../wattun/panel/web/pages.js")
	if err != nil {
		t.Fatal(err)
	}
	panel := map[string]bool{}
	for _, set := range []string{"SHAPED", "NOBOND"} {
		m := regexp.MustCompile(`const ` + set + `=new Set\(\[([^\]]*)\]\)`).FindSubmatch(js)
		if m == nil {
			t.Fatalf("pages.js has no const %s=new Set([...])", set)
		}
		for _, q := range strings.Split(string(m[1]), ",") {
			panel[strings.Trim(strings.TrimSpace(q), `'"`)] = true
		}
	}
	for _, n := range carrierNames {
		if panel[n] != engineBondRefused(n) {
			t.Errorf("%s: panel refuses it in a bond=%v, engine refuses it=%v", n, panel[n], engineBondRefused(n))
		}
	}
}
