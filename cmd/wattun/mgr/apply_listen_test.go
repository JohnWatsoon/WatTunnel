package mgr

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A switch to a reverse pool carrier writes listen as ":PORT"; a bare "PORT" made the engine exit
// ("missing port in address") and every switch rolled back (4.0.5 and before).
func TestAutoApplyReverseListenHasColon(t *testing.T) {
	oldP, oldQ, oldV, oldE := P, atQuiet, atVerify, engineVer
	P.Conf, P.Run = t.TempDir(), t.TempDir()
	atQuiet, atVerify, engineVer = true, false, func() string { return "9.9.9" }
	defer func() { P, atQuiet, atVerify, engineVer = oldP, oldQ, oldV, oldE }()
	f := filepath.Join(P.Conf, "r.yml")
	os.WriteFile(f, []byte("mode: client\ncarrier: h2\npeer: 1.2.3.4:26668\nreverse: true\nlisten: \":26668\"\n"), 0o600)
	if err := autoApply("r", atChoice{Carrier: "wss", Peer: "1.2.3.4:17344", Rev: "1", Label: "wss reverse"}, nil); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(f)
	if !strings.Contains(string(b), "listen: \":17344\"") {
		t.Errorf("config after switch:\n%s", b)
	}
}

// sessions and conns belong to the carrier they were tuned for. Left behind after a switch, sessions > 1 made the engine
// exit on every carrier without it, and the switch rolled back (PR 13).
func TestAutoApplyDropsOtherTypesCounts(t *testing.T) {
	oldP, oldQ, oldV, oldE, oldR := P, atQuiet, atVerify, engineVer, sysdRun
	P.Conf, P.Run = t.TempDir(), t.TempDir()
	atQuiet, atVerify, engineVer = true, false, func() string { return "9.9.9" }
	sysdRun = func(...string) error { return nil }
	defer func() { P, atQuiet, atVerify, engineVer, sysdRun = oldP, oldQ, oldV, oldE, oldR }()
	f := filepath.Join(P.Conf, "t.yml")
	for _, c := range []struct {
		name     string
		ch       atChoice
		tuned    []string
		has, not []string
	}{
		{"shape", atChoice{Carrier: "xfrm-ipsec", Peer: "198.51.100.7"}, nil, nil, []string{"sessions:", "conns:"}},
		{"bond", atChoice{Carrier: "tcp+udp", Peer: "198.51.100.7:20443"}, nil, nil, []string{"sessions:", "conns:"}},
		{"reverse, conns tuned again", atChoice{Carrier: "tcp", Peer: "198.51.100.7:17344", Rev: "1", Extra: "conns: 4"},
			[]string{"conns"}, []string{"conns: 4"}, []string{"sessions:"}},
		{"same type, other port", atChoice{Carrier: "tcp", Peer: "198.51.100.7:20999"}, nil, []string{"sessions: 8", "conns: 6"}, nil},
	} {
		if err := os.WriteFile(f, []byte("mode: client\ncarrier: tcp\npeer: 198.51.100.7:20443\nsessions: 8\nconns: 6\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := autoApply("t", c.ch, c.tuned); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got := mustRead(f)
		for _, w := range c.has {
			if !strings.Contains(got, w) {
				t.Errorf("%s: lost %q:\n%s", c.name, w, got)
			}
		}
		for _, w := range c.not {
			if strings.Contains(got, w) {
				t.Errorf("%s: kept %q:\n%s", c.name, w, got)
			}
		}
	}
}
