package mgr

import (
	"slices"
	"strings"
	"testing"
)

func presetKeys(t *testing.T, preset string) []string {
	t.Helper()
	atPreset = preset
	autoVariants(Token{Carrier: "auto", Peer: "203.0.113.10", SNI: "cdn.example.com",
		Auto: "d=udp:14443,tcp:14444,tls:14445,wss:8443,h2:14447,grpc:2053,gre,ptcp:14448,sit;r=icmp,tcp:24431,tls:24432,udp:24433"})
	if atPreset != preset || len(ar) != len(av) {
		t.Fatalf("%s: preset now %s, %d results for %d rows", preset, atPreset, len(ar), len(av))
	}
	var out []string
	for _, v := range av {
		out = append(out, avKey(v))
	}
	return out
}

func TestSelectPresets(t *testing.T) {
	scepterCarrierTestConf(t)
	old, oldP := engineVer, atPreset
	defer func() { engineVer, atPreset, atOnly, atMissing = old, oldP, nil, "" }()
	engineVer = func() string { return "5.0.0" }

	all, normal, ext := presetKeys(t, "all"), presetKeys(t, "normal"), presetKeys(t, "extended")
	if len(all) != len(normal)+len(ext) || len(ext) == 0 {
		t.Fatalf("all has %d rows, normal %d, extended %d", len(all), len(normal), len(ext))
	}
	for _, k := range presetKeys(t, "direct") {
		if !strings.Contains(k, "/d") || strings.HasPrefix(k, "ptcp") {
			t.Errorf("direct tests %s", k)
		}
	}
	if c := presetKeys(t, "cdn"); len(c) != 2 || !slices.Contains(c, "wss/c") {
		t.Errorf("cdn: %v", c)
	}
	if q := presetKeys(t, "quick"); len(q) != 6 {
		t.Errorf("quick: %v", q)
	}
	if n := presetKeys(t, "nontcp"); slices.Contains(n, "tcp/d") || slices.Contains(n, "ptcp/d") || !slices.Contains(n, "udp/r") || !slices.Contains(n, "sit/d") {
		t.Errorf("nontcp: %v", n)
	}
	atOnly = []string{"tcp/d", "udp/d/hop", "tls/r", "h2c/d"}
	if c := presetKeys(t, "custom"); !slices.Equal(c, []string{"udp/d/hop", "tcp/d", "tls/r"}) || atMissing != "h2c" {
		t.Errorf("custom: %v, missing %q", c, atMissing)
	}
	if r, only := atWants("r"); !r || only {
		t.Error("a selection with one reverse row must wake the reverse side and not only it")
	}

	// a finished test's row is found again, also when a new scan finds another number of edges
	want := []string{"wss · chrome+ech · 3 edges"}
	oldCS := csLast
	defer func() { csLast = oldCS }()
	if !sameLabel(want[0], "wss · chrome+ech") || !sameLabel(want[0], "wss · chrome+ech · 7 edges") || sameLabel("tcp", "tcp reverse") {
		t.Error("sameLabel")
	}
	if _, ok := atFindTested(Token{Carrier: "auto", Peer: "203.0.113.10", Auto: "d=tcp:14444,sit;r=tls:24432"}, []string{"tcp", "tls reverse"}); !ok {
		t.Error("a direct and a reverse row of one test were not found together")
	}
}

func TestCarrierKeys(t *testing.T) {
	for _, bad := range []string{"", "tcp", "tcp/x", "tcp/d,", "tcp/d;rm", "tcp/r/hop"} {
		if _, ok := vCarrierKeys(bad); ok {
			t.Errorf("%q was accepted", bad)
		}
	}
	if l, ok := vCarrierKeys("tcp/d,udp/d/hop,wss/c,tls/r"); !ok || len(l) != 4 {
		t.Error("a good list was refused")
	}
	seen := map[string]bool{"f": true, "a": true, "x": true, "r": true, "d": true, "q": true}
	for _, p := range atSelectOrder {
		if k := atSelects[p].key; k == "" || seen[k] {
			t.Errorf("preset %s: key %q is taken", p, k)
		} else {
			seen[k] = true
		}
	}
	for p := range atSelects { // also the ones no menu shows: scripts and older panels name them
		if !atTestOK(p) {
			t.Errorf("--test %s is refused", p)
		}
	}
}
