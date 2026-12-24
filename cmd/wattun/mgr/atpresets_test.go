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
	atOnly = []string{"tcp/d", "udp/d/hop", "tls/r", "h2c/d"}
	if c := presetKeys(t, "custom"); !slices.Equal(c, []string{"udp/d/hop", "tcp/d", "tls/r"}) || atMissing != "h2c" {
		t.Errorf("custom: %v, missing %q", c, atMissing)
	}
	atOnly = []string{"tcp/d", "wss/c", "h2c/d"}
	atPreset = "custom"
	autoVariants(Token{Carrier: "auto", Peer: "203.0.113.10", Auto: "d=tcp:14444,wss:8443"})
	if atMissing != "h2c" || atNoCDN != "wss" { // the exit server is not what is missing for a Cloudflare row
		t.Errorf("no domain: missing %q, no domain for %q", atMissing, atNoCDN)
	}
	atOnly = []string{"tcp/d", "udp/d/hop", "tls/r", "h2c/d"}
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
	for p, ok := range map[string]bool{"direct": true, "anti": true, "custom": true, "all": true, "quick": false} {
		if atTestOK(p) != ok {
			t.Errorf("--test %s accepted: %v, want %v", p, !ok, ok)
		}
	}
}

// The console's box offers the panel's tests, All first, and Choose carriers takes row numbers or a for all.
func TestPresetBox(t *testing.T) {
	scepterCarrierTestConf(t)
	oldV, oldNI := engineVer, NonInteractive
	defer func() { engineVer, NonInteractive, atOnly = oldV, oldNI, nil }()
	engineVer, NonInteractive = func() string { return "5.0.0" }, false
	tok := Token{Carrier: "auto", Peer: "203.0.113.10", Auto: "d=udp:14443,tcp:14444,sit;r=tcp:24431,tls:24432"}
	for in, want := range map[string]string{"o": "direct", "r": "reverse", "f": "fast", "a": "all", "\r": "normal", "c1,3\n": "custom", "ca\n": "custom"} {
		restore := feed(in)
		var got string
		out := capture(t, func() { got, _ = atPresetAsk(false, "", &tok) })
		restore()
		if got != want {
			t.Errorf("%q chose %q, want %q\n%s", in, got, want, out)
		}
		if in == "ca\n" && len(atOnly) < 6 { // icmp, udp, udp hop, tcp, sit and the reverse rows
			t.Errorf("a = all ticked only %v", atOnly)
		}
		if a, n := strings.Index(out, "All "), strings.Index(out, "Normal"); a < 0 || a > n {
			t.Errorf("All is not the first row:\n%s", out)
		}
		for _, gone := range []string{"Quick ", "Anti-censor full", "Extended"} {
			if strings.Contains(out, gone) {
				t.Errorf("the box still offers %s", gone)
			}
		}
	}
	plain := Token{Carrier: "auto", Peer: "203.0.113.10", Auto: "d=tcp:14444;r=tcp:24431"}
	restore := feed("aq")
	if out := capture(t, func() { _, _ = atPresetAsk(false, "", &plain) }); strings.Contains(out, "All ") {
		t.Errorf("without raw and shaped carriers All is the same as Normal, yet it is offered:\n%s", out)
	}
	restore()
	atOnly, atPreset = nil, "normal"
	defer feed("c2,99\nq")()
	out := capture(t, func() { _, _ = atPresetAsk(false, "", &tok) })
	if !strings.Contains(out, "No row 99") || atOnly != nil {
		t.Errorf("a number outside the list: rows %v\n%s", atOnly, out)
	}
}
