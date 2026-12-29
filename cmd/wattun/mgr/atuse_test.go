package mgr

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// --use (4.5.1): the pairing test's rows are taken without a new test; a reverse row next to direct ones becomes
// a -rev leg added after the tunnel is up, and a label the plan does not have is refused.
func TestAtUseTested(t *testing.T) {
	scepterCarrierTestConf(t)
	old, oldP := engineVer, atPreset
	defer func() { engineVer, atPreset, atPendingRev = old, oldP, nil }()
	engineVer = func() string { return "4.5.1" }
	tok := Token{Carrier: "auto", Peer: "203.0.113.10", Auto: "d=udp:4443,tcp:4443;r=tcp:24431"}
	atPreset = "normal"
	autoVariants(tok)
	var d, r string
	for _, v := range av {
		if v.Kind == "d" && d == "" {
			d = v.Label
		}
		if v.Kind == "r" && r == "" && slices.Contains(revLegBases, v.Car) {
			r = v.Label
		}
	}
	if d == "" || r == "" {
		t.Fatalf("no direct or reverse row in %+v", av)
	}
	atPendingRev = nil
	ch, err := atUseTested(tok, d+","+r)
	if err != nil || ch.Carrier == "" || len(atPendingRev) != 1 || !slices.Equal(atPicks, []string{d, r}) {
		t.Fatalf("mixed: %+v %v pending=%q picks=%q", ch, err, atPendingRev, atPicks)
	}
	if _, err := atUseTested(tok, "no such carrier"); err == nil {
		t.Fatal("an unknown label must be refused")
	}
}

func TestAutoSavedRowsDeduplicatesRefined(t *testing.T) {
	scepterCarrierTestConf(t)
	if at, preset, byLabel, rows := autoSavedRows("missing"); at != 0 || preset != "" || len(byLabel) != 0 || len(rows) != 0 {
		t.Fatalf("expected empty result for missing .atres, got at=%d preset=%q len=%d", at, preset, len(byLabel))
	}
	content := strings.Join([]string{
		"t=1798549011 preset=custom",
		"ok|tcp|15.8|15.5|97",
		"ok|udp|16.3|14.5|101",
		"fail|grpc|timeout",
		"ok|tcp|27.0|27.1|92",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(P.Conf, "test.atres"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	at, preset, byLabel, rows := autoSavedRows("test")
	if at != 1798549011 || preset != "custom" {
		t.Fatalf("got header at=%d preset=%q", at, preset)
	}
	if len(rows) != 4 || len(byLabel) != 3 {
		t.Fatalf("got rows=%d dedup=%d, want 4/3", len(rows), len(byLabel))
	}
	if v := byLabel["tcp"]; !v.OK || v.Down != 27.0 || v.Up != 27.1 || v.RTT != 92 {
		t.Fatalf("expected refined tcp row 27.0/27.1/92, got %+v", v)
	}
	if f := byLabel["grpc"]; f.OK || f.Why != "timeout" {
		t.Fatalf("expected failed grpc row with why=timeout, got %+v", f)
	}
}
