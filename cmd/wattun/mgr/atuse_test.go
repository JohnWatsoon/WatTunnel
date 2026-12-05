package mgr

import (
	"slices"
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
