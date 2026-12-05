package mgr

import "testing"

// The 2026-12-05 field run: reverse rows were the fastest, the direct side had spray, and the old pick bonded
// udp+spray+gre+icmp, which the engine refused at start. The pick now takes the fastest side's bondable rows within
// half of the leader, each carrier once, at most three.
func TestAtBondBest(t *testing.T) {
	save, saveR := av, ar
	defer func() { av, ar = save, saveR }()
	av, ar = nil, nil
	row := func(label, car, kind string, down float64) {
		avAdd(label, car, kind, "", "", "", "", "", "", "", "", "")
		ar[len(ar)-1] = result{OK: true, Down: down, Up: down / 2}
	}
	row("wss reverse", "wss", "r", 24.4) // 0
	row("tcp reverse", "tcp", "r", 23.1) // 1
	row("ws reverse", "ws", "r", 22.6)   // 2
	row("h2 reverse", "h2", "r", 17.1)   // 3: fourth, over the cap of three
	row("udp hop", "udp", "d", 13.9)     // 4: other side
	row("spray", "spray", "d", 10.5)     // 5: single carrier only
	got := atBondBest([]int{0, 1, 2, 3, 4, 5})
	if len(got) != 3 || got[0] != 0 || got[1] != 1 || got[2] != 2 {
		t.Fatalf("reverse side: got %v, want [0 1 2]", got)
	}
	// direct side leads: spray never joins, a slow row (under half the leader) stays out, each carrier once
	av, ar = nil, nil
	row("udp hop", "udp", "d", 14)     // 0
	row("spray", "spray", "d", 13)     // 1
	row("udp", "udp", "d", 12)         // 2: udp is in already
	row("gre", "gre", "d", 9.8)        // 3
	row("icmp", "icmp", "d", 5.4)      // 4: under half of 14
	row("tcp reverse", "tcp", "r", 13) // 5: other side
	got = atBondBest([]int{0, 1, 2, 3, 4, 5})
	if len(got) != 2 || got[0] != 0 || got[1] != 3 {
		t.Fatalf("direct side: got %v, want [0 3]", got)
	}
	if c, err := atToT(got); err != nil || c.Carrier != "udp+gre" {
		t.Fatalf("atToT: %q %v", c.Carrier, err)
	}
	// one bondable row only: no bond
	av, ar = nil, nil
	row("spray", "spray", "d", 20)
	row("udp", "udp", "d", 15)
	if got := atBondBest([]int{0, 1}); got != nil {
		t.Fatalf("got %v, want nil", got)
	}
}
