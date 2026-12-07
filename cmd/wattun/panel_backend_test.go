package main

import (
	"errors"
	"testing"

	"github.com/JohnWatsoon/WatTunnel/cmd/wattun/mgr"
)

// 4.6.1: an auto Kharej tunnel whose traffic rides a hidden helper (-r or -e-*) must report Alive=true and
// aggregated throughput/RTT/loss in the panel instead of "No link".
func TestAggregateStatsAutoKharejHelpers(t *testing.T) {
	addrs := map[string]string{
		"auto1":         "127.0.0.1:19750",
		"auto1-r":       "127.0.0.1:19751",
		"auto1-e-vxlan": "127.0.0.1:19752",
		"auto1-e-dead":  "127.0.0.1:19753",
	}
	stats := map[string]mgr.Stats{
		"127.0.0.1:19750": {Alive: false, RTTms: 0, BytesIn: "100", BytesOut: "50", PktsOut: 5},
		"127.0.0.1:19751": {Alive: false, BytesIn: "0", BytesOut: "0"},
		"127.0.0.1:19752": {Alive: true, RTTms: 42.5, LossPct: 1.2, BytesIn: "2000", BytesOut: "3000", Streams: 4, ConnsActive: 2, PktsOut: 120, Retrans: 3},
	}
	cfg := func(u, k string) string {
		if k != "metrics" {
			return ""
		}
		return addrs[u]
	}
	fetch := func(addr string) (*mgr.Stats, error) {
		st, ok := stats[addr]
		if !ok {
			return nil, errors.New("unreachable")
		}
		return &st, nil
	}

	got, ok := aggregateStats([]string{"auto1", "auto1-r", "auto1-e-vxlan", "auto1-e-dead"}, cfg, fetch)
	if !ok {
		t.Fatal("expected ok=true")
	}
	if !got.Alive {
		t.Fatalf("Alive = false, want true (helper auto1-e-vxlan is alive)")
	}
	if got.BytesIn != 2100 || got.BytesOut != 3050 || got.Streams != 4 || got.Conns != 2 || got.PktsOut != 125 || got.Retrans != 3 {
		t.Fatalf("unexpected summed counters: %+v", got)
	}
	if got.RTTms != 42.5 || got.LossPct != 1.2 {
		t.Fatalf("RTT/Loss = (%v, %v), want (42.5, 1.2)", got.RTTms, got.LossPct)
	}

	// All unreachable returns ok=false
	if _, ok := aggregateStats([]string{"auto1-e-dead"}, cfg, fetch); ok {
		t.Fatal("expected ok=false when every unit is unreachable")
	}
}
