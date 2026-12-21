package main

import "testing"

// A -rev leg is its pool carrier with this leg's dial direction swapped (4.1.2); other names pass through.
func TestRevLeg(t *testing.T) {
	for in, want := range map[string]struct {
		base string
		rev  bool
	}{"tls-rev": {"tls", true}, "grpc-rev": {"grpc", true}, "tls": {"tls", false}, "udp-rev": {"udp-rev", false}, "icmp": {"icmp", false}} {
		if b, r := revLeg(in); b != want.base || r != want.rev {
			t.Errorf("revLeg(%q) = %q, %v", in, b, r)
		}
		if validCarrier[in] != (in != "udp-rev") {
			t.Errorf("validCarrier[%q] = %v", in, validCarrier[in])
		}
	}
	if !allReliableDirect([]string{"tls", "wss-rev"}, false) || allReliableDirect([]string{"wss", "tls-rev"}, false) {
		t.Error("a -rev leg is a direct path; a direct wss leg is not")
	}
}
