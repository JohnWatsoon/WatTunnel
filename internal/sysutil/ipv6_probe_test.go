package sysutil

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

func TestValidIPv6ProbeTarget(t *testing.T) {
	cases := []struct {
		target string
		want   bool
	}{
		{"", true},
		{"2a0a:4cc0:2000:a29f::1", true},
		{"1.1.1.1", false},
		{"fe80::1", false},
		{"::1", false},
		{"example.com", false},
	}
	for _, tc := range cases {
		if got := ValidIPv6ProbeTarget(tc.target); got != tc.want {
			t.Fatalf("ValidIPv6ProbeTarget(%q)=%v want %v", tc.target, got, tc.want)
		}
	}
}

func TestProbeLocalIPv6OrderAndFallback(t *testing.T) {
	ips := []localIPv6{
		{IP: "2001:db8::1", Iface: "eth0"},
		{IP: "2001:db8::2", Iface: "eth0"},
		{IP: "2001:db8::3", Iface: "eth0"},
	}
	dial := func(_ context.Context, d *net.Dialer, addr string) (time.Duration, error) {
		src := d.LocalAddr.(*net.TCPAddr).IP.String()
		switch src {
		case "2001:db8::1":
			return 0, errors.New("i/o timeout")
		case "2001:db8::2":
			if addr == "[2a0a:4cc0::1]:443" {
				return 0, errors.New("i/o timeout")
			}
			return 40 * time.Millisecond, syscall.ECONNREFUSED
		case "2001:db8::3":
			return 15 * time.Millisecond, nil
		}
		return 0, errors.New("unexpected")
	}
	res := probeLocalIPv6(context.Background(), "2a0a:4cc0::1", ips, dial)
	if len(res) != 3 {
		t.Fatalf("got %d results want 3", len(res))
	}
	if !res[0].OK || res[0].IP != "2001:db8::3" || res[0].RTTMs != 15 {
		t.Fatalf("res[0] = %+v, want fastest working 2001:db8::3", res[0])
	}
	if !res[1].OK || res[1].IP != "2001:db8::2" || res[1].RTTMs != 40 {
		t.Fatalf("res[1] = %+v, want fallback ECONNREFUSED 2001:db8::2", res[1])
	}
	if res[2].OK || res[2].IP != "2001:db8::1" || res[2].Err == "" {
		t.Fatalf("res[2] = %+v, want failed 2001:db8::1", res[2])
	}
}
