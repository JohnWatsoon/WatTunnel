package sysutil

import (
	"net"
	"testing"
)

func TestStableIPv6(t *testing.T) {
	const table = `20010db800010000021122fffe334455 02 40 00 80     eth0
20010db800010000aaaabbbbccccdddd 02 40 00 01     eth0
20010db8000100001111111111111111 02 40 00 20     eth0
20010db8000200000000000000000001 02 40 00 80     eth0
fe80000000000000021122fffe334455 02 40 20 80     eth0
00000000000000000000000000000001 01 80 10 80       lo
`
	const lasting = "2001:db8:1:0:211:22ff:fe33:4455"
	for in, want := range map[string]string{
		"2001:db8:1:0:aaaa:bbbb:cccc:dddd": lasting,         // temporary: gone tomorrow
		lasting:                            lasting,         // lasting already
		"2001:db8:2::1":                    "2001:db8:2::1", // another network
		"2001:db8:3::9":                    "2001:db8:3::9", // not in the table
	} {
		if got := stableIPv6(table, net.ParseIP(in)); !got.Equal(net.ParseIP(want)) {
			t.Errorf("%s: got %s, want %s", in, got, want)
		}
	}
}

func TestNormalizeSrcIP(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"", "", true},
		{"  ", "", true},
		{"0", "", true},
		{"off", "", true},
		{"OFF", "", true},
		{"auto", "", true},
		{"Auto", "", true},
		{"203.0.113.10", "203.0.113.10", true},
		{" 10.0.0.5 ", "10.0.0.5", true},
		{"2001:db8::1", "2001:db8::1", true},
		{"[2001:db8::1]", "2001:db8::1", true},
		{"2001:0db8::0001", "2001:db8::1", true},
		{"10.0.0", "", false},
		{"999.1.2.3", "", false},
		{"example.com", "", false},
		{"203.0.113.10:443", "", false},
		{"[2001:db8::1", "", false},
		{"2001:db8::1]", "", false},
		{"[10.0.0.1]", "", false},
	}
	for _, tc := range cases {
		got, ok := NormalizeSrcIP(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("NormalizeSrcIP(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestCollectNICIPs(t *testing.T) {
	cidr := func(s string) net.Addr {
		ip, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		n.IP = ip
		return n
	}
	ifaces := []net.Interface{
		{Name: "lo", Flags: net.FlagUp | net.FlagLoopback},
		{Name: "eth1", Flags: net.FlagUp},
		{Name: "eth0", Flags: net.FlagUp},
		{Name: "eth2", Flags: 0}, // down
	}
	addrs := map[string][]net.Addr{
		"lo":   {cidr("127.0.0.1/8"), cidr("::1/128")},
		"eth1": {cidr("10.0.0.5/24"), cidr("fe80::1/64"), cidr("2001:db8::2/64"), cidr("203.0.113.10/24")},
		"eth0": {cidr("203.0.113.10/24"), cidr("198.51.100.4/24"), cidr("169.254.1.2/16"), cidr("fd00::1/64")},
		"eth2": {cidr("192.0.2.9/24")},
	}
	got := collectNICIPs(ifaces, func(iface net.Interface) ([]net.Addr, error) {
		return addrs[iface.Name], nil
	})
	want := []LocalIP{
		{IP: "198.51.100.4", Iface: "eth0", Family: "ipv4"}, // public IPv4 first
		{IP: "203.0.113.10", Iface: "eth1", Family: "ipv4"}, // deduplicated
		{IP: "10.0.0.5", Iface: "eth1", Family: "ipv4"},     // private IPv4 after public
		{IP: "2001:db8::2", Iface: "eth1", Family: "ipv6"},  // public IPv6
		{IP: "fd00::1", Iface: "eth0", Family: "ipv6"},      // ULA IPv6 after public
	}
	if len(got) != len(want) {
		t.Fatalf("got %d IPs: %+v, want %+v", len(got), got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("idx %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
}
