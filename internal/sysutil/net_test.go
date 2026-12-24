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
