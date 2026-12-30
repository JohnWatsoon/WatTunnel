package sysutil

import (
	"context"
	"errors"
	"net"
	"sort"
	"sync"
	"syscall"
	"time"
)

type IPv6ProbeResult struct {
	IP    string `json:"ip"`
	Iface string `json:"iface"`
	OK    bool   `json:"ok"`
	RTTMs int    `json:"rtt_ms"`
	Err   string `json:"err,omitempty"`
}

type localIPv6 struct {
	IP    string
	Iface string
}

// ValidIPv6ProbeTarget accepts an exit address or the empty public-internet test.
// Never resolve a name or let a malformed exit silently trigger the public test.
func ValidIPv6ProbeTarget(target string) bool {
	ip := net.ParseIP(target)
	return target == "" || ip.To4() == nil && ip.IsGlobalUnicast()
}

const ipv6ProbeTimeout = 3 * time.Second

type ipv6Dial func(context.Context, *net.Dialer, string) (time.Duration, error)

func localGlobalIPv6s() []localIPv6 {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []localIPv6
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil || ipNet.IP.To4() != nil || !ipNet.IP.IsGlobalUnicast() || ipNet.IP.IsPrivate() {
				continue
			}
			s := ipNet.IP.String()
			if seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, localIPv6{IP: s, Iface: ifc.Name})
		}
	}
	return out
}

// ProbeLocalIPv6 tests each local global-unicast IPv6 source independently.
// A closed TCP port (ECONNREFUSED) also demonstrates a working round trip,
// without needing raw socket privileges.
func ProbeLocalIPv6(ctx context.Context, target string) []IPv6ProbeResult {
	return probeLocalIPv6(ctx, target, localGlobalIPv6s(), func(ctx context.Context, d *net.Dialer, addr string) (time.Duration, error) {
		start := time.Now()
		conn, err := d.DialContext(ctx, "tcp6", addr)
		rtt := time.Since(start)
		if conn != nil {
			conn.Close()
		}
		return rtt, err
	})
}

func probeLocalIPv6(ctx context.Context, target string, ips []localIPv6, dial ipv6Dial) []IPv6ProbeResult {
	if !ValidIPv6ProbeTarget(target) {
		return nil
	}
	addrs := [2]string{"[2606:4700:4700::1111]:443", "[2001:4860:4860::8888]:443"}
	if target != "" {
		addrs = [2]string{net.JoinHostPort(target, "443"), net.JoinHostPort(target, "80")}
	}
	out := make([]IPv6ProbeResult, 0, len(ips))
	for _, x := range ips {
		out = append(out, IPv6ProbeResult{IP: x.IP, Iface: x.Iface})
	}
	var wg sync.WaitGroup
	for i := range out {
		wg.Go(func() {
			r := &out[i]
			d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(r.IP)}, Timeout: ipv6ProbeTimeout}
			ctx, cancel := context.WithTimeout(ctx, ipv6ProbeTimeout)
			defer cancel()
			// Leave time for the fallback even when the first port silently drops packets.
			first, stop := context.WithTimeout(ctx, ipv6ProbeTimeout/2)
			defer stop()
			for i, attempt := range [2]context.Context{first, ctx} {
				if ctx.Err() != nil {
					r.Err = ctx.Err().Error()
					return
				}
				rtt, err := dial(attempt, d, addrs[i])
				if err == nil || errors.Is(err, syscall.ECONNREFUSED) {
					r.OK, r.RTTMs, r.Err = true, int(rtt.Milliseconds()), ""
					return
				}
				r.Err = err.Error()
			}
		})
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.OK != b.OK {
			return a.OK
		}
		if a.RTTMs != b.RTTMs {
			return a.RTTMs < b.RTTMs
		}
		return a.IP < b.IP
	})
	return out
}
