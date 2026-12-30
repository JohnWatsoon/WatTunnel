package sysutil

import (
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

func ipPrivate(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		(ip.To4() != nil && ip.To4()[0] == 100 && ip.To4()[1]&0xc0 == 64)
}

// PublicIPNow returns this server's public IP synchronously: tries a UDP route check first
// (no third-party lookup), then ipify/ifconfig.me for NAT'd servers, falling back to IPv6.
func PublicIPNow() string {
	if c, err := net.Dial("udp4", "1.1.1.1:53"); err == nil {
		ip := c.LocalAddr().(*net.UDPAddr).IP
		c.Close()
		if !ipPrivate(ip) {
			return ip.String()
		}
	}
	cl := &http.Client{Timeout: 5 * time.Second}
	for _, u := range []string{"https://api.ipify.org", "https://ifconfig.me"} {
		if r, err := cl.Get(u); err == nil {
			b, _ := io.ReadAll(io.LimitReader(r.Body, 64))
			r.Body.Close()
			if ip := net.ParseIP(strings.TrimSpace(string(b))); ip != nil && ip.To4() != nil {
				return ip.String()
			}
		}
	}
	return PublicIPv6()
}

// PublicIPv6 returns this server's own global IPv6 address, "" when it has none or no IPv6 route. It asks the kernel
// only: nothing is sent.
func PublicIPv6() string {
	c, err := net.Dial("udp6", "[2606:4700::1111]:53")
	if err != nil {
		return ""
	}
	ip := c.LocalAddr().(*net.UDPAddr).IP
	c.Close()
	if ipPrivate(ip) || !ip.IsGlobalUnicast() {
		return ""
	}
	b, _ := os.ReadFile("/proc/net/if_inet6")
	return stableIPv6(string(b), ip).String()
}

// stableIPv6 replaces a temporary (privacy) address, which Linux drops after a day, with the lasting address of the same
// network. TABLE is /proc/net/if_inet6: address, interface index, prefix length, scope, flags, device.
func stableIPv6(table string, ip net.IP) net.IP {
	const temporary, unusable = 0x01, 0x20 | 0x40 | 0x08 // unusable: deprecated, tentative, duplicate
	temp, lasting := false, net.IP(nil)
	for _, l := range strings.Split(table, "\n") {
		f := strings.Fields(l)
		if len(f) < 6 {
			continue
		}
		a, err := hex.DecodeString(f[0])
		fl, ferr := strconv.ParseUint(f[4], 16, 32)
		if err != nil || ferr != nil || len(a) != net.IPv6len {
			continue
		}
		switch cand := net.IP(a); {
		case cand.Equal(ip):
			temp = fl&temporary != 0
		case fl&(temporary|unusable) == 0 && string(cand[:8]) == string(ip.To16()[:8]):
			lasting = cand
		}
	}
	if temp && lasting != nil {
		return lasting
	}
	return ip
}

const ownIPTTL = 10 * time.Minute

var (
	ownIPMu       sync.Mutex
	ownIPVal      string
	ownIPAt       time.Time
	ownIPFetching bool
)

// OwnPublicIP returns the cached public IP (10-minute TTL), refreshing asynchronously in the background.
func OwnPublicIP() string {
	ownIPMu.Lock()
	val := ownIPVal
	needRefresh := !ownIPFetching && (ownIPAt.IsZero() || time.Since(ownIPAt) >= ownIPTTL)
	if needRefresh {
		ownIPFetching = true
	}
	ownIPMu.Unlock()
	if needRefresh {
		go func() {
			ip := PublicIPNow()
			ownIPMu.Lock()
			if ip != "" || ownIPVal == "" {
				ownIPVal = ip
			}
			ownIPAt = time.Now()
			ownIPFetching = false
			ownIPMu.Unlock()
		}()
	}
	return val
}

// LocalIP is one unicast address configured on a local network interface.
type LocalIP struct {
	IP     string `json:"ip"`
	Iface  string `json:"iface,omitempty"`
	Family string `json:"family"` // "ipv4" | "ipv6"
}

// LocalNICIPs lists every global-unicast IPv4 and IPv6 address on up, non-loopback local network interfaces.
// Private unicast addresses (RFC1918 / ULA) are included because cloud VPSes often bind floating public IPs
// through a local private NIC address. Loopback, link-local, multicast, and unspecified addresses are skipped.
func LocalNICIPs() []LocalIP {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	return collectNICIPs(ifaces, func(iface net.Interface) ([]net.Addr, error) {
		return iface.Addrs()
	})
}

func collectNICIPs(ifaces []net.Interface, addrsOf func(net.Interface) ([]net.Addr, error)) []LocalIP {
	type entry struct {
		LocalIP
		priv bool
	}
	seen := map[string]bool{}
	var items []entry
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := addrsOf(iface)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
				continue
			}
			fam := "ipv6"
			if v4 := ip.To4(); v4 != nil {
				ip = v4
				fam = "ipv4"
			}
			s := ip.String()
			if seen[s] {
				continue
			}
			seen[s] = true
			items = append(items, entry{
				LocalIP: LocalIP{IP: s, Iface: iface.Name, Family: fam},
				priv:    ipPrivate(ip),
			})
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Family != items[j].Family {
			return items[i].Family < items[j].Family // ipv4 before ipv6
		}
		if items[i].priv != items[j].priv {
			return !items[i].priv // public before private
		}
		if items[i].Iface != items[j].Iface {
			return items[i].Iface < items[j].Iface
		}
		return items[i].IP < items[j].IP
	})
	out := make([]LocalIP, len(items))
	for i, it := range items {
		out[i] = it.LocalIP
	}
	return out
}

// NormalizeSrcIP validates and normalizes a src-ip value. Empty, "0", "off", and "auto" (case-insensitive)
// normalize to "" (meaning: let the OS routing table pick). Bracketed IPv6 like "[2001:db8::1]" is unwrapped
// to canonical bare IPv6 ("2001:db8::1") as expected by net.ParseIP and the tunnel engine.
func NormalizeSrcIP(s string) (string, bool) {
	s = strings.TrimSpace(s)
	switch strings.ToLower(s) {
	case "", "0", "off", "auto":
		return "", true
	}
	h := s
	if strings.HasPrefix(s, "[") || strings.HasSuffix(s, "]") {
		if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
			return "", false
		}
		h = s[1 : len(s)-1]
		if !strings.Contains(h, ":") {
			return "", false
		}
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return "", false
	}
	return ip.String(), true
}
