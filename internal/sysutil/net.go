package sysutil

import (
	"io"
	"net"
	"net/http"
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
	if c, err := net.Dial("udp6", "[2606:4700::1111]:53"); err == nil {
		ip := c.LocalAddr().(*net.UDPAddr).IP
		c.Close()
		if !ipPrivate(ip) && !strings.HasPrefix(strings.ToLower(ip.String()), "fc") && !strings.HasPrefix(strings.ToLower(ip.String()), "fd") {
			return ip.String()
		}
	}
	return ""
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
