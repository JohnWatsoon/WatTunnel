package main

import (
	"net"
	"strconv"
	"sync"
	"sync/atomic"
)

// Public TCP listeners otherwise have no cap: a stranger can open connections until every stream slot in the
// session (8192) is taken. The limits are per process, and a slot comes back when its connection closes.
// The per-IP cap is high because Iranian mobile carriers put many users behind one CGNAT address: at 256 a
// production Iran server had refused 242 connections, and one mobile address held 88 at a quiet hour (2026-11-08).
const (
	maxPublicConns = 4096
	maxPublicPerIP = 1024
)

var publicConns = newConnLimiter(maxPublicConns, maxPublicPerIP)

var (
	connLimitDrops  atomic.Uint64 // connections the public listeners refused
	connLimitActive atomic.Int64  // connections they currently hold
)

// connLimiter caps accepted connections in total and per source IP, and tracks its own active/drop counts
// so multiple tunnels sharing one single-daemon process never multiply each other's connection counts (5.0.0).
type connLimiter struct {
	mu     sync.Mutex
	perIP  map[string]int
	total  int
	max    int
	maxPer int
	active atomic.Int64
	drops  atomic.Uint64
}

func newConnLimiter(max, maxPerIP int) *connLimiter {
	return &connLimiter{perIP: make(map[string]int), max: max, maxPer: maxPerIP}
}

// acquire reserves a slot for ip; false means the caller must close the connection instead of handling it.
func (l *connLimiter) acquire(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= l.max || l.perIP[ip] >= l.maxPer {
		return false
	}
	l.total++
	l.perIP[ip]++
	return true
}

// why names the cap a refused ip hit, for the log line.
func (l *connLimiter) why(ip string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.perIP[ip] >= l.maxPer {
		return "source " + ip + " holds " + strconv.Itoa(l.perIP[ip])
	}
	return "all sources hold " + strconv.Itoa(l.total)
}

// release frees the slot acquire reserved for ip.
func (l *connLimiter) release(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	if l.perIP[ip]--; l.perIP[ip] <= 0 {
		delete(l.perIP, ip)
	}
}

// remoteIP returns the source IP of addr; an address that does not split as host:port is used whole.
func remoteIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	if host, _, err := net.SplitHostPort(addr.String()); err == nil {
		return host
	}
	return addr.String()
}
