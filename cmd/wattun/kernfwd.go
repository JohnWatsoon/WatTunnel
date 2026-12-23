package main

// kernel-forward (5.0.0, both ends): Linux carries the TCP connections of the public ports itself, so no program copies
// their bytes. Each end has a GRE device with its own key, and ESP (AES-128-GCM) encrypts exactly that GRE. The entry
// server sends new connections into the device (DNAT); the exit server hands them to the service on 127.0.0.1. The normal
// tunnel stays up: it carries the setup, UDP and every port Linux cannot take, and it takes over when the path fails.
//
// This file has what needs no Linux: names, addresses, the text of the rules, and what /stats shows. kernfwd_linux.go runs it.

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	wat "github.com/JohnWatsoon/WatTunnel/wat"
)

const (
	kfMTU   = 1358 // inside the device; 1420 bytes on the wire like the gre carrier: IP 20, ESP 8+8+2+16, GRE 8
	kfGuard = "wattun-kf-guard"
)

// kfPort is one forwarded TCP port: Listen on the entry server (and inside the device), Target on the exit server.
type kfPort struct{ Listen, Target int }

// kfStatus is /stats "kernel_forward".
type kfStatus struct {
	State     string            `json:"state"` // on, starting, off
	Reason    string            `json:"reason,omitempty"`
	Ports     []int             `json:"ports"`             // carried by Linux now
	Tunnel    map[string]string `json:"tunnel,omitempty"`  // ports left on the normal tunnel, and why
	BytesUp   int64             `json:"bytes_up"`          // entry to exit
	BytesDown int64             `json:"bytes_down"`        // exit to entry
	Clients   int               `json:"clients,omitempty"` // exit server: entry servers with a device here
}

// kernFwd is kernel-forward of one tunnel, on either end.
type kernFwd struct {
	server   bool
	logf     func(string, ...any)
	reg      *registry
	up, down atomic.Int64 // bytes, also part of the tunnel's totals

	mu     sync.Mutex
	status kfStatus
	ports  []kfPort // entry: the config's TCP ports
	capped bool     // max-mbps is set: Linux forwarding cannot keep to it

	// entry server
	never string // why this configuration can never use it
	call  func(cmd string, args map[string]any) (map[string]any, int, error)
	alive func() bool
	peer  string // host of -peer
	srcIP string
	bind  string
	psk   []byte

	// exit server
	allowed  func(target int) string // "" = yes, else why not
	clientIP func(sid uint64) string

	kernFwdOS
}

// parseKernelForward reads the option's value: on, off, or "" (entry: off, exit: allowed).
func parseKernelForward(v string) (on, off bool, err error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "":
	case "true", "on", "yes", "1":
		on = true
	case "false", "off", "no", "0":
		off = true
	default:
		err = fmt.Errorf("bad -kernel-forward %q (true or false)", v)
	}
	return on, off, err
}

func (f *kernFwd) set(state, reason string) {
	f.mu.Lock()
	changed := f.status.State != state || f.status.Reason != reason
	f.status.State, f.status.Reason = state, reason
	if state != "on" {
		f.status.Ports, f.status.Tunnel = nil, nil
	}
	f.mu.Unlock()
	if changed {
		if reason != "" {
			reason = ": " + reason
		}
		f.logf("kernel-forward: %s%s", state, reason)
	}
}

func (f *kernFwd) stats() kfStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.status
	s.Ports = append([]int{}, s.Ports...)
	s.BytesUp, s.BytesDown = f.up.Load(), f.down.Load()
	return s
}

func (f *kernFwd) setPorts(ms []portMap, offset int) {
	ps := make([]kfPort, 0, len(ms))
	for _, m := range ms {
		ps = append(ps, kfPort{m.Listen + offset, m.Target})
	}
	f.mu.Lock()
	f.ports = ps
	f.mu.Unlock()
}

func (f *kernFwd) setCapped(on bool) {
	f.mu.Lock()
	f.capped = on
	f.mu.Unlock()
}

// limited: a rate limit or a quota on the port, which only the normal tunnel enforces.
func (f *kernFwd) limited(side string, port int) bool {
	ps := f.reg.get(side, port)
	return ps.rateLim.Load() > 0 || ps.quota.Load() > 0
}

// kfID names the device pair of one tunnel and one entry server: the same after a restart, so leftovers are found.
func kfID(psk []byte, local string) uint32 {
	h := sha256.Sum256([]byte("wattun kernel-forward:" + local + ":" + string(psk)))
	return binary.BigEndian.Uint32(h[:]) | 1
}

// kfLink is one end of one device pair.
type kfLink struct {
	id            uint32 // GRE key, and the reqid of the ESP states
	entry         bool
	nic           string    // the network card that leads to the peer
	local, remote string    // outer addresses as this end sees them
	bind          string    // entry: the only public address that is forwarded, "" = any of this server
	keys          [2]string // hex, entry to exit and exit to entry; new ones for every device
	spi           [2]uint32
	echo          int // exit: the UDP port of the path check
}

func (k *kfLink) dev() string {
	if k.entry {
		return fmt.Sprintf("wtkc%08x", k.id)
	}
	return fmt.Sprintf("wtks%08x", k.id)
}

// inner is the address of the entry (0) or the exit server (1) inside the device: 10.0.0.0/8 like the gre-tcp carrier.
func (k *kfLink) inner(end int) string {
	h := sha256.Sum256(binary.BigEndian.AppendUint32([]byte("inner"), k.id))
	b := h[4*end:]
	return net.IPv4(10, b[0], b[1], byte(1+2*(int(b[2])%126)+end)).String() // odd and even last byte: never the same
}

func (k *kfLink) ends() (me, other int) {
	if k.entry {
		return 0, 1
	}
	return 1, 0
}

// ipAdd is the input of ip -batch: it goes through stdin because the keys must not show in a process list.
func (k *kfLink) ipAdd() string {
	me, other := k.ends()
	esp := func(src, dst string, way int, window int) string {
		return fmt.Sprintf("xfrm state add src %s dst %s proto esp spi %d reqid %d mode transport replay-window %d flag esn aead rfc4106(gcm(aes)) 0x%s 128\n",
			src, dst, k.spi[way], k.id, window, k.keys[way])
	}
	policy := func(src, dst, dir string) string {
		return fmt.Sprintf("xfrm policy add src %s dst %s proto gre key %d dir %s tmpl src %s dst %s proto esp reqid %d mode transport\n",
			src, dst, k.id, dir, src, dst, k.id)
	}
	return fmt.Sprintf("link add %s mtu %d type gre local %s remote %s ttl 64 key %d\n", k.dev(), kfMTU, k.local, k.remote, k.id) +
		fmt.Sprintf("address add %s peer %s dev %s\n", k.inner(me), k.inner(other), k.dev()) +
		esp(k.local, k.remote, me, 32) + // way 0 is entry to exit, so an end sends on its own number
		esp(k.remote, k.local, other, 2048) +
		policy(k.local, k.remote, "out") + policy(k.remote, k.local, "in")
}

func (k *kfLink) ipDel() string {
	return fmt.Sprintf("link del %s\n", k.dev()) +
		fmt.Sprintf("xfrm policy delete src %s dst %s proto gre key %d dir out\n", k.local, k.remote, k.id) +
		fmt.Sprintf("xfrm policy delete src %s dst %s proto gre key %d dir in\n", k.remote, k.local, k.id) +
		fmt.Sprintf("xfrm state deleteall reqid %d\n", k.id) // last: ip ends its batch after a deleteall
}

// chains is the input of iptables-restore --noflush that fills this device's two chains. live = false leaves the entry
// server's DNAT out: new connections use the normal tunnel, the ones Linux already carries go on.
func (k *kfLink) chains(ports []kfPort, live bool) string {
	d := k.dev()
	var nat, flt strings.Builder
	rule := func(b *strings.Builder, f string, a ...any) { fmt.Fprintf(b, "-A "+d+" "+f+"\n", a...) }
	if k.entry {
		rule(&flt, "-i %s -m conntrack ! --ctstate ESTABLISHED,RELATED -j DROP", d) // the exit server opens nothing here
		rule(&flt, "-p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss %d", kfMTU-40)
		for _, p := range ports {
			if live {
				rule(&nat, "-p tcp --dport %d -j DNAT --to-destination %s", p.Listen, k.inner(1))
			}
			rule(&flt, "-o %s -p tcp --dport %d -j ACCEPT", d, p.Listen)
			rule(&flt, "-i %s -p tcp --sport %d -j ACCEPT", d, p.Listen)
		}
		rule(&flt, "-i %s -j ACCEPT", d)
		rule(&flt, "-m conntrack --ctstate DNAT -j ACCEPT") // connections of a port that has left the list
		rule(&flt, "-j DROP")
	} else {
		var seen []int
		for _, p := range ports {
			rule(&nat, "-p tcp --dport %d -j DNAT --to-destination 127.0.0.1:%d", p.Listen, p.Target)
			if slices.Contains(seen, p.Target) {
				continue
			}
			seen = append(seen, p.Target)
			rule(&flt, "-i %s -p tcp --dport %d -m conntrack --ctstate DNAT -j ACCEPT", d, p.Target)
			rule(&flt, "-d %s -p tcp --sport %d -j RETURN", k.inner(0), p.Target)
		}
		rule(&flt, "-i %s -m conntrack --ctstate DNAT -j ACCEPT", d)
		rule(&flt, "-i %s -p udp --dport %d -j ACCEPT", d, k.echo)
		rule(&flt, "-i %s -j DROP", d)
	}
	return fmt.Sprintf("*nat\n:%s - [0:0]\n%sCOMMIT\n*filter\n:%s - [0:0]\n%sCOMMIT\n", d, nat.String(), d, flt.String())
}

// hooks is the input of iptables-restore --noflush that puts the chains in use. Every line names the device, which is how
// kfUnhook finds them again.
func (k *kfLink) hooks() string {
	d := k.dev()
	tag := "-m comment --comment " + d
	var nat, flt []string
	if k.entry {
		to := "-m addrtype --dst-type LOCAL"
		if k.bind != "" {
			to = "-d " + k.bind
		}
		// SYN only: a connection the normal tunnel already has must stay there
		nat = []string{"PREROUTING 1 -i " + k.nic + " " + to + " -p tcp --syn -j " + d,
			"POSTROUTING 1 -o " + d + " -j SNAT --to-source " + k.inner(0)}
		flt = []string{"INPUT 1 -i " + d + " -j " + d, "FORWARD 1 -i " + d + " -j " + d, "FORWARD 1 -o " + d + " -j " + d}
	} else {
		nat = []string{"PREROUTING 1 -i " + d + " -j " + d,
			"INPUT 1 -i " + d + " -p tcp -j SNAT --to-source 127.0.0.1"} // services see the address they see today
		flt = []string{"INPUT 1 -i " + d + " -j " + d, "FORWARD 1 -i " + d + " -j DROP", "OUTPUT 1 -d " + k.inner(0) + " -j " + d}
	}
	flt = append(flt,
		// a firewall that drops what it does not know sees the packet twice: encrypted, then as GRE
		"INPUT 1 -s "+k.remote+" -p esp "+tag+" -j ACCEPT",
		"INPUT 1 -s "+k.remote+" -p gre -m policy --dir in --pol ipsec "+tag+" -j ACCEPT",
		// if the encryption is ever missing (another program flushed it), nothing leaves in clear
		fmt.Sprintf("OUTPUT 1 -d %s -p gre -m policy --dir out --pol none -m u32 --u32 \"0>>22&0x3C@4=%d\" %s -j DROP", k.remote, k.id, tag))
	return "*nat\n-I " + strings.Join(nat, "\n-I ") + "\nCOMMIT\n*filter\n-I " + strings.Join(flt, "\n-I ") + "\nCOMMIT\n"
}

// kfUnhook turns iptables-save output into the iptables-restore input that removes everything of device dev.
func kfUnhook(save, dev string) string {
	var out, end []string
	any := false
	for _, l := range strings.Split(save, "\n") {
		switch {
		case strings.HasPrefix(l, "*"):
			out, end = append(out, l), nil
		case strings.HasPrefix(l, ":"+dev+" "):
			end, any = []string{"-F " + dev, "-X " + dev}, true
		case strings.HasPrefix(l, "-A ") && !strings.HasPrefix(l, "-A "+dev+" ") && strings.Contains(l, dev):
			out, any = append(out, "-D "+l[3:]), true
		case l == "COMMIT":
			out = append(append(out, end...), l)
		}
	}
	if !any {
		return ""
	}
	return strings.Join(out, "\n") + "\n"
}

// kfCounters reads "iptables -v -S CHAIN": bytes to (0) and from (1) each port, packets of each port's rules as well.
func kfCounters(rules string) (bytes, pkts map[int][2]int64) {
	bytes, pkts = map[int][2]int64{}, map[int][2]int64{}
	for _, l := range strings.Split(rules, "\n") {
		a := strings.Fields(l)
		port, way := 0, 0
		for i := 0; i+2 < len(a); i++ {
			switch a[i] {
			case "--dport", "--sport":
				port, _ = strconv.Atoi(a[i+1])
				if a[i] == "--sport" {
					way = 1
				}
			case "-c":
				if port == 0 || slices.Contains(a, "udp") {
					break
				}
				n, _ := strconv.ParseInt(a[i+1], 10, 64)
				b, _ := strconv.ParseInt(a[i+2], 10, 64)
				bb, pp := bytes[port], pkts[port]
				bb[way] += b
				pp[way] += n
				bytes[port], pkts[port] = bb, pp
			}
		}
	}
	return bytes, pkts
}

// kfArgs / kfParseArgs: the arguments of the remote command kernel.forward. Without keys it only changes the ports.
func (k *kfLink) kfArgs(ports []kfPort, setup bool) map[string]any {
	ps := make([][2]int, 0, len(ports))
	for _, p := range ports {
		ps = append(ps, [2]int{p.Listen, p.Target})
	}
	a := map[string]any{"id": k.id, "ports": ps}
	if setup {
		a["to"], a["keys"], a["spi"] = k.remote, k.keys[:], k.spi[:]
	}
	return a
}

func kfParseArgs(a map[string]any) (k *kfLink, to string, ports []kfPort, err error) {
	num := func(v any, lo, hi float64) (uint32, bool) {
		f, ok := v.(float64)
		return uint32(f), ok && f >= lo && f <= hi && f == float64(uint32(f))
	}
	bad := fmt.Errorf("bad arguments")
	k = &kfLink{}
	var ok bool
	if k.id, ok = num(a["id"], 1, 1<<32-1); !ok {
		return nil, "", nil, bad
	}
	list, _ := a["ports"].([]any)
	if len(list) > 1024 {
		return nil, "", nil, bad
	}
	for _, e := range list {
		p, _ := e.([]any)
		if len(p) != 2 {
			return nil, "", nil, bad
		}
		l, ok1 := num(p[0], 1, 65535)
		t, ok2 := num(p[1], 1, 65535)
		if !ok1 || !ok2 {
			return nil, "", nil, bad
		}
		ports = append(ports, kfPort{int(l), int(t)})
	}
	if a["keys"] == nil {
		return k, "", ports, nil
	}
	keys, _ := a["keys"].([]any)
	spi, _ := a["spi"].([]any)
	to, _ = a["to"].(string)
	if len(keys) != 2 || len(spi) != 2 {
		return nil, "", nil, bad
	}
	for i := range keys {
		s, _ := keys[i].(string)
		if len(s) != 40 || strings.Trim(s, "0123456789abcdef") != "" { // it goes into a command
			return nil, "", nil, bad
		}
		k.keys[i] = s
		if k.spi[i], ok = num(spi[i], 256, 1<<32-1); !ok {
			return nil, "", nil, bad
		}
	}
	if k.keys[0] == k.keys[1] || k.spi[0] == k.spi[1] {
		return nil, "", nil, bad
	}
	return k, to, ports, nil
}

// hubCall adapts the scepter channel of this tunnel.
func hubCall(h *scepterHub) func(string, map[string]any) (map[string]any, int, error) {
	return func(cmd string, args map[string]any) (map[string]any, int, error) {
		var b bytes.Buffer
		code, err := h.callRaw(cmd, args, "", &b)
		if err != nil {
			return nil, code, err
		}
		var r wat.ScepterResponse
		if err := json.NewDecoder(&b).Decode(&r); err != nil {
			return nil, code, err
		}
		return r.Params, code, nil
	}
}
