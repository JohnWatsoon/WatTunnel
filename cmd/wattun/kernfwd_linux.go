//go:build linux

package main

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	wat "github.com/JohnWatsoon/WatTunnel/wat"
	"golang.org/x/sys/unix"
)

const (
	kfEchoEvery = 2 * time.Second
	kfMisses    = 3                // lost path checks before new connections use the normal tunnel
	kfGood      = 5                // answers in a row before they come back
	kfGiveUp    = 15               // lost path checks before the device is rebuilt with new keys
	kfExpire    = 60 * time.Second // exit server: a device whose entry server is silent this long is removed
	kfLimited   = "has a limit"
	kfNoAnswer  = "waits for an answer of the exit server"
	kfTableFull = 80 // percent of the connection table; over it, everything uses the normal tunnel
)

// kernFwdOS is the exit server's state.
type kernFwdOS struct {
	links   map[uint32]*kfExitLink // under mu
	setupMu sync.Mutex             // one setup or teardown at a time
	closed  bool                   // the tunnel stops: no new device (under setupMu)
}

func kfRun(stdin, name string, args ...string) (string, error) {
	c := exec.Command(name, args...)
	c.Stdin = strings.NewReader(stdin)
	var out, serr bytes.Buffer
	c.Stdout, c.Stderr = &out, &serr
	if err := c.Run(); err != nil {
		return out.String(), fmt.Errorf("%s: %v %s", name, err, strings.Join(strings.Fields(serr.String()), " "))
	}
	return out.String(), nil
}

func kfRestore(rules string) error {
	if rules == "" {
		return nil
	}
	_, err := kfRun(rules, "iptables-restore", "-w", "--noflush")
	return err
}

func kfTools() string {
	for _, t := range []string{"ip", "iptables", "iptables-restore", "iptables-save"} {
		if _, err := exec.LookPath(t); err != nil {
			return "this server has no " + t + " command"
		}
	}
	return ""
}

// ---- the device

// kfLock: an abstract socket name, which goes away with the process. It marks a device as in use.
func kfLock(name string) (net.Listener, error) { return net.Listen("unix", "@wattun-"+name) }

// route finds the network card and the source address towards ip.
func kfRoute(ip string) (nic, src string, err error) {
	out, err := kfRun("", "ip", "-4", "-o", "route", "get", ip)
	if err != nil {
		return "", "", err
	}
	a := strings.Fields(out)
	for i := 0; i+1 < len(a); i++ {
		switch a[i] {
		case "dev":
			nic = a[i+1]
		case "src":
			src = a[i+1]
		}
	}
	if nic == "" || src == "" {
		return "", "", fmt.Errorf("no route to %s", ip)
	}
	return nic, src, nil
}

// up builds the device and its rules; ports are not switched yet (chains with live = false). On an error nothing stays.
func (k *kfLink) up(ports []kfPort) (err error) {
	defer func() {
		if err != nil {
			k.down()
		}
	}()
	kfClean(k.dev())
	if _, err = kfRun(k.ipAdd(), "ip", "-batch", "-"); err != nil {
		return err
	}
	dev, err := net.InterfaceByName(k.dev())
	if err != nil {
		return err
	}
	if err = kfRestore(k.chains(ports, false)); err != nil {
		return err
	}
	if err = kfRestore(k.hooks()); err != nil {
		return err
	}
	conf := map[uint16]uint32{kfConfForwarding: 0, kfConfRouteLocalnet: 1}
	if k.entry {
		conf = map[uint16]uint32{kfConfForwarding: 1}
	}
	if err = kfSetConf(dev.Index, conf); err != nil {
		return err
	}
	if _, err = kfRun("", "ip", "link", "set", k.dev(), "up"); err != nil { // not before its rules are there
		return err
	}
	if k.entry {
		return k.forwarding(true)
	}
	return nil
}

// down removes the device, its rules and its connections. New packets of those connections must not find their old
// address translation, or they would leave by the default route in clear.
func (k *kfLink) down() {
	_ = kfRestore(fmt.Sprintf("*nat\n:%s - [0:0]\nCOMMIT\n", k.dev()))
	kfFlows(k.inner(1), func(_, _ int, del func()) { del() })
	kfUnhookNow(k.dev(), "nat")
	_, _ = kfRun(k.ipDel(), "ip", "-force", "-batch", "-")
	kfUnhookNow(k.dev(), "filter") // last: these rules guard the device
	if k.entry {
		_ = k.forwarding(false)
	}
}

func kfUnhookNow(dev string, tables ...string) {
	for _, t := range tables {
		if save, err := kfRun("", "iptables-save", "-t", t); err == nil {
			_ = kfRestore(kfUnhook(save, dev))
		}
	}
}

var reKFDev = regexp.MustCompile(`\bwtk[cs][0-9a-f]{8}\b`)

// kfClean removes what a crashed run left of device dev. The caller holds its lock.
func kfClean(dev string) {
	defer kfUnhookNow(dev, "filter")
	kfUnhookNow(dev, "nat")
	out, err := kfRun("", "ip", "-o", "-d", "link", "show", "dev", dev)
	if err != nil {
		return
	}
	id, _ := strconv.ParseUint(dev[4:], 16, 32)
	k := &kfLink{id: uint32(id), entry: dev[3] == 'c'}
	a := strings.Fields(out)
	for i := 0; i+1 < len(a); i++ {
		switch a[i] {
		case "local":
			k.local = a[i+1]
		case "remote":
			k.remote = a[i+1]
		}
	}
	kfFlows(k.inner(1), func(_, _ int, del func()) { del() })
	_, _ = kfRun(k.ipDel(), "ip", "-force", "-batch", "-")
}

// kfSweep removes devices of tunnels that no longer run. rules: also look for rules without a device, which a saved
// firewall may have brought back at boot; that loads Linux's NAT, so only a tunnel that uses kernel-forward asks for it.
func kfSweep(rules bool) {
	names := map[string]bool{}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if reKFDev.MatchString(i.Name) {
			names[i.Name] = true
		}
	}
	if len(names) == 0 && !rules || kfTools() != "" {
		return
	}
	guard := false
	for _, t := range []string{"nat", "filter"} {
		save, _ := kfRun("", "iptables-save", "-t", t)
		for _, d := range reKFDev.FindAllString(save, -1) {
			names[d] = true
		}
		guard = guard || strings.Contains(save, kfGuard)
	}
	for d := range names {
		if l, err := kfLock(d); err == nil {
			kfClean(d)
			l.Close()
		}
	}
	if guard {
		_ = (&kfLink{entry: true}).forwarding(false)
	}
}

const (
	kfConfForwarding    = 1 // IPV4_DEVCONF_* of linux/ip.h
	kfConfRouteLocalnet = 26
)

// kfSetConf sets per-device IPv4 settings over netlink: the service's sandbox makes /proc/sys read-only.
func kfSetConf(index int, conf map[uint16]uint32) error {
	var vals []byte
	for id, v := range conf {
		vals = append(vals, kfAttr(id, binary.NativeEndian.AppendUint32(nil, v))...)
	}
	b := make([]byte, unix.SizeofIfInfomsg)
	binary.NativeEndian.PutUint32(b[4:], uint32(index))
	b = append(b, kfAttr(unix.IFLA_AF_SPEC, kfAttr(unix.AF_INET, kfAttr(unix.IFLA_INET_CONF, vals)))...)
	return kfNetlink(unix.NETLINK_ROUTE, unix.RTM_SETLINK, unix.NLM_F_ACK, b, nil)
}

func kfProcInt(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return -1
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return -1
	}
	return n
}

func kfIPForward() bool { return kfProcInt("/proc/sys/net/ipv4/ip_forward") == 1 }

// forwarding makes the public card forward, or stops that when this was the last device. Linux needs it on the card where
// the users arrive. If we are the ones who turn it on, a guard rule lets only redirected connections through, so the
// server does not become a router. The guard is also the note that the setting is ours; it is shared by all tunnels, which
// may be separate processes.
func (k *kfLink) forwarding(on bool) error {
	var l net.Listener
	var err error
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if l, err = kfLock("kf-forwarding"); err == nil {
			break
		}
		if time.Now().After(end) {
			return errors.New("another tunnel holds the forwarding lock")
		}
	}
	defer l.Close()
	save, err := kfRun("", "iptables", "-w", "-S", "FORWARD")
	if err != nil {
		return err
	}
	guards := map[string]string{} // card: rule
	for _, r := range strings.Split(save, "\n") {
		if a := strings.Fields(r); slices.Contains(a, kfGuard) {
			if i := slices.Index(a, "-i"); i > 0 && i+1 < len(a) {
				guards[a[i+1]] = r
			}
		}
	}
	if !on {
		ifs, _ := net.Interfaces()
		for _, i := range ifs {
			if strings.HasPrefix(i.Name, "wtkc") {
				return nil
			}
		}
	}
	if !on || kfIPForward() { // turned on for the whole server since: not ours any more
		for nic, r := range guards {
			if !kfIPForward() {
				if i, err := net.InterfaceByName(nic); err == nil {
					if err := kfSetConf(i.Index, map[uint16]uint32{kfConfForwarding: 0}); err != nil {
						return err
					}
				}
			}
			if err := kfRestore("*filter\n-D " + strings.TrimPrefix(r, "-A ") + "\nCOMMIT\n"); err != nil {
				return err
			}
		}
		return nil
	}
	i, err := net.InterfaceByName(k.nic)
	if err != nil {
		return err
	}
	isOn := kfProcInt("/proc/sys/net/ipv4/conf/"+k.nic+"/forwarding") == 1
	if guards[k.nic] == "" {
		if isOn {
			return nil // the owner's own setting
		}
		if err := kfRestore("*filter\n-I FORWARD 1 -i " + k.nic + " -m conntrack ! --ctstate DNAT,ESTABLISHED,RELATED -m comment --comment " + kfGuard + " -j DROP\nCOMMIT\n"); err != nil {
			return err
		}
	}
	if isOn {
		return nil
	}
	return kfSetConf(i.Index, map[uint16]uint32{kfConfForwarding: 1})
}

// ---- netlink

func kfAttr(typ uint16, data []byte) []byte {
	b := binary.NativeEndian.AppendUint16(nil, uint16(4+len(data)))
	b = append(binary.NativeEndian.AppendUint16(b, typ), data...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// kfAttrs calls each for every attribute in b.
func kfAttrs(b []byte, each func(typ uint16, data []byte)) {
	for len(b) >= 4 {
		n := int(binary.NativeEndian.Uint16(b))
		if n < 4 || n > len(b) {
			return
		}
		each(binary.NativeEndian.Uint16(b[2:])&0x3fff, b[4:n])
		b = b[min((n+3)&^3, len(b)):]
	}
}

// kfNetlink sends one request and reads the answers up to the end mark or the acknowledgement.
func kfNetlink(proto int, typ, flags uint16, body []byte, each func([]byte)) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, proto)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 3})
	m := binary.NativeEndian.AppendUint32(nil, uint32(unix.SizeofNlMsghdr+len(body)))
	m = binary.NativeEndian.AppendUint16(m, typ)
	m = binary.NativeEndian.AppendUint16(m, unix.NLM_F_REQUEST|flags)
	m = append(append(m, 1, 0, 0, 0, 0, 0, 0, 0), body...)
	if err := unix.Sendto(fd, m, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 64<<10)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		for b := buf[:n]; len(b) >= unix.SizeofNlMsghdr; {
			l := int(binary.NativeEndian.Uint32(b))
			if l < unix.SizeofNlMsghdr || l > len(b) {
				return errors.New("netlink: short message")
			}
			p := b[unix.SizeofNlMsghdr:l]
			switch binary.NativeEndian.Uint16(b[4:]) {
			case unix.NLMSG_DONE:
				return nil
			case unix.NLMSG_ERROR:
				if len(p) >= 4 {
					if e := int32(binary.NativeEndian.Uint32(p)); e != 0 {
						return syscall.Errno(-e)
					}
				}
				return nil
			default:
				if each != nil {
					each(p)
				}
			}
			b = b[min((l+3)&^3, len(b)):]
		}
	}
}

// kfFlows calls each for every TCP connection through the device whose exit end is exitIP: its port there, its TCP state
// (3 = established), and a function that makes Linux forget it.
func kfFlows(exitIP string, each func(port, state int, del func())) {
	want := net.ParseIP(exitIP).To4()
	const ctGet, ctDelete = 1<<8 | 1, 1<<8 | 2 // NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_*
	head := []byte{unix.AF_INET, 0, 0, 0}      // nfgenmsg
	var dels [][]byte
	_ = kfNetlink(unix.NETLINK_NETFILTER, ctGet, unix.NLM_F_DUMP, head, func(m []byte) {
		if len(m) < 4 {
			return
		}
		var orig, zone []byte
		port, state, tcp := 0, 0, false
		kfAttrs(m[4:], func(typ uint16, d []byte) {
			switch typ {
			case 1, 2: // CTA_TUPLE_ORIG, CTA_TUPLE_REPLY
				var ips, ports [2][]byte
				kfAttrs(d, func(t uint16, d []byte) {
					kfAttrs(d, func(t2 uint16, d []byte) {
						switch {
						case t == 1 && (t2 == 1 || t2 == 2): // CTA_TUPLE_IP: source, destination
							ips[t2-1] = d
						case t == 2 && t2 == 1: // CTA_TUPLE_PROTO: number
							tcp = len(d) > 0 && d[0] == unix.IPPROTO_TCP
						case t == 2 && (t2 == 2 || t2 == 3): // source port, destination port
							ports[t2-2] = d
						}
					})
				})
				end := 1 // the exit server is the destination of the first direction and the source of the answers
				if typ == 1 {
					orig = d
				} else {
					end = 0
				}
				if bytes.Equal(ips[end], want) && len(ports[end]) == 2 {
					port = int(binary.BigEndian.Uint16(ports[end]))
				}
			case 4: // CTA_PROTOINFO: TCP: state
				kfAttrs(d, func(_ uint16, d []byte) {
					kfAttrs(d, func(t uint16, d []byte) {
						if t == 1 && len(d) > 0 {
							state = int(d[0])
						}
					})
				})
			case 18: // CTA_ZONE
				zone = d
			}
		})
		if !tcp || port == 0 {
			return
		}
		each(port, state, func() {
			b := append(append([]byte(nil), head...), kfAttr(1|unix.NLA_F_NESTED, orig)...)
			if zone != nil {
				b = append(b, kfAttr(18, zone)...)
			}
			dels = append(dels, b)
		})
	})
	for _, b := range dels {
		_ = kfNetlink(unix.NETLINK_NETFILTER, ctDelete, unix.NLM_F_ACK, b, nil)
	}
}

// cut ends the connections of ports: a new limit counts for them too, and only the normal tunnel applies it.
func (k *kfLink) cut(ports []int) {
	if len(ports) > 0 {
		kfFlows(k.inner(1), func(port, _ int, del func()) {
			if slices.Contains(ports, port) {
				del()
			}
		})
	}
}

// ---- accounting, the same on both ends

// kfMeter moves the counters of one device into the per-port statistics.
type kfMeter struct {
	f     *kernFwd
	k     *kfLink
	side  string
	bytes map[int][2]int64
	conns map[int]int64
	live  map[int]int64
	dev   [2]string // last device counters
}

func newKFMeter(f *kernFwd, k *kfLink) *kfMeter {
	side := "s"
	if k.entry {
		side = "c"
	}
	return &kfMeter{f: f, k: k, side: side, bytes: map[int][2]int64{}, conns: map[int]int64{}, live: map[int]int64{}}
}

// read runs every second, but starts a program only when the device moved something.
func (m *kfMeter) read() {
	var now [2]string
	for i, n := range []string{"rx_bytes", "tx_bytes"} {
		b, _ := os.ReadFile("/sys/class/net/" + m.k.dev() + "/statistics/" + n)
		now[i] = string(b)
	}
	if now == m.dev {
		return
	}
	out, err := kfRun("", "iptables", "-w", "-v", "-S", m.k.dev())
	if err != nil {
		return
	}
	m.dev = now
	cur, _ := kfCounters(out)
	for p, c := range cur {
		up, down := c[0]-m.bytes[p][0], c[1]-m.bytes[p][1]
		ps := m.f.reg.get(m.side, p)
		if up > 0 {
			ps.add(true, int(up))
			m.f.up.Add(up)
		}
		if down > 0 {
			ps.add(false, int(down))
			m.f.down.Add(down)
		}
	}
	m.bytes = cur
}

// flows counts connections: new ones from the DNAT rules, open ones from Linux's connection table.
func (m *kfMeter) flows(target map[int]int) {
	key := func(port int) int { // the exit server's statistics go by service port
		if t := target[port]; t != 0 {
			return t
		}
		return port
	}
	if out, err := kfRun("", "iptables", "-w", "-t", "nat", "-v", "-S", m.k.dev()); err == nil {
		_, n := kfCounters(out)
		for p, c := range n {
			if d := c[0] - m.conns[p]; d > 0 {
				m.f.reg.get(m.side, key(p)).connsTotal.Add(d)
			}
			m.conns[p] = c[0]
		}
	}
	now := map[int]int64{}
	kfFlows(m.k.inner(1), func(port, state int, _ func()) {
		if state == 3 {
			now[key(port)]++
		}
	})
	m.setLive(now)
}

func (m *kfMeter) setLive(now map[int]int64) {
	for p := range m.live {
		now[p] += 0
	}
	for p, n := range now {
		m.f.reg.get(m.side, p).connsActive.Add(n - m.live[p])
	}
	m.live = now
}

// chains loads new rules. That starts the counters over, so they are read first.
func (m *kfMeter) chains(ports []kfPort, live bool, target map[int]int) error {
	m.read()
	m.flows(target)
	if err := kfRestore(m.k.chains(ports, live)); err != nil {
		return err
	}
	m.bytes, m.conns, m.dev = map[int][2]int64{}, map[int]int64{}, [2]string{}
	return nil
}

func (m *kfMeter) close(target map[int]int) {
	m.read()
	m.flows(target)
	m.setLive(map[int]int64{})
}

// check looks for reasons to stop that come from outside: the rules are gone, or the connection table is nearly full.
func (k *kfLink) check() (reason string) {
	count, limit := kfProcInt("/proc/sys/net/netfilter/nf_conntrack_count"), kfProcInt("/proc/sys/net/netfilter/nf_conntrack_max")
	if limit > 0 && count > limit/100*kfTableFull {
		return fmt.Sprintf("Linux's connection table is nearly full (%d of %d)", count, limit)
	}
	flt, err := kfRun("", "iptables", "-w", "-S")
	if err != nil {
		return err.Error()
	}
	nat, _ := kfRun("", "iptables", "-w", "-t", "nat", "-S")
	if k.entry && strings.Contains(flt, "wattun_iran") {
		return "iran-firewall is on, and its rules do not see forwarded connections"
	}
	// every line the hooks need, so that a flushed firewall is noticed: 3 jumps or drops, 3 tagged rules; 2 in nat
	n := func(rules string) (c int) {
		for _, l := range strings.Split(rules, "\n") {
			if strings.HasPrefix(l, "-A ") && !strings.HasPrefix(l, "-A "+k.dev()+" ") && strings.Contains(l, k.dev()) {
				c++
			}
		}
		return c
	}
	if n(flt) != 6 || n(nat) != 2 {
		return "the firewall was reloaded"
	}
	if k.entry {
		if err := k.forwarding(true); err != nil { // another tunnel's end, or a sysctl reload, may have turned it off
			return err.Error()
		}
	}
	return ""
}

// ---- entry server

// refuse says why this tunnel cannot use kernel-forward at all right now.
func (f *kernFwd) refuse() string {
	f.mu.Lock()
	capped, ports := f.capped, len(f.ports)
	f.mu.Unlock()
	switch t := kfTools(); {
	case t != "":
		return t
	case capped:
		return "max-mbps is set, and Linux forwarding cannot keep to a speed limit"
	case ports == 0:
		return "the tunnel has no TCP ports in its ports list"
	}
	if ip := net.ParseIP(f.bind); ip != nil && ip.IsLoopback() {
		return "the public ports listen on 127.0.0.1 only"
	}
	return ""
}

// split sorts the ports: the ones for Linux, and the ones with a limit.
func (f *kernFwd) split() (ports []kfPort, left map[string]string) {
	f.mu.Lock()
	all := f.ports
	f.mu.Unlock()
	left = map[string]string{}
	for _, p := range all {
		if f.limited("c", p.Listen) {
			left[strconv.Itoa(p.Listen)] = kfLimited
			continue
		}
		ports = append(ports, p)
	}
	return ports, left
}

func (f *kernFwd) runEntry(ctx context.Context) {
	kfSweep(true)
	if f.never != "" {
		f.set("off", f.never)
		return
	}
	wait := 2 * time.Second
	for {
		reason := "the tunnel is not connected"
		if f.alive() {
			if reason = f.refuse(); reason == "" {
				start := time.Now()
				if reason = f.session(ctx); time.Since(start) > 2*time.Minute {
					wait = 5 * time.Second // it worked: come back soon
				} else {
					wait = min(max(2*wait, 30*time.Second), 5*time.Minute)
				}
			}
		} else {
			wait = 2 * time.Second
		}
		if ctx.Err() != nil {
			return
		}
		f.set("off", reason)
		// a changed setting may remove the reason: look at the cheap ones every 2 s
		blocked := f.refuse()
		for end := time.Now().Add(wait); time.Now().Before(end) && f.refuse() == blocked; {
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
		}
	}
}

type kfAnswer struct {
	ports map[int]bool
	left  map[string]string
	echo  int
	gen   uint32
	err   string
	lost  bool // no answer came (or not now): it says nothing about the device
}

// ask runs kernel.forward on the exit server.
func (f *kernFwd) ask(args map[string]any) (a kfAnswer) {
	p, code, err := f.call("kernel.forward", args)
	why, _ := p["why"].(string)
	a.lost = err != nil || code == wat.CodeRateLimited
	switch {
	case err != nil:
		a.err = "no answer from the exit server: " + err.Error()
	case code == wat.CodeUnknownCmd:
		a.err = "the exit server needs 4.7.2 or newer"
	case code == wat.CodeDenied && why == "":
		a.err = "the pairing with the exit server does not allow it"
	case code != wat.CodeOK && why == "":
		a.err = fmt.Sprintf("the exit server answered with error %d", code)
	case code != wat.CodeOK:
		a.err = "the exit server says: " + why
	}
	if a.err != "" {
		return a
	}
	a.ports, a.left = map[int]bool{}, map[string]string{}
	list, _ := p["ports"].([]any)
	for _, v := range list {
		if n, ok := v.(float64); ok {
			a.ports[int(n)] = true
		}
	}
	left, _ := p["left"].(map[string]any)
	for k, v := range left {
		a.left[k], _ = v.(string)
	}
	echo, _ := p["echo"].(float64)
	gen, _ := p["gen"].(float64)
	a.echo, a.gen = int(echo), uint32(gen)
	return a
}

// session builds the path and watches it until it has to go; the answer is why.
func (f *kernFwd) session(ctx context.Context) string {
	f.set("starting", "")
	ips, err := net.LookupIP(f.peer)
	if err != nil {
		return err.Error()
	}
	var remote string
	for _, ip := range ips {
		if ip.To4() != nil {
			remote = ip.String()
			break
		}
	}
	if remote == "" {
		return "the exit server has no IPv4 address"
	}
	nic, src, err := kfRoute(remote)
	if err != nil {
		return err.Error()
	}
	if f.srcIP != "" {
		src = f.srcIP
	}
	k := &kfLink{entry: true, id: kfID(f.psk, src), nic: nic, local: src, remote: remote}
	if ip := net.ParseIP(f.bind); ip != nil && !ip.IsUnspecified() {
		k.bind = ip.String()
	}
	lock, err := kfLock(k.dev())
	if err != nil {
		return "another tunnel here uses the same key"
	}
	defer lock.Close()
	rnd := make([]byte, 48)
	if _, err := crand.Read(rnd); err != nil {
		return err.Error()
	}
	k.keys = [2]string{hex.EncodeToString(rnd[:20]), hex.EncodeToString(rnd[20:40])}
	k.spi = [2]uint32{binary.BigEndian.Uint32(rnd[40:]) | 1<<16, binary.BigEndian.Uint32(rnd[44:]) | 1<<16}

	want, left := f.split()
	ans := f.ask(k.kfArgs(want, true))
	if ans.err != "" {
		return ans.err
	}
	if err := k.up(nil); err != nil {
		return err.Error()
	}
	defer k.down()
	m := newKFMeter(f, k)
	defer m.close(nil)
	if r := k.check(); r != "" {
		return r
	}

	c, err := (&net.Dialer{LocalAddr: &net.UDPAddr{IP: net.ParseIP(k.inner(0))}}).Dial("udp4", net.JoinHostPort(k.inner(1), strconv.Itoa(ans.echo)))
	if err != nil {
		return err.Error()
	}
	defer c.Close()
	if rc, err := c.(*net.UDPConn).SyscallConn(); err == nil { // a full-size packet or none: small ones pass where big ones do not
		_ = rc.Control(func(fd uintptr) {
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DO)
		})
	}
	var seen, gen atomic.Uint32
	gen.Store(ans.gen)
	go func() {
		b := make([]byte, 2048)
		for {
			n, err := c.Read(b)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				time.Sleep(100 * time.Millisecond)
			} else if n >= 8 {
				gen.Store(binary.BigEndian.Uint32(b[4:]))
				seen.Store(binary.BigEndian.Uint32(b))
			}
		}
	}()
	probe := make([]byte, kfMTU-28)
	seq := uint32(0)
	send := func() {
		seq++
		binary.BigEndian.PutUint32(probe, seq)
		_, _ = c.Write(probe)
	}
	for i := 0; seen.Load() == 0; i++ {
		if i == 25 {
			return "nothing comes back over ESP (IP protocol 50): a firewall, the route or a CDN on the way drops it"
		}
		send()
		select {
		case <-ctx.Done():
			return ""
		case <-time.After(200 * time.Millisecond):
		}
	}

	var now []kfPort // the ports Linux has
	live, loaded := true, false
	show := func(left map[string]string) {
		ns := []int{}
		for _, p := range now {
			ns = append(ns, p.Listen)
		}
		f.mu.Lock()
		f.status.Ports, f.status.Tunnel = ns, maps.Clone(left) // apply goes on writing to left while /stats reads
		f.mu.Unlock()
	}
	apply := func(all []kfPort, left map[string]string, a kfAnswer) error {
		var ok []kfPort
		for _, p := range all {
			if a.ports[p.Listen] {
				ok = append(ok, p)
			} else if left[strconv.Itoa(p.Listen)] = a.left[strconv.Itoa(p.Listen)]; left[strconv.Itoa(p.Listen)] == "" {
				left[strconv.Itoa(p.Listen)] = "refused by the exit server"
				if a.lost {
					left[strconv.Itoa(p.Listen)] = kfNoAnswer
				}
			}
		}
		// only a port whose service answers through the device is switched; one that Linux has already is not tried again
		up := make([]bool, len(ok))
		var wg sync.WaitGroup
		for i, p := range ok {
			if up[i] = slices.Contains(now, p); up[i] {
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				d := net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(k.inner(0))}}
				if c, err := d.DialContext(ctx, "tcp4", net.JoinHostPort(k.inner(1), strconv.Itoa(p.Listen))); err == nil {
					c.Close()
					up[i] = true
				}
			}()
		}
		wg.Wait()
		var next []kfPort
		for i, p := range ok {
			if up[i] {
				next = append(next, p)
			} else {
				left[strconv.Itoa(p.Listen)] = "nothing answers on 127.0.0.1 of the exit server"
			}
		}
		if !loaded || !slices.Equal(next, now) {
			if err := m.chains(next, live, nil); err != nil {
				return err
			}
			var cut []int
			for _, p := range now {
				if left[strconv.Itoa(p.Listen)] == kfLimited {
					cut = append(cut, p.Listen)
				}
			}
			k.cut(cut)
			now, loaded = next, true
		}
		if live {
			show(left)
		}
		return nil
	}
	if err := apply(want, left, ans); err != nil {
		return err.Error()
	}
	f.set("on", "")

	bad, good, again := 0, 0, 0
	var asked chan kfAnswer // a question to the exit server is under way: it may take long, the path check must not wait
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for n := 1; ; n++ {
		select {
		case <-ctx.Done():
			return ""
		case a := <-asked:
			asked, again = nil, 0
			if a.lost { // the normal tunnel is down, but not this path: users stay, with what the last answer allows
				a, again = ans, n+10
				a.lost = true
			} else if a.err != "" {
				return a.err
			}
			ans = a
			if err := apply(want, left, a); err != nil {
				return err.Error()
			}
			continue
		case <-tick.C:
		}
		m.read()
		if n%int(kfEchoEvery/time.Second) == 0 {
			if seen.Load() == seq {
				good, bad = good+1, 0
			} else {
				good, bad = 0, bad+1
			}
			send()
			if bad >= kfGiveUp {
				return "the path stopped answering"
			}
			if live && bad >= kfMisses || !live && good >= kfGood {
				live = !live
				if err := m.chains(now, live, nil); err != nil {
					return err.Error()
				}
				if live {
					f.set("on", "")
					show(left)
				} else {
					f.set("starting", "the path stopped answering, new connections use the normal tunnel")
				}
			}
		}
		if n%10 == 0 {
			if r := k.check(); r != "" {
				return r
			}
			m.flows(nil)
		}
		if r := f.refuse(); r != "" {
			return r
		}
		if w, l := f.split(); asked == nil && bad == 0 && n >= again && (again > 0 ||
			!slices.Equal(w, want) || !maps.Equal(l, kfLimits(left)) || gen.Load() != ans.gen || n%30 == 0 && len(now) < len(w)) {
			want, left = w, l
			ch := make(chan kfAnswer, 1)
			asked = ch
			go func() { ch <- f.ask(k.kfArgs(w, false)) }()
		}
	}
}

// kfLimits keeps the entries of left that split makes.
func kfLimits(left map[string]string) map[string]string {
	out := map[string]string{}
	for p, why := range left {
		if why == kfLimited {
			out[p] = why
		}
	}
	return out
}

// ---- exit server

type kfExitLink struct {
	k     *kfLink
	m     *kfMeter
	lock  net.Listener
	echo  *net.UDPConn
	ports []kfPort // what the entry server asked for
	on    []kfPort // what it got
	gen   atomic.Uint32
	heard atomic.Int64 // unix ms of the last path check
}

func (l *kfExitLink) targets() map[int]int {
	t := map[int]int{}
	for _, p := range l.on {
		t[p.Listen] = p.Target
	}
	return t
}

// permit picks the ports of l that this tunnel may reach, with the reasons for the others.
func (f *kernFwd) permit(ports []kfPort) (on []kfPort, left map[string]string) {
	left = map[string]string{}
	for _, p := range ports {
		why := f.allowed(p.Target)
		if why == "" && f.limited("s", p.Target) {
			why = "has a limit on the exit server"
		}
		if why != "" {
			left[strconv.Itoa(p.Listen)] = why
			continue
		}
		on = append(on, p)
	}
	return on, left
}

// handle answers the remote command kernel.forward.
func (f *kernFwd) handle(sid uint64, args map[string]any) (map[string]any, int) {
	no := func(why string) (map[string]any, int) { return map[string]any{"why": why}, wat.CodeBadRequest }
	k, to, ports, err := kfParseArgs(args)
	if err != nil {
		return no(err.Error())
	}
	f.mu.Lock()
	capped := f.capped
	f.mu.Unlock()
	if t := kfTools(); t != "" {
		return no(t)
	}
	if capped {
		return no("max-mbps is set there, and Linux forwarding cannot keep to a speed limit")
	}
	ip, err := netip.ParseAddr(f.clientIP(sid))
	if err != nil || !ip.Unmap().Is4() {
		return no("this carrier does not show the entry server's IPv4 address")
	}
	k.remote = ip.Unmap().String()

	f.setupMu.Lock()
	defer f.setupMu.Unlock()
	if f.closed {
		return no("the tunnel is stopping")
	}
	f.mu.Lock()
	l := f.links[k.id]
	f.mu.Unlock()
	if k.keys[0] == "" { // new ports for a device that is there
		if l == nil || l.k.remote != k.remote {
			return no("the device is gone")
		}
		l.ports = ports
		on, left := f.permit(ports)
		if err := f.apply(l, on); err != nil {
			f.drop(l)
			return no(err.Error())
		}
		return l.answer(left), wat.CodeOK
	}
	if l != nil {
		f.drop(l)
	}
	f.mu.Lock()
	full := len(f.links) >= 16
	f.mu.Unlock()
	if full {
		return no("too many entry servers")
	}
	if k.nic, k.local, err = kfRoute(k.remote); err != nil {
		return no(err.Error())
	}
	// the entry server may have dialled another address of this server than the one we would answer from
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.String() == to {
				k.local = to
			}
		}
	}
	l = &kfExitLink{k: k, ports: ports}
	if l.lock, err = kfLock(k.dev()); err != nil {
		return no("another tunnel there uses the same key")
	}
	// the echo's address comes with the device, its port must be in the rules
	lc := net.ListenConfig{Control: kfFreeBind}
	pc, err := lc.ListenPacket(context.Background(), "udp4", net.JoinHostPort(k.inner(1), "0"))
	if err != nil {
		l.lock.Close()
		return no(err.Error())
	}
	l.echo = pc.(*net.UDPConn)
	k.echo = l.echo.LocalAddr().(*net.UDPAddr).Port
	on, left := f.permit(ports)
	if err := k.up(on); err != nil {
		l.echo.Close()
		l.lock.Close()
		return no(err.Error())
	}
	l.on, l.m = on, newKFMeter(f, k)
	l.gen.Store(1)
	l.heard.Store(time.Now().UnixMilli())
	go l.serveEcho()
	f.mu.Lock()
	if f.links == nil {
		f.links = map[uint32]*kfExitLink{}
	}
	f.links[k.id] = l
	f.mu.Unlock()
	f.logf("kernel-forward: device %s to %s, %d port(s)", k.dev(), k.remote, len(on))
	f.show()
	return l.answer(left), wat.CodeOK
}

func kfFreeBind(_, _ string, c syscall.RawConn) (err error) {
	cerr := c.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_FREEBIND, 1) })
	return errors.Join(err, cerr)
}

func (l *kfExitLink) answer(left map[string]string) map[string]any {
	ports := []int{}
	for _, p := range l.on {
		ports = append(ports, p.Listen)
	}
	return map[string]any{"ports": ports, "left": left, "echo": l.k.echo, "gen": l.gen.Load()}
}

func (l *kfExitLink) serveEcho() {
	b := make([]byte, 2048)
	for {
		n, from, err := l.echo.ReadFromUDPAddrPort(b)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if n >= 8 {
			l.heard.Store(time.Now().UnixMilli())
			binary.BigEndian.PutUint32(b[4:], l.gen.Load()) // a new number makes the entry server ask again
			_, _ = l.echo.WriteToUDPAddrPort(b[:n], from)
		}
	}
}

// apply gives device l the ports on. The caller holds setupMu.
func (f *kernFwd) apply(l *kfExitLink, on []kfPort) error {
	if slices.Equal(on, l.on) {
		return nil
	}
	if err := l.m.chains(on, true, l.targets()); err != nil {
		return err
	}
	var cut []int
	for _, p := range l.on {
		if f.limited("s", p.Target) {
			cut = append(cut, p.Listen)
		}
	}
	l.k.cut(cut)
	l.on = on
	l.gen.Add(1)
	f.show()
	return nil
}

func (f *kernFwd) drop(l *kfExitLink) {
	f.mu.Lock()
	delete(f.links, l.k.id)
	f.mu.Unlock()
	l.m.close(l.targets())
	l.k.down()
	l.echo.Close()
	l.lock.Close()
	f.show()
}

func (f *kernFwd) list() []*kfExitLink {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Collect(maps.Values(f.links))
}

// show updates the exit server's /stats entry.
func (f *kernFwd) show() {
	ls := f.list()
	var ports []int
	for _, l := range ls {
		for _, p := range l.on {
			if !slices.Contains(ports, p.Target) {
				ports = append(ports, p.Target)
			}
		}
	}
	slices.Sort(ports)
	state := "off"
	if len(ls) > 0 {
		state = "on"
	}
	f.mu.Lock()
	f.status.State, f.status.Ports, f.status.Clients = state, ports, len(ls)
	f.mu.Unlock()
}

func (f *kernFwd) runExit(ctx context.Context) {
	kfSweep(false)
	defer f.close()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for n := 1; ; n++ {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		for _, l := range f.list() {
			f.setupMu.Lock()
			why := ""
			l.m.read()
			if time.Since(time.UnixMilli(l.heard.Load())) > kfExpire {
				why = "the entry server is silent"
			} else if n%3 == 0 {
				on, _ := f.permit(l.ports)
				if err := f.apply(l, on); err != nil {
					why = err.Error()
				}
			}
			if why == "" && n%10 == 0 {
				if why = l.k.check(); why == "" {
					l.m.flows(l.targets())
				}
			}
			f.mu.Lock()
			if f.capped {
				why = "max-mbps is set"
			}
			here := f.links[l.k.id] == l
			f.mu.Unlock()
			if why != "" && here {
				f.logf("kernel-forward: removed device %s: %s", l.k.dev(), why)
				f.drop(l)
			}
			f.setupMu.Unlock()
		}
	}
}

// close removes every device of the exit server. The entry server's end goes with its context.
func (f *kernFwd) close() {
	f.setupMu.Lock()
	defer f.setupMu.Unlock()
	f.closed = true
	for _, l := range f.list() {
		f.drop(l)
	}
}
