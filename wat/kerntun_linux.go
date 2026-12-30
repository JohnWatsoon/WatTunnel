//go:build linux

package wat

import (
	"context"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	kernTunHello = 5 * time.Second  // the client introduces itself this often
	kernTunStale = 20 * time.Second // and after this long without it, another client address may take the device over
)

// kernTun is one end of the device: its name, addresses and firewall rules, and the raw socket of the introduction.
type kernTun struct {
	gre   bool
	noKey bool
	dev   string
	key  []byte       // of the introduction
	gkey uint32       // GRE key of the device
	in   [2]net.IP    // addresses inside the device: the client's, the server's
	raw  *RawIPIO     // introduction packets
	lock net.Listener // held by the one program that made the device
	fw   fwRules      // tagged with the device name, so two tunnels never remove each other's rules
	peer netip.Addr   // server: the client the device points at (its own goroutine only)
	said time.Time    // last complaint

	outer *atomic.Pointer[string] // server: that client's address, for /stats
	port  atomic.Uint32           // client: the server's pool port, 0 = no answer yet
	up    chan struct{}           // client: closed at the first answer
	kick  chan struct{}           // client: a dial failed, introduce now
	moved func()                  // client: the server restarted, its connections are gone
	done  chan struct{}
	once  sync.Once
}

func newKernTun(gre, noKey, server bool, peerIP, srcIP string, psk []byte) (*kernTun, error) {
	name := "ipip"
	devPrefix := "wti"
	if gre {
		if noKey {
			name = "gre-plain"
			devPrefix = "wtp"
		} else {
			name = "gre"
			devPrefix = "wtg"
		}
	}
	if _, err := exec.LookPath("ip"); err != nil {
		return nil, fmt.Errorf("the %s-tcp carrier needs the ip command (package iproute2)", name)
	}
	h := kernTunHash(name, psk)
	k := &kernTun{gre: gre, noKey: noKey, key: h[:], up: make(chan struct{}), kick: make(chan struct{}, 1), done: make(chan struct{})}
	// The two ends have their own device names, so a pair on one machine does not fight over one.
	k.dev = devPrefix + map[bool]string{true: "s", false: "c"}[server] + hex.EncodeToString(h[:4])
	k.gkey = binary.BigEndian.Uint32(h[4:])
	k.in = kernTunAddrs(h)
	var (
		raw *RawIPIO
		err error
	)
	if gre && noKey {
		raw, err = NewRawIPIOUnkeyed(server, peerIP, srcIP, k.key)
	} else {
		raw, err = NewRawIPIO(gre, server, peerIP, srcIP, k.key)
	}
	if err != nil {
		return nil, err
	}
	if raw.rx == nil { // WAT_BATCH=0: the server still needs the IP header, which only this reader keeps
		raw.rx = newMmsgRx(raw.c, true, nil)
	}
	k.raw = raw
	if gre && !noKey {
		// The introduction uses the device's own GRE key: the kernel answers a key it does not know with an ICMP error.
		// The inner address still tells the two apart, here and for the device (its rules drop the introduction).
		raw.key = k.gkey
		me := raw.me()
		if err := attachFilter(raw.c, rawIPFilter(true, false, k.gkey, raw.in[me])); err != nil {
			raw.Close()
			return nil, err
		}
	}
	k.fw = fwRules{bin: "iptables", tag: "wattun-" + k.dev}
	return k, nil
}

func kernTunHash(name string, psk []byte) [32]byte {
	return sha256.Sum256([]byte("github.com/JohnWatsoon/WatTunnel/kerntun:" + name + ":" + string(psk)))
}

// kernTunAddrs: 10.0.0.0/8, last byte 1-254. Two single addresses, no subnet: they clash only with that exact address. Not
// 100.64.0.0/10, where a Tailscale host drops what does not come from Tailscale.
func kernTunAddrs(h [32]byte) (in [2]net.IP) {
	for i := range in {
		b := h[8+4*i:]
		in[i] = net.IPv4(10, b[0], b[1], 1+b[2]%254).To4()
	}
	if in[0].Equal(in[1]) {
		in[1][3] = 1 + in[1][3]%254
	}
	return in
}

// own takes the device for this program, if no other one with the same key has it (a carrier test runs next to the live
// tunnel). The lock is a socket name, which goes away with the process.
func (k *kernTun) own() bool {
	l, err := net.Listen("unix", "@wattun-"+k.dev)
	if err != nil {
		return false
	}
	k.lock = l
	_ = kernIP("link", "del", "dev", k.dev) // left behind by a crash
	k.fw.sweep()
	return true
}

func (k *kernTun) proto() string {
	if k.gre {
		return "47"
	}
	return "4"
}

// ip runs one ip(8) command.
func kernIP(args ...string) error {
	if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("ip %s: %v %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// link creates the device to remote (verb "add") or points it at another one ("change"). local may be nil: the kernel picks.
func (k *kernTun) link(verb string, local, remote net.IP) error {
	typ, mtu := "ipip", 1400 // 1420 bytes on the wire either way, like the gre and ipip carriers
	if k.gre {
		if k.noKey {
			typ, mtu = "gre", 1396
		} else {
			typ, mtu = "gre", 1392
		}
	}
	a := []string{"link", verb, "dev", k.dev}
	if verb == "add" {
		a = append(a, "mtu", strconv.Itoa(mtu))
	}
	a = append(a, "type", typ, "remote", remote.String(), "ttl", "64")
	if local != nil {
		a = append(a, "local", local.String())
	}
	if k.gre && !k.noKey {
		a = append(a, "key", strconv.FormatUint(uint64(k.gkey), 10))
	}
	err := kernIP(a...)
	// shortcut: Linux allows one ipip (or unkeyed gre) device per pair of addresses
	if err != nil && (!k.gre || k.noKey) && strings.Contains(err.Error(), "File exists") {
		if k.gre {
			err = fmt.Errorf("this server already has an unkeyed gre device to %s, and Linux allows one: use gre-plain or gre-tcp (%v)", remote, err)
		} else {
			err = fmt.Errorf("this server already has an ipip device to %s, and Linux allows one: use gre-tcp (%v)", remote, err)
		}
	}
	return err
}

// create builds the device from scratch and lets only the pool's TCP connection through it: what arrives in it is not
// authenticated, and neither the host's other services nor its forwarding may be reached that way.
func (k *kernTun) create(me int, local, remote net.IP, port int) error {
	if err := k.link("add", local, remote); err != nil {
		return err
	}
	k.fw.clear()
	match := []string{"INPUT", "-i", k.dev, "-p", "tcp", "-s", k.in[1-me].String(), "-d", k.in[me].String()}
	if me == 1 {
		match = append(match, "--dport", strconv.Itoa(port))
	} else {
		match = append(match, "!", "--syn") // the client dials, nobody dials it
	}
	if !k.fw.add("INPUT", "-i", k.dev, "-j", "DROP") || !k.fw.add("FORWARD", "-i", k.dev, "-j", "DROP") {
		_ = kernIP("link", "del", "dev", k.dev)
		k.fw.clear()
		return errors.New("iptables is needed to keep strangers out of the device")
	}
	k.fw.add(append(match, "-j", "ACCEPT")...)
	if me == 0 { // the server accepts the protocol from anywhere already (NewKernTunServer)
		k.fw.add("INPUT", "-p", k.proto(), "-s", remote.String(), "-j", "ACCEPT")
	}
	err := kernIP("addr", "add", k.in[me].String(), "peer", k.in[1-me].String(), "dev", k.dev)
	if err == nil {
		err = kernIP("link", "set", "dev", k.dev, "up")
	}
	if err != nil {
		_ = kernIP("link", "del", "dev", k.dev)
	}
	return err
}

func (k *kernTun) close() {
	k.once.Do(func() {
		close(k.done)
		k.raw.Close()
	})
}

// ---- client

// NewKernTunClient is the client of gre-tcp (gre=true) or ipip-tcp: a tcp pool that dials through the device. peer is the
// server's IPv4 address.
func NewKernTunClient(gre bool, peer, srcIP string, psk []byte, conns int, cc *TCPCC) (*TCPPoolClient, error) {
	return newKernTunClient(gre, false, peer, srcIP, psk, conns, cc)
}

// NewKernTunClientUnkeyed is the client of gre-tcp-plain: a tcp pool inside an unkeyed Linux GRE device.
func NewKernTunClientUnkeyed(peer, srcIP string, psk []byte, conns int, cc *TCPCC) (*TCPPoolClient, error) {
	return newKernTunClient(true, true, peer, srcIP, psk, conns, cc)
}

func newKernTunClient(gre, noKey bool, peer, srcIP string, psk []byte, conns int, cc *TCPCC) (*TCPPoolClient, error) {
	pip := net.ParseIP(peer).To4()
	if pip == nil {
		return nil, errors.New("wat: gre-tcp and ipip-tcp want the server's bare IPv4 address as peer")
	}
	k, err := newKernTun(gre, noKey, false, peer, srcIP, psk)
	if err != nil {
		return nil, err
	}
	var local net.IP
	if srcIP != "" {
		local = net.ParseIP(srcIP).To4()
	}
	// The first client with this key makes the device, others share it. When the first one ends, the next takes over.
	take := func() error {
		if k.lock != nil || !k.own() {
			return nil
		}
		return k.create(0, local, pip, 0)
	}
	if err := take(); err != nil {
		k.shutdown()
		return nil, err
	}
	finished := make(chan struct{})
	d := net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: k.in[0]}}
	c, err := newSlotPoolClientInit(func(ctx context.Context, _ int) (net.Conn, error) {
		wait := time.NewTimer(5 * time.Second)
		defer wait.Stop()
		select {
		case <-k.up:
		case <-wait.C:
			return nil, fmt.Errorf("no answer from %s over IP protocol %s", peer, k.proto())
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		conn, err := d.DialContext(ctx, "tcp4", net.JoinHostPort(k.in[1].String(), strconv.Itoa(int(k.port.Load()))))
		if err != nil {
			select {
			case k.kick <- struct{}{}:
			default:
			}
		}
		return conn, err
	}, conns, func(c *TCPPoolClient) {
		c.outerIP, c.cc = peer, cc
		c.onClose = func() {
			k.close()
			<-finished // it may be making the device right now
			k.shutdown()
		}
	})
	if err != nil {
		k.shutdown()
		return nil, err
	}
	k.moved = func() {
		for i := range c.slots {
			if pc := c.slots[i].Load(); pc != nil {
				pc.fail()
			}
		}
	}
	go func() {
		defer close(finished)
		k.introduce(take)
	}()
	return c, nil
}

// shutdown removes everything this end added to the host.
func (k *kernTun) shutdown() {
	k.close()
	if k.lock != nil {
		_ = kernIP("link", "del", "dev", k.dev)
		k.fw.sweep()
		k.lock.Close()
	}
}

// introduce runs the client's side of the introduction until the carrier closes.
func (k *kernTun) introduce(take func() error) {
	in := make(chan []byte, 8)
	go func() {
		defer close(in)
		for {
			p, _, _, err := k.raw.Recv()
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			select {
			case in <- append([]byte(nil), p...):
			default:
			}
		}
	}()
	wait := time.Duration(0)
	for {
		select {
		case <-k.done:
			return
		case <-k.kick:
		case <-time.After(wait):
		}
		wait = kernTunHello
		if err := take(); err != nil {
			k.complain("wat: %s: %v", k.dev, err)
			k.lock.Close() // try again from the start
			k.lock = nil
		}
		if !k.introduceOnce(in) {
			wait = time.Second
		}
	}
}

func (k *kernTun) introduceOnce(in <-chan []byte) bool {
	nc := make([]byte, kernTunNonce)
	if _, err := crand.Read(nc); err != nil {
		return false
	}
	if k.raw.Send(append(nc[:kernTunNonce:kernTunNonce], kernTunSum(k.key, 1, nc)...), 0) != nil {
		return false
	}
	var ns []byte
	timeout := time.NewTimer(2 * time.Second)
	defer timeout.Stop()
	for {
		select {
		case <-k.done:
			return false
		case <-timeout.C:
			return false
		case m, ok := <-in:
			switch {
			case !ok:
				return false
			case ns == nil && len(m) == kernTunNonce+kernTunMAC && kernTunOK(k.key, 2, m[kernTunNonce:], nc, m[:kernTunNonce]):
				ns = m[:kernTunNonce]
				proof := append(append(nc[:kernTunNonce:kernTunNonce], ns...), kernTunSum(k.key, 3, nc, ns)...)
				if k.raw.Send(proof, 0) != nil {
					return false
				}
			case ns != nil && len(m) == 2+kernTunMAC && kernTunOK(k.key, 4, m[2:], nc, ns, m[:2]):
				port := uint32(binary.BigEndian.Uint16(m))
				if old := k.port.Swap(port); old == 0 {
					close(k.up)
				} else if old != port {
					k.moved()
				}
				return true
			}
		}
	}
}

// ---- server

// NewKernTunServer is the server of gre-tcp or ipip-tcp: a tcp pool that listens inside the device. The device points at one
// client, the first that proves it holds the key; a second one is refused until the first has been silent for
// kernTunStale. allow limits the client addresses (empty: any), which the pool cannot do, as it sees the inner address.
func NewKernTunServer(gre bool, srcIP string, psk []byte, allow []netip.Prefix, cc *TCPCC) (*TCPPoolServer, error) {
	return newKernTunServer(gre, false, srcIP, psk, allow, cc)
}

// NewKernTunServerUnkeyed is the server of gre-tcp-plain: a tcp pool inside an unkeyed Linux GRE device.
func NewKernTunServerUnkeyed(srcIP string, psk []byte, allow []netip.Prefix, cc *TCPCC) (*TCPPoolServer, error) {
	return newKernTunServer(true, true, srcIP, psk, allow, cc)
}

func newKernTunServer(gre, noKey bool, srcIP string, psk []byte, allow []netip.Prefix, cc *TCPCC) (*TCPPoolServer, error) {
	k, err := newKernTun(gre, noKey, true, "", srcIP, psk)
	if err != nil {
		return nil, err
	}
	for deadline := time.Now().Add(3 * time.Second); !k.own(); time.Sleep(100 * time.Millisecond) { // a restart may overlap
		if time.Now().After(deadline) {
			k.close()
			return nil, fmt.Errorf("wat: device %s belongs to another running tunnel with the same key", k.dev)
		}
	}
	// The address comes with the device, which waits for the first client.
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) (err error) {
		cerr := c.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_FREEBIND, 1) })
		return errors.Join(err, cerr)
	}}
	ln, err := lc.Listen(context.Background(), "tcp4", net.JoinHostPort(k.in[1].String(), "0"))
	if err != nil {
		k.shutdown()
		return nil, err
	}
	s := newPoolServer(ln, cc)
	k.outer = &s.outerIP
	// A firewall that drops what it does not know (ufw) would drop the introduction; the client's address is not known yet.
	(&fwRules{bin: "iptables", tag: k.fw.tag}).add("INPUT", "-p", k.proto(), "-j", "ACCEPT")
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		k.serve(ln.Addr().(*net.TCPAddr).Port, allow)
	}()
	s.onClose = func() {
		k.close()
		<-finished // it may be creating the device right now
		k.shutdown()
	}
	return s, nil
}

// complain logs at most once a minute: both ends retry every few seconds for as long as something is wrong. Each end calls it
// from one goroutine.
func (k *kernTun) complain(f string, a ...any) {
	if now := time.Now(); now.Sub(k.said) > time.Minute {
		k.said = now
		log.Printf(f, a...)
	}
}

func (k *kernTun) serve(port int, allow []netip.Prefix) {
	secret := make([]byte, 32)
	crand.Read(secret)
	var seen time.Time
	for {
		b, src, err := k.raw.rx.next()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		m := k.raw.unframe(ipPayload(b))
		if m == nil {
			continue
		}
		from, local, now := netip.AddrFrom4([4]byte(b[12:16])), net.IP(append([]byte(nil), b[16:20]...)), time.Now()
		if !addrAllowed(allow, from) {
			k.complain("wat: %s: refused client %s (not in allow-clients)", k.dev, from)
			continue
		}
		reply, proven := kernTunAnswer(k.key, secret, m, from, now.Unix())
		if reply != nil {
			k.raw.SendTo(reply, 0, src)
		}
		if !proven {
			continue
		}
		if from != k.peer {
			if k.peer.IsValid() && now.Sub(seen) < kernTunStale {
				k.complain("wat: %s: refused client %s, %s is connected (one entry server per tunnel)", k.dev, from, k.peer)
				continue
			}
			if err := k.point(from, local, port); err != nil {
				k.complain("wat: %s: %v", k.dev, err)
				continue
			}
			ip := from.String()
			k.outer.Store(&ip)
		}
		seen = now
		k.raw.SendTo(kernTunDone(k.key, m, uint16(port)), 0, src)
	}
}

// point makes the device lead to the client at to.
func (k *kernTun) point(to netip.Addr, local net.IP, port int) error {
	remote := net.IP(to.AsSlice())
	if !k.peer.IsValid() {
		if err := k.create(1, local, remote, port); err != nil {
			return err
		}
	} else if err := k.link("change", local, remote); err != nil {
		return err
	}
	k.peer = to
	return nil
}
