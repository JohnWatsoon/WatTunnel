//go:build linux

package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestKernFwdNode is one end of the tunnel in TestKernelForward: the real program with a config file.
func TestKernFwdNode(t *testing.T) {
	cfg := os.Getenv("WAT_TEST_KF_NODE")
	if cfg == "" {
		t.Skip("helper of TestKernelForward")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	if err := runTunnel(ctx, []string{"-config", cfg}, tunnelRunOpts{}); err != nil {
		t.Fatal(err)
	}
}

// kfNet is a small network of its own: users (us), entry (cl) and exit server (sv) on one switch (sw), one card each.
type kfNet struct {
	t       *testing.T
	pre     string
	dir     string
	port    int // public port
	target  int // the service on the exit server's 127.0.0.1
	limited int // public port with a limit
	listen  int // the carrier's port on the exit server
	metrics int
	nodes   map[string]*exec.Cmd
}

func (n *kfNet) sh(ns, c string) string {
	n.t.Helper()
	out, err := exec.Command("ip", "netns", "exec", n.pre+ns, "sh", "-c", c).CombinedOutput()
	if err != nil {
		n.t.Fatalf("%s: %s: %v %s", ns, c, err, out)
	}
	return string(out)
}

// in runs f on a thread that is in namespace ns; sockets it opens stay there.
func (n *kfNet) in(ns string, f func()) {
	done := make(chan error)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread ends with this goroutine
		h, err := os.Open("/run/netns/" + n.pre + ns)
		if err == nil {
			defer h.Close()
			err = unix.Setns(int(h.Fd()), unix.CLONE_NEWNET)
		}
		if err == nil {
			f()
		}
		done <- err
	}()
	if err := <-done; err != nil {
		n.t.Fatal(err)
	}
}

func newKFNet(t *testing.T, name string) *kfNet {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("network namespaces need root")
	}
	if why := kfTools(); why != "" {
		t.Skip(why)
	}
	n := &kfNet{t: t, pre: fmt.Sprintf("kf%d%s", os.Getpid(), name), dir: t.TempDir(), nodes: map[string]*exec.Cmd{}}
	t.Cleanup(func() {
		for _, c := range n.nodes {
			c.Process.Kill()
			c.Wait()
		}
		for _, ns := range []string{"us", "cl", "sv", "sw"} {
			exec.Command("ip", "netns", "del", n.pre+ns).Run()
		}
	})
	for i, ns := range []string{"sw", "cl", "sv", "us"} {
		if out, err := exec.Command("ip", "netns", "add", n.pre+ns).CombinedOutput(); err != nil {
			t.Skipf("cannot make a network namespace here: %s", out)
		}
		n.sh(ns, "ip link set lo up")
		if ns == "sw" {
			n.sh(ns, "ip link add br0 type bridge && ip link set br0 up")
			continue
		}
		n.sh("sw", fmt.Sprintf("ip link add p%s type veth peer name eth0 netns %s && ip link set p%s master br0 up", ns, n.pre+ns, ns))
		n.sh(ns, fmt.Sprintf("ip addr add 10.79.0.%d/24 dev eth0 && ip link set eth0 up && echo 0 > /proc/sys/net/ipv4/ip_forward", i))
	}
	// CI's kernel may lack a module; the product then says why and uses the normal tunnel
	for _, c := range []string{"ip link add x type gre local 10.79.0.1 remote 10.79.0.9 key 1 && ip link del x",
		"iptables -A OUTPUT -p gre -m policy --dir out --pol none -m u32 --u32 '0=1' -j DROP && iptables -F OUTPUT",
		"iptables -t nat -A OUTPUT -m addrtype --dst-type LOCAL -p tcp -j DNAT --to 10.0.0.1 && iptables -t nat -F OUTPUT",
		"ip xfrm state add src 10.79.0.1 dst 10.79.0.9 proto esp spi 999 reqid 9 mode transport replay-window 32 flag esn aead 'rfc4106(gcm(aes))' 0x0011223344556677889900112233445566778899 128 && ip xfrm state flush"} {
		if out, err := exec.Command("ip", "netns", "exec", n.pre+"cl", "sh", "-c", c).CombinedOutput(); err != nil {
			t.Skipf("this kernel cannot do kernel-forward: %s", out)
		}
	}
	free := func(ns string) (port int) {
		n.in(ns, func() {
			l, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Error(err)
				return
			}
			port = l.Addr().(*net.TCPAddr).Port
			l.Close()
		})
		return port
	}
	n.in("sv", func() {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Error(err)
			return
		}
		t.Cleanup(func() { l.Close() })
		n.target = l.Addr().(*net.TCPAddr).Port
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() { // says who it sees, then echoes
					defer c.Close()
					fmt.Fprintln(c, c.RemoteAddr().(*net.TCPAddr).IP)
					io.Copy(c, c)
				}()
			}
		}()
	})
	n.port, n.limited, n.metrics = free("cl"), free("cl"), free("cl")
	n.listen = free("sv")
	metrics := free("sv")
	pair := "watp1:1|00112233-4455-6677-8899-aabbccddeeff|" + base64.StdEncoding.EncodeToString(make([]byte, 32)) + "|manage"
	common := "key: 000102030405060708090a0b0c0d0e0f\ncarrier: tcp\nconns: 2\npairing: " + pair + "\n"
	n.write("sv", common+fmt.Sprintf("mode: server\nlisten: 0.0.0.0:%d\nmetrics: 127.0.0.1:%d\nports:\n  - %d\n", n.listen, metrics, n.target))
	n.write("cl", common+fmt.Sprintf("mode: client\nkernel-forward: true\npeer: 10.79.0.2:%d\nmetrics: 127.0.0.1:%d\nports:\n  - %d:%d\n  - %d:%d\n",
		n.listen, n.metrics, n.port, n.target, n.limited, n.target)+fmt.Sprintf("limits:\n  - %d rate=50MB\n", n.limited))
	return n
}

func (n *kfNet) write(ns, cfg string) {
	n.t.Helper()
	d := filepath.Join(n.dir, ns)
	os.MkdirAll(d, 0o700)
	if err := os.WriteFile(filepath.Join(d, "t.yml"), []byte(cfg), 0o600); err != nil {
		n.t.Fatal(err)
	}
}

func (n *kfNet) edit(ns, old, new string) {
	n.t.Helper()
	b, _ := os.ReadFile(filepath.Join(n.dir, ns, "t.yml"))
	n.write(ns, strings.Replace(string(b), old, new, 1))
}

func (n *kfNet) start(ns string) {
	n.t.Helper()
	c := exec.Command("ip", "netns", "exec", n.pre+ns, os.Args[0], "-test.run=^TestKernFwdNode$", "-test.timeout=5m")
	c.Env = append(os.Environ(), "WAT_TEST_KF_NODE="+filepath.Join(n.dir, ns, "t.yml"), "GORACE=halt_on_error=1")
	log, err := os.OpenFile(filepath.Join(n.dir, ns, "log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err == nil {
		c.Stdout, c.Stderr = log, log
		err = c.Start()
	}
	if err != nil {
		n.t.Fatal(err)
	}
	n.nodes[ns] = c
}

func (n *kfNet) stop(ns string, sig os.Signal) {
	c := n.nodes[ns]
	delete(n.nodes, ns)
	c.Process.Signal(sig)
	c.Wait()
}

func (n *kfNet) state() (s kfStatus) {
	n.in("cl", func() {
		c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", n.metrics), time.Second)
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		fmt.Fprintf(c, "GET /stats HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
		b, _ := io.ReadAll(c)
		_, body, _ := strings.Cut(string(b), "\r\n\r\n")
		var out struct {
			K kfStatus `json:"kernel_forward"`
		}
		json.Unmarshal([]byte(body), &out)
		s = out.K
	})
	return s
}

func (n *kfNet) wait(what string, within time.Duration, ok func(kfStatus) bool) {
	n.t.Helper()
	var s kfStatus
	for end := time.Now().Add(within); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if s = n.state(); ok(s) {
			return
		}
	}
	for _, ns := range []string{"cl", "sv"} {
		b, _ := os.ReadFile(filepath.Join(n.dir, ns, "log"))
		n.t.Logf("%s log:\n%s", ns, b)
	}
	n.t.Fatalf("%s: not after %v; state %+v", what, within, s)
}

func kfIsOn(s kfStatus) bool { return s.State == "on" && len(s.Ports) == 1 }

// user opens a connection to a public port, checks who the service sees and returns it.
func (n *kfNet) user(port int) (c net.Conn, err error) {
	n.in("us", func() { c, err = net.DialTimeout("tcp4", fmt.Sprintf("10.79.0.1:%d", port), 3*time.Second) })
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(20 * time.Second))
	who := make([]byte, len("127.0.0.1\n"))
	if _, err := io.ReadFull(c, who); err != nil || string(who) != "127.0.0.1\n" {
		c.Close()
		return nil, fmt.Errorf("the service sees %q (%v)", who, err)
	}
	return c, nil
}

func (n *kfNet) echo(c net.Conn, size int) error {
	go c.Write(make([]byte, size))
	_, err := io.CopyN(io.Discard, bufio.NewReader(c), int64(size))
	return err
}

func (n *kfNet) transfer(port, size int) {
	n.t.Helper()
	c, err := n.user(port)
	if err == nil {
		err = n.echo(c, size)
		c.Close()
	}
	if err != nil {
		n.t.Fatal(err)
	}
}

// clean fails when an end still has something left behind after 20 s: a loaded machine needs more than the usual second.
func (n *kfNet) clean(ns string) {
	n.t.Helper()
	var left string
	for end := time.Now().Add(20 * time.Second); left != "0\n" && time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		left = n.sh(ns, "ip -o link | grep wtk; iptables-save | grep -E 'wtk|wattun'; ip xfrm state; ip xfrm policy | grep gre; cat /proc/sys/net/ipv4/conf/eth0/forwarding; true")
	}
	if left != "0\n" {
		n.t.Errorf("%s left behind:\n%s", ns, left)
	}
}

func TestKernelForward(t *testing.T) {
	const mb = 1 << 20
	run := func(name string, f func(t *testing.T, n *kfNet)) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f(t, newKFNet(t, name[:1]))
		})
	}
	run("path", func(t *testing.T, n *kfNet) {
		n.start("sv")
		n.start("cl")
		n.wait("start", 20*time.Second, kfIsOn)
		n.transfer(n.port, 4*mb)
		n.transfer(n.limited, mb) // a port with a limit stays on the normal tunnel
		n.wait("counting", 5*time.Second, func(s kfStatus) bool { return s.BytesUp > 4*mb && s.BytesUp < 5*mb && s.BytesDown > 4*mb })
		if s := n.state(); s.Tunnel[fmt.Sprint(n.limited)] == "" {
			t.Errorf("no reason for the port with a limit: %+v", s)
		}
		// the server has not become a router, and the device leads to the listed ports only
		if out := n.sh("us", "ip route add 10.79.0.2 via 10.79.0.1; ping -c1 -W1 10.79.0.2 >/dev/null && echo passed; ip route del 10.79.0.2; true"); out != "" {
			t.Errorf("a packet for another server was forwarded: %s", out)
		}
		// a limit set later ends the connections it could not slow down
		c, err := n.user(n.port)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		n.edit("cl", "limits:\n", fmt.Sprintf("limits:\n  - %d rate=50MB\n", n.port))
		n.wait("limit", 15*time.Second, func(s kfStatus) bool { return s.State == "on" && len(s.Ports) == 0 })
		if err := n.echo(c, 100); err == nil {
			t.Error("the connection goes on past the new limit")
		}
		n.transfer(n.port, mb)
		n.edit("cl", fmt.Sprintf("  - %d rate=50MB\n", n.port), "")
		n.wait("limit removed", 15*time.Second, kfIsOn)
		// the exit server's list rules
		n.edit("sv", fmt.Sprintf("  - %d\n", n.target), "  - 1\n")
		n.wait("port withdrawn", 20*time.Second, func(s kfStatus) bool { return len(s.Ports) == 0 && s.Tunnel[fmt.Sprint(n.port)] != "" })
		n.stop("cl", syscall.SIGTERM)
		n.clean("cl")
		n.stop("sv", syscall.SIGTERM)
		n.clean("sv")
	})
	run("blocked", func(t *testing.T, n *kfNet) {
		block := func(on bool) {
			op := "-I"
			if !on {
				op = "-D"
			}
			n.sh("sv", "iptables -t raw "+op+" PREROUTING -p esp -j DROP")
		}
		block(true)
		n.start("sv")
		n.start("cl")
		n.wait("ESP blocked", 25*time.Second, func(s kfStatus) bool { return s.State == "off" && strings.Contains(s.Reason, "ESP") })
		n.transfer(n.port, mb) // the normal tunnel serves meanwhile
		n.clean("cl")
		block(false)
		n.stop("cl", syscall.SIGTERM)
		n.start("cl")
		n.wait("start", 20*time.Second, kfIsOn)
		block(true)
		n.wait("path lost", 15*time.Second, func(s kfStatus) bool { return s.State == "starting" })
		n.transfer(n.port, mb)
		block(false)
		n.wait("path back", 25*time.Second, kfIsOn)
		n.transfer(n.port, mb)
	})
	run("tunnel down", func(t *testing.T, n *kfNet) {
		n.start("sv")
		n.start("cl")
		n.wait("start", 20*time.Second, kfIsOn)
		c, err := n.user(n.port)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Minute))
		drop := fmt.Sprintf(" PREROUTING -p tcp --dport %d -j DROP", n.listen)
		n.sh("sv", "iptables -t raw -I"+drop)
		n.edit("cl", fmt.Sprintf("  - %d rate=50MB\n", n.limited), "") // makes the entry server ask, and no answer comes
		n.wait("no answer", 50*time.Second, func(s kfStatus) bool {
			if err := n.echo(c, 1000); err != nil || !kfIsOn(s) {
				t.Fatalf("without the normal tunnel: %v, %+v", err, s)
			}
			return s.Tunnel[fmt.Sprint(n.limited)] == kfNoAnswer
		})
		n.sh("sv", "iptables -t raw -D"+drop)
		n.wait("the second port", 40*time.Second, func(s kfStatus) bool { return s.State == "on" && len(s.Ports) == 2 })
		if err := n.echo(c, 1000); err != nil {
			t.Error(err)
		}
	})
	run("crash", func(t *testing.T, n *kfNet) {
		n.start("sv")
		n.start("cl")
		n.wait("start", 20*time.Second, kfIsOn)
		n.stop("cl", syscall.SIGKILL)
		n.stop("sv", syscall.SIGKILL)
		n.start("sv")
		n.start("cl")
		n.wait("after a crash of both ends", 20*time.Second, kfIsOn)
		n.transfer(n.port, mb)
		n.stop("cl", syscall.SIGKILL) // and a run without the option cleans up
		n.edit("cl", "kernel-forward: true\n", "")
		n.start("cl")
		n.clean("cl")
		n.transfer(n.port, mb)
	})
	run("flush", func(t *testing.T, n *kfNet) {
		n.start("sv")
		n.start("cl")
		n.wait("start", 20*time.Second, kfIsOn)
		// without its encryption policy the device must send nothing
		n.sh("sv", "iptables -t raw -I PREROUTING -p gre -m policy --dir in --pol none -m comment --comment clear")
		n.transfer(n.port, mb)
		n.sh("cl", "ip xfrm policy flush")
		if c, err := n.user(n.port); err == nil {
			c.Close()
			t.Error("a connection got through without encryption")
		}
		if out := n.sh("sv", "iptables -t raw -v -S PREROUTING | grep clear"); !strings.Contains(out, "-c 0 0") {
			t.Errorf("unencrypted packets: %s", out)
		}
		n.wait("path lost", 15*time.Second, func(s kfStatus) bool { return s.State == "starting" })
		n.transfer(n.port, mb)
	})
}
