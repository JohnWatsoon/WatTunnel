//go:build linux

package wat

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestKernTunPeer is the server process of TestKernTun: it answers every packet with the client address it sees.
func TestKernTunPeer(t *testing.T) {
	mode := os.Getenv("WAT_TEST_KERNTUN")
	if mode == "" {
		t.Skip("helper of TestKernTun")
	}
	var allow []netip.Prefix
	if a := os.Getenv("WAT_TEST_ALLOW"); a != "" {
		allow = []netip.Prefix{netip.MustParsePrefix(a)}
	}
	s, err := NewKernTunServer(mode == "gre", "", []byte("k"), allow, nil)
	if err != nil {
		t.Fatal(err)
	}
	other, err := net.Listen("tcp4", ":0") // a service of the host that the device must not reach
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("READY %d\n", other.Addr().(*net.TCPAddr).Port)
	go func() {
		for {
			p, lane, src, err := s.Recv()
			if err != nil {
				return
			}
			s.SendTo([]byte(addrIP(src)+" "+string(p)), lane, src)
		}
	}()
	os.Stdin.Read(make([]byte, 1)) // until the test closes the pipe
	s.Close()
}

func TestKernTun(t *testing.T) {
	for _, mode := range []string{"gre", "ipip"} {
		t.Run(mode, func(t *testing.T) { testKernTun(t, mode) })
	}
}

func testKernTun(t *testing.T, mode string) {
	run := testNetns(t)
	var port int
	for _, b := range []string{"ip", "iptables"} {
		if _, err := exec.LookPath(b); err != nil {
			t.Skip(b + " is not installed")
		}
	}
	run(func() {
		out, err := exec.Command("ip", "link", "add", "wtprobe", "type", mode, "local", "10.1.1.1", "remote", "10.1.1.2").CombinedOutput()
		if err != nil {
			t.Logf("%s", out)
			port = -1
			return
		}
		exec.Command("ip", "link", "del", "wtprobe").Run()
	})
	if port < 0 {
		t.Skip("this kernel has no " + mode + " devices")
	}
	serve := func(allow string) (stop func(kill bool)) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestKernTunPeer$")
		cmd.Env = append(os.Environ(), "WAT_TEST_KERNTUN="+mode, "WAT_TEST_ALLOW="+allow)
		cmd.Stderr = os.Stderr
		in, _ := cmd.StdinPipe()
		out, _ := cmd.StdoutPipe()
		var err error
		run(func() { err = cmd.Start() })
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fmt.Fscanf(out, "READY %d\n", &port); err != nil {
			t.Fatalf("server process: %v", err)
		}
		return func(kill bool) {
			if kill {
				cmd.Process.Kill()
			}
			in.Close()
			cmd.Wait()
		}
	}
	left := func() string {
		a, _ := exec.Command("ip", "-o", "link").Output()
		b, _ := exec.Command("iptables", "-S").Output()
		var hits []string
		for _, l := range strings.Split(string(a)+string(b), "\n") {
			if strings.Contains(l, "wt"+mode[:1]+"c") || strings.Contains(l, "wt"+mode[:1]+"s") {
				hits = append(hits, l)
			}
		}
		return strings.Join(hits, "\n")
	}

	stop := serve("10.99.0.0/16") // the client is not on the list
	c, err := NewKernTunClient(mode == "gre", "10.78.0.2", "", []byte("k"), 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	got := make(chan string, 64)
	read := func(c *TCPPoolClient) {
		for {
			p, _, src, err := c.Recv()
			if err != nil {
				return
			}
			got <- addrIP(src) + " " + string(p)
		}
	}
	go read(c)
	echo := func(within time.Duration) error {
		begin, want := time.Now(), fmt.Sprintf("10.78.0.2 10.78.0.1 %d", time.Now().UnixNano())
		for time.Since(begin) < within {
			c.Send([]byte(want[len("10.78.0.2 10.78.0.1 "):]), 0)
			select {
			case s := <-got:
				if s == want {
					t.Logf("answer after %v", time.Since(begin).Round(time.Millisecond))
					return nil
				}
			case <-time.After(50 * time.Millisecond):
			}
		}
		return fmt.Errorf("no echo within %v", within)
	}
	if echo(time.Second) == nil {
		t.Fatal("a client outside allow-clients got through")
	}
	stop(false)

	stop = serve("10.78.0.0/24")
	if err := echo(12 * time.Second); err != nil {
		t.Fatal(err)
	}
	k := kernTunAddrs(kernTunHash(mode, []byte("k")))
	if conn, err := net.DialTimeout("tcp4", fmt.Sprintf("%s:%d", k[1], port), 500*time.Millisecond); err == nil {
		conn.Close()
		t.Error("the device leads to another service of the server")
	}
	big := bytes.Repeat([]byte("x"), 4000)
	for n, deadline := 0, time.After(10*time.Second); n < 500; {
		c.Send(big, 0) // dropped when the pool's queue is full
		select {
		case s := <-got:
			if len(s) > 4000 {
				n++
			}
		case <-time.After(time.Millisecond):
		case <-deadline:
			t.Fatalf("%d of 500 large packets came back", n)
		}
	}

	stop(true) // a crash leaves the device and its rules behind
	stop = serve("")
	if err := echo(15 * time.Second); err != nil {
		t.Fatal("after a server crash: ", err)
	}
	// a second client with the same key (a carrier test) shares the device, and keeps it when the first one ends
	first := c
	if c, err = NewKernTunClient(mode == "gre", "10.78.0.2", "", []byte("k"), 1, nil); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	go read(c)
	if err := echo(3 * time.Second); err != nil {
		t.Fatal("second client: ", err)
	}
	first.Close()
	if err := echo(15 * time.Second); err != nil {
		t.Fatal("second client alone: ", err)
	}
	stop(false)
	c.Close()
	if l := left(); l != "" {
		t.Error("client left behind:\n", l)
	}
	run(func() {
		if l := left(); l != "" {
			t.Error("server left behind:\n", l)
		}
	})
}
