//go:build linux

package wat

import (
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// setCongestion must report the socket's algorithm, and an unknown one must leave the socket working on the default.
func TestSetCongestion(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			defer c.Close()
			c.Read(make([]byte, 1))
		}
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tc := c.(*net.TCPConn)
	def := setCongestion(tc, "")
	if def == "" {
		t.Fatal("could not read TCP_CONGESTION")
	}
	if got := setCongestion(tc, "no-such-cc"); got != def {
		t.Fatalf("unknown algorithm: got %q, want the default %q", got, def)
	}
	got := setCongestion(tc, "bbr")
	t.Logf("default %q, after asking for bbr: %q", def, got)
	if got != "bbr" && got != def {
		t.Fatalf("bbr: got %q", got)
	}
	if _, err := c.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
}

// Every TCP pool carrier gives its sockets the congestion control of its own tunnel, on the dialing and on the listening
// end. Two values in one process prove that nothing is shared (until 5.0.0 the last tunnel started decided for all).
func TestPoolTCPCCPerTunnel(t *testing.T) {
	const a, b = "cubic", "reno"
	if avail, _ := os.ReadFile("/proc/sys/net/ipv4/tcp_available_congestion_control"); !strings.Contains(string(avail), a) || !strings.Contains(string(avail), b) {
		t.Skipf("kernel offers only %s", avail)
	}
	type pool = interface{ Close() error }
	type mk func(srv, cli *TCPCC) (ps *TCPPoolServer, dial func(peer string) (pool, error), err error)
	over := func(ns func(string, HTTPServerOptions) (*TCPPoolServer, error), nc func(string, int, HTTPClientOptions) (*TCPPoolClient, error), secure bool, fp string) mk {
		return func(srv, cli *TCPCC) (*TCPPoolServer, func(string) (pool, error), error) {
			ps, err := ns("127.0.0.1:0", HTTPServerOptions{Secure: secure, CC: srv})
			return ps, func(peer string) (pool, error) {
				return nc(peer, 1, HTTPClientOptions{Secure: secure, TLS: TLSClientOptions{Fingerprint: fp, CC: cli}})
			}, err
		}
	}
	for name, m := range map[string]mk{
		"tcp": func(srv, cli *TCPCC) (*TCPPoolServer, func(string) (pool, error), error) {
			ps, err := NewTCPPoolServer("127.0.0.1:0", srv)
			return ps, func(peer string) (pool, error) {
				return NewTCPPoolClientOptions(peer, 1, TCPClientOptions{CC: cli})
			}, err
		},
		"tls": func(srv, cli *TCPCC) (*TCPPoolServer, func(string) (pool, error), error) {
			ps, err := NewTLSPoolServer("127.0.0.1:0", "", "", srv)
			return ps, func(peer string) (pool, error) {
				return NewTLSPoolClient(peer, 1, TLSClientOptions{CC: cli})
			}, err
		},
		"ws":          over(NewWSPoolServer, NewWSPoolClient, false, ""),
		"wss":         over(NewWSPoolServer, NewWSPoolClient, true, ""),
		"wss chrome":  over(NewWSPoolServer, NewWSPoolClient, true, "chrome"),
		"h2c":         over(NewH2PoolServer, NewH2PoolClient, false, ""),
		"h2":          over(NewH2PoolServer, NewH2PoolClient, true, ""),
		"h2 chrome":   over(NewH2PoolServer, NewH2PoolClient, true, "chrome"),
		"grpc":        over(NewGRPCPoolServer, NewGRPCPoolClient, true, ""),
		"grpc no tls": over(NewGRPCPoolServer, NewGRPCPoolClient, false, ""),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv, cli := NewTCPCC(a), NewTCPCC(b)
			ps, dial, err := m(srv, cli)
			if err != nil {
				t.Fatal(err)
			}
			defer ps.Close()
			pc, err := dial(ps.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			for end := time.Now().Add(10 * time.Second); (srv.InUse() == "" || cli.InUse() == "") && time.Now().Before(end); {
				time.Sleep(10 * time.Millisecond)
			}
			if srv.InUse() != a || cli.InUse() != b {
				t.Errorf("listening end %q and dialing end %q, want %q and %q", srv.InUse(), cli.InUse(), a, b)
			}
		})
	}
	// "" and system keep what the kernel gives a new socket.
	for _, v := range []string{"", "system"} {
		if c := NewTCPCC(v); c.name != "" {
			t.Errorf("tcp-cc %q sets %q", v, c.name)
		}
	}
}
