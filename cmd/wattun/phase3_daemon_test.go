package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JohnWatsoon/WatTunnel/internal/daemonctl"
	"github.com/JohnWatsoon/WatTunnel/wat"
)

// TestSupervisorPerTunnelConfigIsolation verifies two tunnels with conflicting flags (-loss-ceiling, -governor,
// -batch, -dns-relay-upstream, -tcp-cc) start and run concurrently inside one Supervisor with no data races.
func TestSupervisorPerTunnelConfigIsolation(t *testing.T) {
	confDir := t.TempDir()
	runDir := t.TempDir()
	t.Setenv("WAT_RUN", runDir)

	m1, u1 := freeTCPPort(t), freeUDPPort(t)
	m2, u2 := freeTCPPort(t), freeUDPPort(t)

	cfg1 := fmt.Sprintf("mode: server\nkey: iso-key-one\ncarrier: udp\nlisten: 127.0.0.1:%d\nmetrics: 127.0.0.1:%d\npairing: false\nloss-ceiling: true\ngovernor: true\nbatch: on\ndns-relay-upstream: 1.1.1.1:53\ntcp-cc: bbr\nports:\n  - 20101\n", u1, m1)
	cfg2 := fmt.Sprintf("mode: server\nkey: iso-key-two\ncarrier: udp\nlisten: 127.0.0.1:%d\nmetrics: 127.0.0.1:%d\npairing: false\nloss-ceiling: false\ngovernor: false\nbatch: off\ndns-relay-upstream: 8.8.8.8:53\ntcp-cc: system\nports:\n  - 20102\n", u2, m2)
	if err := os.WriteFile(filepath.Join(confDir, "iso1.yml"), []byte(cfg1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "iso2.yml"), []byte(cfg2), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := daemonctl.SaveEnabled(confDir, []string{"iso1", "iso2"}); err != nil {
		t.Fatal(err)
	}

	sup := newSupervisor(confDir, runDir, "")
	activeSup.Store(sup)
	defer func() {
		sup.Close()
		activeSup.Store(nil)
	}()
	if err := sup.StartAllEnabled(); err != nil {
		t.Fatal(err)
	}
	waitDaemon(t, 5*time.Second, "iso1 and iso2 active", func() bool {
		m := sup.Tunnels()
		return m["iso1"].State == "active" && m["iso2"].State == "active"
	})
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return p
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	return p
}

func waitDaemon(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestSupervisorMultiTunnelIsolation(t *testing.T) {
	confDir := t.TempDir()
	runDir := t.TempDir()
	t.Setenv("WAT_RUN", runDir)

	m1, u1 := freeTCPPort(t), freeUDPPort(t)
	m2, u2 := freeTCPPort(t), freeUDPPort(t)

	cfg1 := fmt.Sprintf("mode: server\nkey: phase3-test-key-one\ncarrier: udp\nlisten: 127.0.0.1:%d\nmetrics: 127.0.0.1:%d\npairing: false\nports:\n  - 20001\n", u1, m1)
	cfg2 := fmt.Sprintf("mode: server\nkey: phase3-test-key-two\ncarrier: udp\nlisten: 127.0.0.1:%d\nmetrics: 127.0.0.1:%d\npairing: false\nports:\n  - 20002\n", u2, m2)
	if err := os.WriteFile(filepath.Join(confDir, "t1.yml"), []byte(cfg1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "t2.yml"), []byte(cfg2), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := daemonctl.SaveEnabled(confDir, []string{"t1", "t2"}); err != nil {
		t.Fatal(err)
	}

	sup := newSupervisor(confDir, runDir, "")
	activeSup.Store(sup)
	defer func() {
		sup.Close()
		activeSup.Store(nil)
	}()

	ts := httptest.NewServer(daemonctl.NewHandler(sup))
	defer ts.Close()
	cl := daemonctl.NewClientWithHTTP(ts.URL, ts.Client())

	if err := sup.StartAllEnabled(); err != nil {
		t.Fatal(err)
	}

	httpCl := &http.Client{Timeout: time.Second}
	checkStats := func(port int) bool {
		resp, err := httpCl.Get(fmt.Sprintf("http://127.0.0.1:%d/stats", port))
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}

	waitDaemon(t, 5*time.Second, "t1 and t2 active + /stats", func() bool {
		m, err := cl.Tunnels()
		if err != nil {
			return false
		}
		return m["t1"].State == "active" && m["t2"].State == "active" && checkStats(m1) && checkStats(m2)
	})

	// Stop t1; t2 must remain active and healthy.
	if err := cl.Stop("t1"); err != nil {
		t.Fatal(err)
	}
	waitDaemon(t, 3*time.Second, "t1 inactive", func() bool {
		m, err := cl.Tunnels()
		return err == nil && m["t1"].State == "inactive" && m["t2"].State == "active"
	})
	if !checkStats(m2) {
		t.Fatal("t2 /stats failed while t1 was stopped")
	}
	if checkStats(m1) {
		t.Fatal("t1 /stats still answering after Stop")
	}

	// Restart t1 and verify both recover.
	if err := cl.Restart("t1"); err != nil {
		t.Fatal(err)
	}
	waitDaemon(t, 5*time.Second, "t1 restarted active + /stats", func() bool {
		m, err := cl.Tunnels()
		return err == nil && m["t1"].State == "active" && m["t2"].State == "active" && checkStats(m1) && checkStats(m2)
	})

	// Verify Disable/Enable persistence in .daemon-enabled.
	if err := cl.Disable("t1", false); err != nil {
		t.Fatal(err)
	}
	en, err := daemonctl.LoadEnabled(confDir)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(en, []string{"t2"}) {
		t.Fatalf("expected [t2] enabled after disable t1, got %v", en)
	}
	if err := cl.Enable("t1", false); err != nil {
		t.Fatal(err)
	}
	en, err = daemonctl.LoadEnabled(confDir)
	if err != nil || !reflect.DeepEqual(en, []string{"t1", "t2"}) {
		t.Fatalf("expected [t1 t2] enabled after enable t1, got %v err=%v", en, err)
	}

	// Verify per-tunnel log ring works.
	lines, err := cl.Logs("t1", 20)
	if err != nil || len(lines) == 0 {
		t.Fatalf("expected non-empty logs for t1, got len=%d err=%v", len(lines), err)
	}

	// Close supervisor and confirm listeners are freed cleanly.
	sup.Close()
	if checkStats(m1) || checkStats(m2) {
		t.Fatal("expected metrics ports closed after Supervisor.Close()")
	}
	ln1, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", m1))
	if err != nil {
		t.Fatalf("port %d not released: %v", m1, err)
	}
	_ = ln1.Close()
	ln2, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", m2))
	if err != nil {
		t.Fatalf("port %d not released: %v", m2, err)
	}
	_ = ln2.Close()
}

// A start after a stop that timed out must wait for the old instance instead of running beside it.
func TestSupervisorStartWaitsForOldInstance(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.yml"), []byte("mode: nonsense\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := make(chan struct{})
	s := &Supervisor{confDir: dir, tunnels: map[string]*managedTunnel{"a": {name: "a", state: "stopping", logs: &logRing{}, done: old}}}
	if err := s.Start("a"); err != nil {
		t.Fatal(err)
	}
	restarts := func() int {
		s.mu.Lock()
		defer s.mu.Unlock()
		return int(s.tunnels["a"].restarts)
	}
	time.Sleep(200 * time.Millisecond)
	if n := restarts(); n != 0 {
		t.Fatalf("ran %d times beside the old instance", n)
	}
	close(old)
	for end := time.Now().Add(5 * time.Second); restarts() == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("never started after the old instance ended")
		}
	}
	if err := s.Stop("a"); err != nil {
		t.Fatal(err)
	}
}

// Remote edits in daemon mode. The tunnel's own metrics port, open in this very process, is not a collision (4.7.0
// refused every edit of a running tunnel with "port_busy"). An edit that stops the tunnel from starting is taken back:
// "starting" must not pass for "it came up", the engine reads the bad value only after that.
func TestScepterEditInDaemonMode(t *testing.T) {
	confDir, runDir := t.TempDir(), t.TempDir()
	t.Setenv("WAT_RUN", runDir)
	old := scepterVerify
	scepterVerify = time.Second
	defer func() { scepterVerify = old }()
	f := filepath.Join(confDir, "t1.yml")
	cfg := fmt.Sprintf("mode: server\nkey: rollback-test-key\ncarrier: udp\nlisten: 127.0.0.1:%d\nmetrics: 127.0.0.1:%d\npairing: false\nports:\n  - 20001\n", freeUDPPort(t), freeTCPPort(t))
	if err := os.WriteFile(f, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	sup := newSupervisor(confDir, runDir, "")
	activeSup.Store(sup)
	defer func() {
		sup.Close()
		activeSup.Store(nil)
	}()
	if err := sup.Start("t1"); err != nil {
		t.Fatal(err)
	}
	active := func() bool { return sup.Tunnels()["t1"].State == "active" }
	waitDaemon(t, 5*time.Second, "t1 active", active)

	o := newFileScepterOps(confDir, "self", nil, t.Logf)
	if p, code := o.Edit("t1", wat.ScepterPatch{Ports: "20001,20002"}); code != wat.CodeOK {
		t.Fatalf("a new port was refused: %d %v", code, p)
	}
	good, _ := os.ReadFile(f)
	p, code := o.Edit("t1", wat.ScepterPatch{Set: map[string]string{"max-sessions": "0"}})
	if code == wat.CodeOK || p["rolled_back"] != true {
		t.Errorf("answer %d %v, want a failure that was rolled back", code, p)
	}
	if b, _ := os.ReadFile(f); string(b) != string(good) {
		t.Errorf("the old config is not back:\n%s", b)
	}
	waitDaemon(t, 5*time.Second, "t1 active on the old config", active)
}

// sessions set, conns left to the engine: all sessions together stay under the server's limit per address (128).
// 4.7.0 opened its normal number per session, 512 for 16 sessions on a 4-CPU host.
func TestAutoConnsSharedBySessions(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var open atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			open.Add(1)
			go func() {
				_, _ = io.Copy(io.Discard, c)
				open.Add(-1)
				c.Close()
			}()
		}
	}()
	f := filepath.Join(t.TempDir(), "c.yml")
	cfg := fmt.Sprintf("mode: client\nkey: conns-test-key\ncarrier: tcp\npeer: %s\nmetrics: 127.0.0.1:%d\npairing: false\nsessions: 16\nports:\n  - %d:20001\n", ln.Addr(), freeTCPPort(t), freeTCPPort(t))
	if err := os.WriteFile(f, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- runTunnel(ctx, []string{"-config", f}, tunnelRunOpts{daemonMode: true, logf: func(string, ...any) {}})
	}()
	want := int64(16 * wat.HostProfile().ConnsFor(16))
	waitDaemon(t, 10*time.Second, "the pools", func() bool { return open.Load() >= want })
	time.Sleep(500 * time.Millisecond) // anything over the limit shows up right behind
	if n := open.Load(); n != want {
		t.Errorf("16 sessions opened %d connections, want %d", n, want)
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("client: %v", err)
	}
}

// daemonTun is one tunnel of a daemon process: a test starts several and looks at what each of them says about itself.
type daemonTun struct {
	metrics string
	mu      sync.Mutex
	log     strings.Builder
}

func startDaemonTun(t *testing.T, cfg string) *daemonTun {
	t.Helper()
	u := &daemonTun{metrics: fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t))}
	f := filepath.Join(t.TempDir(), "t.yml")
	cfg = "key: daemon-test-key\npairing: false\nmetrics: " + u.metrics + "\n" + cfg
	if err := os.WriteFile(f, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- runTunnel(ctx, []string{"-config", f}, tunnelRunOpts{daemonMode: true, logf: func(f string, a ...any) {
			u.mu.Lock()
			defer u.mu.Unlock()
			fmt.Fprintf(&u.log, f+"\n", a...)
		}})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("tunnel: %v", err)
		}
	})
	return u
}

func (u *daemonTun) logged(s string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return strings.Contains(u.log.String(), s)
}

type daemonTunStats struct {
	OK       bool               `json:"-"`
	Conns    []wat.PoolConnInfo `json:"pool_conns"`
	Deaths   int                `json:"pool_conn_deaths"`
	CC       string             `json:"tcp_cc"`
	Flows    int                `json:"dgram_flows"`
	Rejected int                `json:"dgram_rejected"`
	Filter   wat.FilterProfile  `json:"filter_profile"`
}

func (u *daemonTun) stats() (st daemonTunStats) {
	r, err := http.Get("http://" + u.metrics + "/stats")
	if err != nil {
		return
	}
	defer r.Body.Close()
	st.OK = json.NewDecoder(r.Body).Decode(&st) == nil
	return
}

// mutePeer takes connections and never answers. cut closes the ones it has.
func mutePeer(t *testing.T) (addr string, cut func()) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	return ln.Addr().String(), func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
	}
}

// The pool numbers in /stats belong to one tunnel. Until 5.0.0 they counted the whole process, so in daemon mode every
// tunnel showed the connections and the deaths of all of them. The tunnel started last also set tcp-cc for all.
func TestPoolStatsPerTunnel(t *testing.T) {
	start := func(sessions, conns int, cc string) (*daemonTun, func()) {
		peer, cut := mutePeer(t)
		return startDaemonTun(t, fmt.Sprintf("mode: client\ncarrier: tcp\npeer: %s\nsessions: %d\nconns: %d\ntcp-cc: %s\nports:\n  - %d:20001\n",
			peer, sessions, conns, cc, freeTCPPort(t))), cut
	}
	a, cutA := start(2, 2, "cubic") // its second session has a pool of its own, which counts too
	b, cutB := start(1, 3, "reno")
	waitDaemon(t, 10*time.Second, "both pools", func() bool { return len(a.stats().Conns) >= 4 && len(b.stats().Conns) >= 3 })
	cutB()
	waitDaemon(t, 10*time.Second, "b's deaths and new connections", func() bool { st := b.stats(); return st.Deaths >= 3 && len(st.Conns) >= 3 })
	if st := a.stats(); len(st.Conns) != 4 || st.Deaths != 0 {
		t.Errorf("a: %d connections and %d deaths, want 4 and 0", len(st.Conns), st.Deaths)
	}
	if st := b.stats(); len(st.Conns) != 3 || st.Deaths != 3 {
		t.Errorf("b: %d connections and %d deaths, want 3 and 3", len(st.Conns), st.Deaths)
	}
	if runtime.GOOS != "linux" { // no tcp-cc elsewhere
		return
	}
	cutA() // b's sockets are the newest here; now a gets new ones
	waitDaemon(t, 10*time.Second, "a's new connections", func() bool { st := a.stats(); return st.Deaths >= 4 && len(st.Conns) >= 4 })
	if ca, cb := a.stats().CC, b.stats().CC; ca != "cubic" || cb != "reno" {
		t.Errorf("tcp-cc in use: a %q and b %q, want cubic and reno", ca, cb)
	}
}

// Two tunnels and a third idle one in one process: the udp counters in /stats, the debug lines and every other log line
// belong to the tunnel they happened in. Until 5.0.0 the counters were sums over the process, `debug: true` did nothing
// in the daemon, and many lines were missing from the tunnel's own log.
func TestUDPStatsAndLogPerTunnel(t *testing.T) {
	wire, okPort, badPort := freeUDPPort(t), echoUDP(t), echoUDP(t)
	l1, l2 := freeUDPPort(t), freeUDPPort(t)
	srv := startDaemonTun(t, fmt.Sprintf("mode: server\ncarrier: udp\nlisten: 127.0.0.1:%d\ndebug: true\nports:\n  - %d/udp\n", wire, okPort))
	cli := startDaemonTun(t, fmt.Sprintf("mode: client\ncarrier: udp\npeer: 127.0.0.1:%d\nbind: 127.0.0.1\nports:\n  - %d:%d/udp\n  - %d:%d/udp\n", wire, l1, okPort, l2, badPort))
	idle := startDaemonTun(t, fmt.Sprintf("mode: server\ncarrier: udp\nlisten: 127.0.0.1:%d\nports:\n  - %d/udp\n", freeUDPPort(t), okPort))

	dial := func(port int) net.Conn {
		c, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	good, bad := dial(l1), dial(l2)
	waitDaemon(t, 10*time.Second, "one flow answered and one refused", func() bool {
		good.Write([]byte("hi"))
		bad.Write([]byte("hi"))
		good.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		n, _ := good.Read(make([]byte, 16))
		return n == 2 && srv.stats().Rejected > 0 && idle.stats().OK
	})
	if st := cli.stats(); st.Flows != 2 || st.Rejected != 0 {
		t.Errorf("client: %d flows, %d refused, want its own 2 flows and nothing refused", st.Flows, st.Rejected)
	}
	if st := srv.stats(); st.Flows != 1 {
		t.Errorf("server: %d flows, want its own one", st.Flows)
	}
	if st := idle.stats(); st.Flows != 0 || st.Rejected != 0 {
		t.Errorf("idle tunnel shows the others' udp: %d flows, %d refused", st.Flows, st.Rejected)
	}
	if !srv.logged("server udp flow") || cli.logged("udp flow") {
		t.Errorf("debug lines: server %v, client %v, want them only where debug is on", srv.logged("server udp flow"), cli.logged("udp flow"))
	}
	refused := fmt.Sprintf("udp port %d is not allowed", badPort)
	if !srv.logged(refused) || idle.logged(refused) || !cli.logged("forwarding udp") {
		t.Errorf("log lines did not reach the log of their own tunnel")
	}
}

// fake-mode auto's verdict is the probe's of this tunnel, not of whichever tunnel probed last.
func TestFilterProfilePerTunnel(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the probe needs TCP_INFO")
	}
	start := func(extra string) *daemonTun {
		peer, _ := mutePeer(t)
		return startDaemonTun(t, fmt.Sprintf("mode: client\ncarrier: tcp\npeer: %s\n%sports:\n  - %d:20001\n", peer, extra, freeTCPPort(t)))
	}
	plain, probed := start(""), start("fake-sni: www.example.com\nfake-mode: auto\n")
	waitDaemon(t, 15*time.Second, "both tunnels", func() bool { return plain.stats().OK && probed.stats().OK })
	if fp := probed.stats().Filter; fp.Mode != "none" || !fp.Probed {
		t.Errorf("probed tunnel: %+v, want none on an open path", fp)
	}
	if fp := plain.stats().Filter; fp != (wat.FilterProfile{}) {
		t.Errorf("tunnel without fake-sni shows %+v", fp)
	}
	if !probed.logged("fake-mode auto: verdict none") {
		t.Error("the verdict is missing from the tunnel's log")
	}
}
