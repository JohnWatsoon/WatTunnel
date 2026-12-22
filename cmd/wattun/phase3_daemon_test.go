package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/JohnWatsoon/WatTunnel/internal/daemonctl"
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
