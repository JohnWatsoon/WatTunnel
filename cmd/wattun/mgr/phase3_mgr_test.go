package mgr

import (
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/JohnWatsoon/WatTunnel/internal/daemonctl"
)

type mockDaemonAPI struct {
	mu       sync.Mutex
	tunnels  map[string]daemonctl.TunnelStatus
	calls    []string
	reloads  int
	listHits int
}

func (m *mockDaemonAPI) Health() daemonctl.HealthInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	run := 0
	for _, s := range m.tunnels {
		if s.State == "active" {
			run++
		}
	}
	return daemonctl.HealthInfo{Version: "5.0.0-phase3", PID: 1234, UptimeSec: 120, Tunnels: len(m.tunnels), Running: run}
}

func (m *mockDaemonAPI) Tunnels() map[string]daemonctl.TunnelStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.listHits++
	out := make(map[string]daemonctl.TunnelStatus, len(m.tunnels))
	for k, v := range m.tunnels {
		out[k] = v
	}
	return out
}

func (m *mockDaemonAPI) Start(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, "start:"+name)
	st := m.tunnels[name]
	st.Name, st.State = name, "active"
	m.tunnels[name] = st
	return nil
}

func (m *mockDaemonAPI) Stop(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, "stop:"+name)
	st := m.tunnels[name]
	st.Name, st.State = name, "inactive"
	m.tunnels[name] = st
	return nil
}

func (m *mockDaemonAPI) Restart(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, "restart:"+name)
	st := m.tunnels[name]
	st.Name, st.State = name, "active"
	st.Restarts++
	m.tunnels[name] = st
	return nil
}

func (m *mockDaemonAPI) Enable(name string, now bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, fmt.Sprintf("enable:%s:%t", name, now))
	st := m.tunnels[name]
	st.Name, st.Enabled = name, true
	if now {
		st.State = "active"
	}
	m.tunnels[name] = st
	return nil
}

func (m *mockDaemonAPI) Disable(name string, now bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, fmt.Sprintf("disable:%s:%t", name, now))
	st := m.tunnels[name]
	st.Name, st.Enabled = name, false
	if now {
		st.State = "inactive"
	}
	m.tunnels[name] = st
	return nil
}

func (m *mockDaemonAPI) Reload() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reloads++
	return nil
}

func (m *mockDaemonAPI) Logs(name string, n int) ([]string, error) {
	return []string{"ok " + name}, nil
}

func TestPhase3PathsNoBashManager(t *testing.T) {
	old := P
	t.Cleanup(func() { P = old }) // later tests must not find the real paths
	t.Setenv("WAT_PREFIX", "wattun")
	t.Setenv("WAT_BIN", "/usr/local/bin/wattun")
	t.Setenv("WAT_ENGINE_BIN", "")
	if err := InitPaths(); err != nil {
		t.Fatal(err)
	}
	if P.Mgr != P.Bin {
		t.Fatalf("P.Mgr = %q, want %q (native Go binary, no bash manager)", P.Mgr, P.Bin)
	}
	if P.EngineBin != P.Bin {
		t.Fatalf("unexpected EngineBin: %q, want %q", P.EngineBin, P.Bin)
	}
	if P.DaemonUnit != "wattund.service" {
		t.Fatalf("unexpected DaemonUnit: %q", P.DaemonUnit)
	}
}

func TestTunnelNameFromUnit(t *testing.T) {
	oldP := P
	defer func() { P = oldP }()
	P.Prefix = "wattun"
	cases := []struct {
		unit string
		name string
		ok   bool
	}{
		{"wattun@ir-1", "ir-1", true},
		{"wattun@ir-1.service", "ir-1", true},
		{"wattun@*", "", false},
		{"wattun@", "", false},
		{"wattun-heal.timer", "", false},
		{"wattund.service", "", false},
		{"other@ir-1", "", false},
	}
	for _, tc := range cases {
		n, ok := tunnelNameFromUnit(tc.unit)
		if n != tc.name || ok != tc.ok {
			t.Errorf("tunnelNameFromUnit(%q) = (%q, %v), want (%q, %v)", tc.unit, n, ok, tc.name, tc.ok)
		}
	}
}

func TestDaemonRoutingAndBatchedHeal(t *testing.T) {
	oldP := P
	oldFn := daemonClientFn
	oldSysd := sysdRun
	defer func() {
		P = oldP
		daemonClientFn = oldFn
		sysdRun = oldSysd
	}()

	conf := t.TempDir()
	run := t.TempDir()
	P = Paths{
		Prefix:     "wattun",
		Conf:       conf,
		Run:        run,
		Bin:        "/usr/local/bin/wattun",
		EngineBin:  "/usr/local/bin/wattund",
		Mgr:        "/usr/local/bin/wattun",
		DaemonSock: filepath.Join(run, "daemon.sock"),
		DaemonUnit: "wattund.service",
	}

	mock := &mockDaemonAPI{
		tunnels: map[string]daemonctl.TunnelStatus{
			"ir-1": {Name: "ir-1", State: "active", Enabled: true, Uptime: "1h 5m", UptimeSec: 3900, Restarts: 2},
			"ir-2": {Name: "ir-2", State: "inactive", Enabled: true, UptimeSec: 0},
			"ir-3": {Name: "ir-3", State: "starting", Enabled: true, UptimeSec: 0},
			"ir-4": {Name: "ir-4", State: "failed", Enabled: true, UptimeSec: 0},
		},
	}
	ts := httptest.NewServer(daemonctl.NewHandler(mock))
	defer ts.Close()
	daemonClientFn = func() *daemonctl.Client {
		return daemonctl.NewClientWithHTTP(ts.URL, ts.Client())
	}

	var sysdCalls []string
	sysdRun = func(args ...string) error {
		sysdCalls = append(sysdCalls, fmt.Sprint(args))
		return fmt.Errorf("should not call systemctl for tunnel units")
	}

	if !IsActive(Unit("ir-1")) || IsActive(Unit("ir-2")) || !IsActive(Unit("ir-3")) || IsActive(Unit("ir-4")) {
		t.Fatal("IsActive did not reflect daemon state: active and starting are up, inactive and failed are not")
	}
	if !IsEnabled(Unit("ir-1")) {
		t.Fatal("IsEnabled did not reflect daemon state")
	}
	if got := UptimeOf("ir-1"); got != "1h 5m" {
		t.Fatalf("UptimeOf = %q, want 1h 5m", got)
	}
	if got := ShowProp(Unit("ir-1"), "ActiveState"); got != "active" {
		t.Fatalf("ShowProp ActiveState = %q, want active", got)
	}
	if err := Start(Unit("ir-2")); err != nil {
		t.Fatal(err)
	}
	if err := Stop(Unit("ir-2")); err != nil {
		t.Fatal(err)
	}
	if err := Restart(Unit("ir-1")); err != nil {
		t.Fatal(err)
	}
	states := UnitStates([]string{Unit("ir-1"), Unit("ir-2")})
	if !states[Unit("ir-1")].Active || states[Unit("ir-1")].Restarts != 3 || states[Unit("ir-2")].Active {
		t.Fatalf("unexpected UnitStates: %+v", states)
	}
	if len(sysdCalls) != 0 {
		t.Fatalf("expected zero systemctl calls for tunnel ops in daemon mode, got %v", sysdCalls)
	}

	// Verify batched heal(): create ir-1 (no metrics) and ir-2 (inactive) and check heal runs cleanly via daemon snapshot.
	if err := os.WriteFile(filepath.Join(conf, "ir-1.yml"), []byte("mode: client\ncarrier: udp\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(conf, "ir-2.yml"), []byte("mode: client\ncarrier: udp\nmetrics: 127.0.0.1:19999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mock.mu.Lock()
	beforeHits := mock.listHits
	mock.mu.Unlock()
	heal()
	mock.mu.Lock()
	afterHits := mock.listHits
	mock.mu.Unlock()
	if afterHits-beforeHits != 1 {
		t.Fatalf("expected heal() to fetch daemon tunnel snapshot once, got %d hits", afterHits-beforeHits)
	}
}

func TestCleanOrphanUnits(t *testing.T) {
	oldP := P
	oldScan := orphanUnitScanner
	oldRun := sysdRun
	defer func() {
		P = oldP
		orphanUnitScanner = oldScan
		sysdRun = oldRun
	}()

	conf := t.TempDir()
	P = Paths{
		Prefix: "wattun",
		Conf:   conf,
	}
	if err := os.WriteFile(filepath.Join(conf, "valid.yml"), []byte("mode: server\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	orphanUnitScanner = func() []string {
		return []string{"valid", "orphan-1"}
	}
	var calls [][]string
	sysdRun = func(args ...string) error {
		calls = append(calls, append([]string(nil), args...))
		return nil
	}
	cleaned := cleanOrphanUnits()
	if len(cleaned) != 1 || cleaned[0] != "orphan-1" {
		t.Fatalf("cleaned = %v, want [orphan-1]", cleaned)
	}
	if len(calls) != 2 {
		t.Fatalf("expected disable --now and reset-failed for orphan-1, got %v", calls)
	}
}

func TestRestartStaleDaemonMode(t *testing.T) {
	oldP := P
	oldFn := daemonClientFn
	oldRun := sysdRun
	oldEnv := os.Getenv("WAT_DAEMON")
	defer func() {
		P = oldP
		daemonClientFn = oldFn
		sysdRun = oldRun
		_ = os.Setenv("WAT_DAEMON", oldEnv)
	}()
	_ = os.Unsetenv("WAT_DAEMON")

	mock := &mockDaemonAPI{
		tunnels: map[string]daemonctl.TunnelStatus{
			"ir-1": {Name: "ir-1", State: "active", Enabled: true},
		},
	}
	ts := httptest.NewServer(daemonctl.NewHandler(mock))
	defer ts.Close()
	P = Paths{
		Prefix:     "wattun",
		Conf:       t.TempDir(),
		Run:        t.TempDir(),
		DaemonUnit: "wattund.service",
		DaemonSock: filepath.Join(t.TempDir(), "daemon.sock"),
	}
	daemonClientFn = func() *daemonctl.Client {
		return daemonctl.NewClientWithHTTP(ts.URL, ts.Client())
	}
	if !DaemonActive() {
		t.Fatal("expected DaemonActive() == true")
	}
	// On Windows / non-existent MainPID, isStale(P.DaemonUnit) is false and restartStale succeeds cleanly without touching per-unit services.
	var sysdCalls [][]string
	sysdRun = func(args ...string) error {
		sysdCalls = append(sysdCalls, append([]string(nil), args...))
		return nil
	}
	if !restartStale() {
		t.Fatal("expected restartStale() to succeed in daemon mode when daemon is not stale")
	}
	if len(sysdCalls) != 0 {
		t.Fatalf("unexpected systemctl calls: %v", sysdCalls)
	}
}

// lockingDaemon writes the enabled list the way the real daemon does: under the shared write lock.
type lockingDaemon struct {
	mockDaemonAPI
	conf string
}

func (d *lockingDaemon) Enable(name string, _ bool) error {
	return daemonctl.SetEnabled(d.conf, name, true)
}

func (d *lockingDaemon) Disable(name string, _ bool) error {
	return daemonctl.SetEnabled(d.conf, name, false)
}

// Until 5.0.1 Enable and Disable held the write lock while the daemon waited 10 s for that same lock, and then failed: an
// auto tunnel with its 17 helpers took three minutes to open.
func TestEnableDoesNotLockOutTheDaemon(t *testing.T) {
	oldP, oldFn := P, daemonClientFn
	defer func() { P, daemonClientFn = oldP, oldFn }()
	conf, run := t.TempDir(), t.TempDir()
	t.Setenv("WAT_RUN", run)
	t.Setenv("WAT_DAEMON", "")
	P = Paths{Prefix: "wattun", Conf: conf, Run: run, DaemonUnit: "wattund.service"}
	ts := httptest.NewServer(daemonctl.NewHandler(&lockingDaemon{conf: conf}))
	defer ts.Close()
	daemonClientFn = func() *daemonctl.Client { return daemonctl.NewClientWithHTTP(ts.URL, ts.Client()) }

	if err := Enable(Unit("a")); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if on, _ := daemonctl.LoadEnabled(conf); len(on) != 1 {
		t.Fatalf("enabled list after Enable: %v", on)
	}
	if err := Disable(Unit("a")); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if on, _ := daemonctl.LoadEnabled(conf); len(on) != 0 {
		t.Fatalf("enabled list after Disable: %v", on)
	}
}

func TestKharejRefusalSaysTheReasonOnce(t *testing.T) {
	got := KharejRefusal(scepterCodeInternal, map[string]any{"detail": "disk full"})
	if strings.Count(got, "disk full") != 1 {
		t.Fatalf("%q", got)
	}
}
