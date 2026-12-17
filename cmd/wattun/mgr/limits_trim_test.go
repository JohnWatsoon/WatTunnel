package mgr

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSetPortLimitUnitsAndHelperSync(t *testing.T) {
	setTempConf(t)

	tok := MakeToken("auto", "1.2.3.4", "k1", "/wat", "", "", "443", "", "d=udp:8443,vxlan:4789;r=tcp:9443;e=1")
	os.WriteFile(filepath.Join(P.Conf, "srv.token"), []byte(tok+"\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "srv.yml"), []byte("mode: server\ncarrier: udp\nlisten: \":8443\"\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "srv-r.yml"), []byte("mode: server\ncarrier: tcp\nreverse: true\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "srv-e-vxlan.yml"), []byte("mode: server\ncarrier: vxlan\nlisten: \":4789\"\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "srv-e-vxlan.autoext"), []byte("srv\n"), 0o600)

	// Rejects garbage before touching files.
	if err := SetPortLimit("srv", "443", "10mbi", "", ""); err == nil {
		t.Fatal("SetPortLimit accepted invalid rate 10mbi")
	}
	if err := SetPortLimit("srv", "443", "10mbit", "badq", ""); err == nil {
		t.Fatal("SetPortLimit accepted invalid quota badq")
	}

	// Accepts bit units and syncs to hidden helpers on auto Kharej.
	if err := SetPortLimit("srv", "443", "10mbit", "50G", "month"); err != nil {
		t.Fatalf("SetPortLimit(10mbit): %v", err)
	}
	for _, u := range []string{"srv", "srv-r", "srv-e-vxlan"} {
		body := mustRead(filepath.Join(P.Conf, u+".yml"))
		if !strings.Contains(body, "- 443 rate=10mbit quota=50G period=month") {
			t.Fatalf("%s.yml missing synced limit:\n%s", u, body)
		}
	}

	// SetTunnelOptions with max-mbps also syncs to helpers.
	if err := SetTunnelOptions("srv", map[string]string{"max-mbps": "2.5"}); err != nil {
		t.Fatalf("SetTunnelOptions(max-mbps): %v", err)
	}
	for _, u := range []string{"srv", "srv-r", "srv-e-vxlan"} {
		if got := Cfg(u, "max-mbps"); got != "2.5" {
			t.Fatalf("%s max-mbps = %q, want 2.5", u, got)
		}
	}
}

func TestAutoTrimAndReopenShapeOnly(t *testing.T) {
	setTempConf(t)

	// Stub systemctl and /stats: main unit idle, srv-e-vxlan live, srv-e-etherip & srv-r idle.
	active := map[string]bool{
		Unit("srv"):           true,
		Unit("srv-r"):         true,
		Unit("srv-e-vxlan"):   true,
		Unit("srv-e-etherip"): true,
	}
	origSys := sysdRun
	origTr := statsClient.Transport
	t.Cleanup(func() {
		sysdRun = origSys
		statsClient.Transport = origTr
	})
	sysdRun = func(args ...string) error {
		if len(args) == 0 {
			return nil
		}
		u := args[len(args)-1]
		switch args[0] {
		case "is-active", "is-enabled":
			if active[u] {
				return nil
			}
			return fmt.Errorf("inactive: %s", u)
		case "stop", "disable":
			active[u] = false
		case "start", "restart", "enable":
			active[u] = true
		}
		return nil
	}
	statsClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body := ""
		switch r.URL.Host {
		case "127.0.0.1:19701": // main srv: idle
			body = `{"alive": false, "clients": []}`
		case "127.0.0.1:19702": // srv-r: idle
			body = `{"alive": false, "carriers": []}`
		case "127.0.0.1:19703": // srv-e-vxlan: LIVE
			body = `{"alive": true, "clients": [{"ip": "1.2.3.4", "age_ms": 120}]}`
		case "127.0.0.1:19704": // srv-e-etherip: idle
			body = `{"alive": false, "clients": []}`
		default:
			return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader(""))}, nil
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})

	tok := MakeToken("auto", "5.6.7.8", "k1", "/wat", "", "", "443", "", "d=udp:8443,vxlan:4789,etherip;r=tcp:9443;e=1")
	os.WriteFile(filepath.Join(P.Conf, "srv.token"), []byte(tok+"\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "srv.key"), []byte("k1\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "srv.yml"), []byte("mode: server\ncarrier: icmp+udp\nlisten-udp: \":8443\"\nmetrics: 127.0.0.1:19701\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "srv-r.yml"), []byte("mode: server\ncarrier: tcp\nreverse: true\nmetrics: 127.0.0.1:19702\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "srv-e-vxlan.yml"), []byte("mode: server\ncarrier: vxlan\nlisten: \":4789\"\nmetrics: 127.0.0.1:19703\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "srv-e-vxlan.autoext"), []byte("srv\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "srv-e-etherip.yml"), []byte("mode: server\ncarrier: etherip\nmetrics: 127.0.0.1:19704\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "srv-e-etherip.autoext"), []byte("srv\n"), 0o600)

	res, err := AutoTrimCarriers("srv")
	if err != nil {
		t.Fatalf("AutoTrimCarriers: %v", err)
	}
	if len(res.KeptExt) != 1 || res.KeptExt[0] != "vxlan" {
		t.Fatalf("KeptExt = %v, want [vxlan]", res.KeptExt)
	}
	if !fileExists(filepath.Join(P.Conf, "srv-e-vxlan.yml")) {
		t.Fatal("active vxlan helper was wrongly deleted")
	}
	if fileExists(filepath.Join(P.Conf, "srv-e-etherip.yml")) || fileExists(filepath.Join(P.Conf, "srv-r.yml")) {
		t.Fatal("unused helpers were not removed by trim")
	}
	if !AutoIsTrimmed("srv") {
		t.Fatal("expected AutoIsTrimmed=true")
	}
	if autoNeedsReopen("srv") {
		t.Fatal("autoNeedsReopen must return false while .trimmed marker is present")
	}

	// Reopen restores everything.
	if err := AutoReopenCarriers("srv"); err != nil {
		t.Fatalf("AutoReopenCarriers: %v", err)
	}
	if AutoIsTrimmed("srv") {
		t.Fatal("expected AutoIsTrimmed=false after reopen")
	}
	if !fileExists(filepath.Join(P.Conf, "srv-e-etherip.yml")) || !fileExists(filepath.Join(P.Conf, "srv-e-vxlan.yml")) {
		t.Fatal("AutoReopenCarriers did not restore extended helpers")
	}
}

func TestAutoIPRestartsExistingCompanionAndResetRunState(t *testing.T) {
	setTempConf(t)
	var restarts []string
	origSys := sysdRun
	t.Cleanup(func() { sysdRun = origSys })
	sysdRun = func(args ...string) error {
		if len(args) >= 2 && args[0] == "restart" {
			restarts = append(restarts, args[1])
		}
		return nil
	}

	tok := MakeToken("auto", "5.6.7.8", "k1", "/wat", "", "", "443", "", "d=udp:8443;r=tcp:9443")
	os.WriteFile(filepath.Join(P.Conf, "srv.token"), []byte(tok+"\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "srv.yml"), []byte("mode: server\ncarrier: icmp+udp\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "srv.iranip"), []byte("198.51.100.9\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "srv-r.yml"), []byte("# WatTunnel - Kharej reverse side of auto tunnel 'srv' (Iran 198.51.100.9).\nmode: server\ncarrier: tcp\npeer-icmp: 198.51.100.9\n"), 0o600)

	if err := autoIP("srv", "198.51.100.9"); err != nil {
		t.Fatalf("autoIP same IP: %v", err)
	}
	wantUnit := Unit("srv-r")
	found := false
	for _, r := range restarts {
		if r == wantUnit {
			found = true
		}
	}
	if !found {
		t.Fatalf("autoIP did not restart existing %s out of backoff; restarts=%v", wantUnit, restarts)
	}

	// Verify atResetRunState clears all per-run globals.
	atStop, atAct, atGSkip, atMovedMB, atPlan, atStreams = true, "stop", "tcp", 42, "100 MB", 16
	atCtlHit.Store(atCtlStop)
	atResetRunState()
	if atStop || atAct != "" || atGSkip != "" || atMovedMB != 0 || atPlan != "" || atStreams != 0 || atCtlHit.Load() != 0 {
		t.Fatalf("atResetRunState left dirty state: stop=%v act=%q gskip=%q mb=%d plan=%q streams=%d hit=%d",
			atStop, atAct, atGSkip, atMovedMB, atPlan, atStreams, atCtlHit.Load())
	}
}

func TestCompactStatsAndPairedMaxMBFallback(t *testing.T) {
	// 1. jsonString parses both compact and spaced JSON emitted by /stats.
	for _, s := range []string{`{"version":"4.6.3","carrier":"tcp"}`, `{"version": "4.6.3", "carrier": "tcp"}`} {
		if got := jsonString(s, "version"); got != "4.6.3" {
			t.Fatalf("jsonString(%s, version) = %q, want 4.6.3", s, got)
		}
		if got := jsonString(s, "carrier"); got != "tcp" {
			t.Fatalf("jsonString(%s, carrier) = %q, want tcp", s, got)
		}
	}

	setTempConf(t)
	active := map[string]bool{
		Unit("iran-2"):         true,
		Unit("srv2"):           false,
		Unit("srv2-e-etherip"): true,
		Unit("srv3"):           true,
		Unit("srv3-e-etherip"): true,
		Unit("srv3-r"):         true,
	}
	var sysCalls []string
	origSys := sysdRun
	origTr := statsClient.Transport
	t.Cleanup(func() {
		sysdRun = origSys
		statsClient.Transport = origTr
	})
	sysdRun = func(args ...string) error {
		sysCalls = append(sysCalls, strings.Join(args, " "))
		if len(args) == 0 {
			return nil
		}
		u := args[len(args)-1]
		switch args[0] {
		case "is-active", "is-enabled":
			if active[u] {
				return nil
			}
			return fmt.Errorf("inactive: %s", u)
		case "stop", "disable":
			active[u] = false
		case "start", "restart", "enable":
			active[u] = true
		}
		return nil
	}
	statsClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		var body string
		switch r.URL.Host {
		case "127.0.0.1:19801": // iran-2: compact /stats 4.6.3
			body = `{"alive":true,"version":"4.6.3","sessions":1}`
		case "127.0.0.1:19802": // srv2-e-etherip: compact /stats 4.6.3, trimmed shape-only helper active while parent stopped
			body = `{"alive":true,"version":"4.6.3","clients":[{"ip":"198.51.100.7","carrier":""}]}`
		case "127.0.0.1:19803": // srv3: compact /stats on tcp
			body = `{"alive":true,"version":"4.6.3","sessions":1,"clients":[{"ip":"198.51.100.8","carrier":"tcp"}],"carriers":[{"name":"tcp","alive":true}]}`
		case "127.0.0.1:19804": // srv3-r: idle
			body = `{"alive":false,"carriers":[]}`
		case "127.0.0.1:19805": // srv3-e-etherip: idle
			body = `{"alive":false,"clients":[]}`
		default:
			return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader(""))}, nil
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})

	// 2. Paired Iran tunnel whose Kharej channel fails: max-mbps saves locally & hot-reloads with warning.
	os.WriteFile(filepath.Join(P.Conf, "iran-2.yml"), []byte("mode: client\ncarrier: etherip\npeer: 1.2.3.4\npairing: true\nmetrics: 127.0.0.1:19801\nports:\n  - 4446\n"), 0o600)
	if !canHotReloadMaxMB("iran-2") {
		t.Fatal("canHotReloadMaxMB(iran-2) = false on compact 4.6.3 /stats")
	}
	note, err := ApplySettingsNote("iran-2", map[string]string{"max-mbps": "0.5"})
	if err != nil {
		t.Fatalf("ApplySettingsNote(iran-2, max-mbps=0.5) failed when scepter unreachable: %v", err)
	}
	if got := Cfg("iran-2", "max-mbps"); got != "0.5" {
		t.Fatalf("iran-2 max-mbps = %q, want 0.5", got)
	}
	if !strings.Contains(note, "warning:") || !strings.Contains(note, "no restart") {
		t.Fatalf("ApplySettingsNote note = %q, want local hot-reload + exit-server warning", note)
	}

	// 3. Trimmed shape-only Kharej tunnel (parent stopped, -e-etherip active) still qualifies for hot-reload
	// and stops+disables idle parent during trim.
	tok2 := MakeToken("auto", "1.2.3.4", "k2", "/p", "", "", "443", "", "d=udp:8443,etherip;e=1")
	os.WriteFile(filepath.Join(P.Conf, "srv2.token"), []byte(tok2+"\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "srv2.yml"), []byte("mode: server\ncarrier: udp\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "srv2.trimmed"), []byte("etherip\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "srv2-e-etherip.yml"), []byte("mode: server\ncarrier: etherip\nmetrics: 127.0.0.1:19802\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "srv2-e-etherip.autoext"), []byte("srv2\n"), 0o600)
	if !canHotReloadMaxMB("srv2") {
		t.Fatal("canHotReloadMaxMB(srv2) = false for active trimmed shape-only helper")
	}

	// 4. Compact /stats on auto Kharej parent srv3 detects tcp and stops+disables unused helpers.
	tok3 := MakeToken("auto", "1.2.3.4", "k3", "/p", "", "", "443", "", "d=udp:8443,tcp:8444,etherip;r=tcp:9443;e=1")
	os.WriteFile(filepath.Join(P.Conf, "srv3.token"), []byte(tok3+"\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "srv3.key"), []byte("k3\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "srv3.yml"), []byte("mode: server\ncarrier: icmp+udp+tcp\nlisten-udp: \":8443\"\nlisten-tcp: \":8444\"\nmetrics: 127.0.0.1:19803\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "srv3-r.yml"), []byte("mode: server\ncarrier: tcp\nreverse: true\nmetrics: 127.0.0.1:19804\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "srv3-e-etherip.yml"), []byte("mode: server\ncarrier: etherip\nmetrics: 127.0.0.1:19805\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "srv3-e-etherip.autoext"), []byte("srv3\n"), 0o600)

	if ip := autoDetectIranIP("srv3", ""); ip != "198.51.100.8" {
		t.Fatalf("autoDetectIranIP compact = %q, want 198.51.100.8", ip)
	}
	res, err := AutoTrimCarriers("srv3")
	if err != nil {
		t.Fatalf("AutoTrimCarriers(srv3) compact failed: %v", err)
	}
	if len(res.KeptDirect) != 1 || res.KeptDirect[0] != "tcp" {
		t.Fatalf("AutoTrimCarriers(srv3) KeptDirect = %v, want [tcp]", res.KeptDirect)
	}
	if got := Cfg("srv3", "carrier"); got != "tcp" {
		t.Fatalf("srv3 carrier = %q, want tcp", got)
	}
	_ = sysCalls
}

func TestAutoTrimStopsIdleParentUnit(t *testing.T) {
	setTempConf(t)
	var cmds []string
	active := map[string]bool{Unit("t2"): true, Unit("t2-e-etherip"): true}
	origSys, origTr := sysdRun, statsClient.Transport
	t.Cleanup(func() { sysdRun, statsClient.Transport = origSys, origTr })
	sysdRun = func(args ...string) error {
		cmds = append(cmds, strings.Join(args, " "))
		if len(args) > 0 && args[0] == "is-active" {
			if active[args[len(args)-1]] {
				return nil
			}
			return fmt.Errorf("inactive")
		}
		return nil
	}
	statsClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Host {
		case "127.0.0.1:19811":
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"alive":false,"clients":[]}`))}, nil
		case "127.0.0.1:19812":
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"alive":true,"clients":[{"ip":"198.51.100.9","carrier":""}]}`))}, nil
		}
		return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader(""))}, nil
	})
	tok := MakeToken("auto", "1.2.3.4", "k", "/p", "", "", "443", "", "d=udp:8443,etherip;e=1")
	os.WriteFile(filepath.Join(P.Conf, "t2.token"), []byte(tok+"\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "t2.yml"), []byte("mode: server\ncarrier: udp\nmetrics: 127.0.0.1:19811\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "t2-e-etherip.yml"), []byte("mode: server\ncarrier: etherip\nmetrics: 127.0.0.1:19812\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "t2-e-etherip.autoext"), []byte("t2\n"), 0o600)
	if _, err := AutoTrimCarriers("t2"); err != nil {
		t.Fatalf("AutoTrimCarriers(t2): %v", err)
	}
	joined := strings.Join(cmds, "\n")
	if !strings.Contains(joined, "stop wattun@t2") || !strings.Contains(joined, "disable wattun@t2") {
		t.Fatalf("AutoTrimCarriers did not both stop and disable idle parent t2; cmds:\n%s", joined)
	}
}

func TestAutoTrimReverseViaEdgesAndStopsHelpers(t *testing.T) {
	tmp := t.TempDir()
	origP := P
	origSysd := sysdRun
	defer func() {
		P = origP
		sysdRun = origSysd
	}()
	P = Paths{
		Prefix: "wattun",
		Conf:   tmp,
		Run:    tmp,
		MConf:  filepath.Join(tmp, ".manager.conf"),
	}
	var calls []string
	sysdRun = func(args ...string) error {
		calls = append(calls, strings.Join(args, " "))
		return nil
	}

	srvR := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stats" {
			_, _ = w.Write([]byte(`{"alive":true,"sessions":1,"clients":[{"ip":"198.51.100.10","carrier":""}],"edges":[{"addr":"198.51.100.10:21508","up":true}]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srvR.Close()

	srv404 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv404.Close()

	tok := MakeToken("auto", "198.51.100.10:443", "deadbeefdeadbeefdeadbeefdeadbeef", "/wat", "", "", "8080", "", "v=4;d=tcp:443,vxlan:21509;r=tcp:21507,ws:21508;e=1")
	if err := os.WriteFile(filepath.Join(tmp, "pico.token"), []byte(tok+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "pico.iranip"), []byte("198.51.100.10\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "pico.yml"), []byte("mode: server\ncarrier: tcp\nlisten-tcp: \":443\"\nkey: deadbeefdeadbeefdeadbeefdeadbeef\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rYml := "mode: server\nreverse: true\ncarrier: tcp+ws\npeer-tcp: 198.51.100.10:21507\npeer-ws: 198.51.100.10:21508\nkey: deadbeefdeadbeefdeadbeefdeadbeef\nmetrics: " + srvR.Listener.Addr().String() + "\n"
	if err := os.WriteFile(filepath.Join(tmp, "pico-r.yml"), []byte(rYml), 0600); err != nil {
		t.Fatal(err)
	}
	vxlanYml := "mode: server\ncarrier: vxlan\nlisten: \":21509\"\nkey: deadbeefdeadbeefdeadbeefdeadbeef\nmetrics: " + srv404.Listener.Addr().String() + "\n"
	if err := os.WriteFile(filepath.Join(tmp, "pico-e-vxlan.yml"), []byte(vxlanYml), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "pico-e-vxlan.autoext"), []byte("pico\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "pico-e-ptcp.yml"), []byte("mode: server\ncarrier: tcp\nlisten: \":21510\"\nkey: deadbeefdeadbeefdeadbeefdeadbeef\n"), 0600); err != nil {
		t.Fatal(err)
	}

	res, err := AutoTrimCarriers("pico")
	if err != nil {
		t.Fatalf("AutoTrimCarriers returned unexpected error: %v", err)
	}
	if len(res.KeptDirect) != 0 || len(res.KeptExt) != 0 {
		t.Fatalf("unexpected kept direct/ext: direct=%v ext=%v", res.KeptDirect, res.KeptExt)
	}
	if len(res.KeptReverse) != 1 || res.KeptReverse[0] != "ws" {
		t.Fatalf("expected KeptReverse=[ws], got %v", res.KeptReverse)
	}
	if got := Cfg("pico-r", "carrier"); got != "ws" {
		t.Fatalf("expected pico-r carrier=ws, got %q", got)
	}
	if got := Cfg("pico-r", "peer-ws"); got != "198.51.100.10:21508" {
		t.Fatalf("expected pico-r peer-ws=198.51.100.10:21508, got %q", got)
	}
	if got := Cfg("pico-r", "peer-tcp"); got != "" {
		t.Fatalf("expected pico-r peer-tcp cleared, got %q", got)
	}
	trimmedRaw, err := os.ReadFile(filepath.Join(tmp, "pico.trimmed"))
	if err != nil {
		t.Fatal(err)
	}
	if string(trimmedRaw) != "r:ws\n" {
		t.Fatalf("expected pico.trimmed='r:ws\\n', got %q", string(trimmedRaw))
	}

	joined := strings.Join(calls, "\n")
	for _, want := range []string{
		"stop wattun@pico-e-vxlan",
		"disable wattun@pico-e-vxlan",
		"stop wattun@pico-e-ptcp",
		"disable wattun@pico-e-ptcp",
		"stop wattun@pico",
		"disable wattun@pico",
		"restart wattun@pico-r",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing expected systemd call %q in:\n%s", want, joined)
		}
	}
}

func TestTrimmedAutoFamilyNeverRevivesIdleParent(t *testing.T) {
	setTempConf(t)
	enabled := map[string]bool{Unit("t2"): false, Unit("t2-e-etherip"): true}
	active := map[string]bool{Unit("t2"): false, Unit("t2-e-etherip"): true}
	var cmds []string
	origSys := sysdRun
	origP2 := p2Systemctl
	t.Cleanup(func() { sysdRun, p2Systemctl = origSys, origP2 })
	stub := func(args ...string) error {
		cmds = append(cmds, strings.Join(args, " "))
		if len(args) == 0 {
			return nil
		}
		u := args[len(args)-1]
		switch args[0] {
		case "is-enabled":
			if enabled[u] {
				return nil
			}
			return fmt.Errorf("disabled")
		case "is-active":
			if active[u] {
				return nil
			}
			return fmt.Errorf("inactive")
		case "enable":
			enabled[u] = true
		case "disable":
			enabled[u] = false
		case "start", "restart":
			active[u] = true
		case "stop":
			active[u] = false
		}
		return nil
	}
	sysdRun = stub
	p2Systemctl = stub

	tok := MakeToken("auto", "1.2.3.4", "k", "/p", "", "", "443", "", "d=udp:8443,etherip;e=1")
	os.WriteFile(filepath.Join(P.Conf, "t2.token"), []byte(tok+"\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "t2.yml"), []byte("mode: server\ncarrier: udp\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "t2.trimmed"), []byte("etherip\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "t2-e-etherip.yml"), []byte("mode: server\ncarrier: etherip\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "t2-e-etherip.autoext"), []byte("t2\n"), 0o600)

	if !FamilyEnabled("t2") {
		t.Fatal("FamilyEnabled(t2) = false when trimmed helper t2-e-etherip is enabled")
	}
	// Restart via autoForEachUnit must touch only t2-e-etherip, not idle parent t2.
	if !autoForEachUnit("t2", "restart") {
		t.Fatal("autoForEachUnit(t2, restart) failed")
	}
	if active[Unit("t2")] {
		t.Fatalf("autoForEachUnit(t2, restart) wrongly started idle parent t2; cmds=%v", cmds)
	}
	// Disabling then re-enabling boot must keep idle parent t2 disabled and re-enable t2-e-etherip.
	if err := SetBoot("t2", false); err != nil {
		t.Fatalf("SetBoot(false): %v", err)
	}
	if FamilyEnabled("t2") {
		t.Fatal("FamilyEnabled(t2) still true after SetBoot(false)")
	}
	if err := SetBoot("t2", true); err != nil {
		t.Fatalf("SetBoot(true): %v", err)
	}
	if enabled[Unit("t2")] || !enabled[Unit("t2-e-etherip")] {
		t.Fatalf("SetBoot(true) state wrong: parent=%v helper=%v", enabled[Unit("t2")], enabled[Unit("t2-e-etherip")])
	}
	// StopFamily + StartFamily must only stop/start t2-e-etherip, never idle parent t2.
	if err := StopFamily("t2"); err != nil {
		t.Fatalf("StopFamily: %v", err)
	}
	if err := StartFamily("t2"); err != nil {
		t.Fatalf("StartFamily: %v", err)
	}
	if active[Unit("t2")] || !active[Unit("t2-e-etherip")] {
		t.Fatalf("StartFamily state wrong: parent=%v helper=%v", active[Unit("t2")], active[Unit("t2-e-etherip")])
	}
}

func TestTrimmedCarrierDisplay(t *testing.T) {
	tmp := t.TempDir()
	origP := P
	defer func() { P = origP }()
	P = Paths{Prefix: "wattun", Conf: tmp, Run: tmp, MConf: filepath.Join(tmp, ".manager.conf")}

	tok := MakeToken("auto", "198.51.100.10:443", "deadbeefdeadbeefdeadbeefdeadbeef", "/wat", "", "", "8080", "", "v=4;d=icmp,etherip:21509;r=ws:21508;e=1")
	if err := os.WriteFile(filepath.Join(tmp, "mehran-2.token"), []byte(tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "mehran-2.yml"), []byte("mode: server\ncarrier: icmp+udp+tcp+tls+wss\nkey: deadbeefdeadbeefdeadbeefdeadbeef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "mehran-2.trimmed"), []byte("etherip\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := displayCarrier("mehran-2", nil); got != "etherip" {
		t.Fatalf("displayCarrier(mehran-2) = %q, want %q", got, "etherip")
	}

	if err := os.WriteFile(filepath.Join(tmp, "pico.token"), []byte(tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "pico.yml"), []byte("mode: server\ncarrier: icmp+udp+tcp\nkey: deadbeefdeadbeefdeadbeefdeadbeef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "pico.trimmed"), []byte("r:ws\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := displayCarrier("pico", nil); got != "r:ws" {
		t.Fatalf("displayCarrier(pico) = %q, want %q", got, "r:ws")
	}
}
