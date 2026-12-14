package mgr

import (
	"fmt"
	"io"
	"net/http"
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
