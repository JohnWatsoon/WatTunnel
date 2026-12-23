package mgr

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// bondRevSetup: a paired entry tunnel "ir" on carrier CAR whose exit server takes every change, and a reverse leg
// that never comes up (the wait is 10 ms), so bondAddReverse always rolls back.
func bondRevSetup(t *testing.T, car string) (string, *scriptClient, *int) {
	return bondRevSetupK(t, car, car)
}

// bondRevSetupK is bondRevSetup with the exit server's carrier KCAR.
func bondRevSetupK(t *testing.T, car, kcar string) (string, *scriptClient, *int) {
	dir := scepterCarrierTestConf(t)
	writeTestYml(t, dir, "ir", "mode: client\ncarrier: "+car+"\npeer: 198.51.100.7:8443\npairing: true\n")
	doc := ScepterResult{Code: scepterCodeOK, Params: map[string]any{"v": float64(1), "ver": "4.5.0", "state_seq": float64(3),
		"tunnels": []any{map[string]any{"name": "ir", "carrier": kcar, "state": "active", "health": "ok"}}}}
	ok := ScepterResult{Code: scepterCodeOK, Params: map[string]any{}}
	cl := &scriptClient{byCmd: map[string][]scriptAns{
		"state.get":   {{r: doc}, {r: doc}, {r: doc}},
		"tunnel.edit": {{r: ok}, {r: ok}},
	}}
	oldDial, oldVer, oldIP, oldPort, oldRst, oldWait := scepterDial, engineVer, p2PublicIP, envRandOpenPort, bondRestart, bondAliveWait
	t.Cleanup(func() {
		scepterDial, engineVer, p2PublicIP, envRandOpenPort, bondRestart, bondAliveWait = oldDial, oldVer, oldIP, oldPort, oldRst, oldWait
		twinMu.Lock()
		delete(twins, "ir")
		twinMu.Unlock()
	})
	scepterDial = func(string) (ScepterClient, error) { return cl, nil }
	engineVer = func() string { return "4.5.1" }
	p2PublicIP = func() string { return "203.0.113.5" }
	envRandOpenPort = func(string, []string) (int, error) { return 31777, nil }
	restarts := 0
	bondRestart = func(string) error { restarts++; return nil }
	bondAliveWait = 10 * time.Millisecond
	twinMu.Lock()
	twins["ir"] = "ir"
	twinMu.Unlock()
	return dir, cl, &restarts
}

// A reverse leg that never comes up puts both servers back: the exit server gets its old carrier and loses the
// peer key, this side loses the listen key and the leg (4.5.1).
func TestBondAddReverseRollsBack(t *testing.T) {
	dir, cl, restarts := bondRevSetup(t, "tls")
	err := bondAddReverse("ir", "tls", func(string) {})
	if err == nil || !strings.Contains(err.Error(), "Both servers are put back") {
		t.Fatalf("err = %v", err)
	}
	ed := cl.cmds["tunnel.edit"]
	if len(ed) != 2 {
		t.Fatalf("tunnel.edit calls = %d, want add then undo", len(ed))
	}
	add := ed[0]["set"].(map[string]string)
	if add["carrier"] != "tls+tls-rev" || add["peer-tls-rev"] != "203.0.113.5:31777" {
		t.Errorf("exit server change = %v", add)
	}
	if undo := ed[1]["set"].(map[string]string); undo["carrier"] != "tls" {
		t.Errorf("exit server undo = %v", undo)
	}
	y := mustRead(filepath.Join(dir, "ir.yml"))
	if !strings.Contains(y, "carrier: tls\n") || strings.Contains(y, "listen-tls-rev") || strings.Contains(y, "tls-rev") {
		t.Errorf("this side not put back:\n%s", y)
	}
	if *restarts != 2 {
		t.Errorf("restarts = %d, want 2 (with the leg, then back)", *restarts)
	}
}

// A ws leg on a tunnel with no path line (switched to udp hop) takes the exit server's path from the plan token:
// the exit server dials that path, and this side listened on /wat (field, 4.5.1).
func TestBondAddReverseTakesPath(t *testing.T) {
	dir, _, _ := bondRevSetup(t, "udp")
	os.WriteFile(filepath.Join(dir, "ir.auto"), []byte(MakeToken("auto", "198.51.100.7", "k", "/api/x", "", "", "", "", "d=udp:8443")+"\n"), 0o600)
	bondAddReverse("ir", "ws", func(string) {})
	if y := mustRead(filepath.Join(dir, "ir.yml")); !strings.Contains(y, "path: /api/x") {
		t.Errorf("no exit server path:\n%s", y)
	}
}

// The exit server still carries tcp-rev from an earlier switch: the leg is re-pointed, never written twice (the
// engine refuses a duplicate and the exit tunnel stopped, field 4.5.2), and the undo takes the stale leg out.
func TestBondAddReverseLegLeftOnExit(t *testing.T) {
	_, cl, _ := bondRevSetupK(t, "udp", "udp+tcp-rev")
	bondAddReverse("ir", "tcp", func(string) {})
	ed := cl.cmds["tunnel.edit"]
	if len(ed) != 2 {
		t.Fatalf("tunnel.edit calls = %d", len(ed))
	}
	if c := ed[0]["set"].(map[string]string)["carrier"]; c != "udp+tcp-rev" {
		t.Errorf("exit server carrier = %q", c)
	}
	if c := ed[1]["set"].(map[string]string)["carrier"]; c != "udp" {
		t.Errorf("undo carrier = %q", c)
	}
}

// A bond runs one session: with sessions left in the file the engine exits, so the new leg never came up. The undo puts
// the old number back.
func TestBondAddReverseSessions(t *testing.T) {
	dir, _, _ := bondRevSetup(t, "tls")
	if err := SetValue("ir", "sessions", "4"); err != nil {
		t.Fatal(err)
	}
	var withLeg string
	bondRestart = func(string) error {
		if withLeg == "" {
			withLeg = mustRead(filepath.Join(dir, "ir.yml"))
		}
		return nil
	}
	bondAddReverse("ir", "tls", func(string) {})
	if !strings.Contains(withLeg, "carrier: tls+tls-rev") || strings.Contains(withLeg, "sessions:") {
		t.Errorf("the bond started with:\n%s", withLeg)
	}
	if y := mustRead(filepath.Join(dir, "ir.yml")); !strings.Contains(y, "sessions: 4") {
		t.Errorf("sessions not put back:\n%s", y)
	}
}
