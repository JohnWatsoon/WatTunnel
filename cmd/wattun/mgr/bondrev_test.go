package mgr

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A reverse leg that never comes up puts both servers back: the exit server gets its old carrier and loses the
// peer key, this side loses the listen key and the leg (4.5.1).
func TestBondAddReverseRollsBack(t *testing.T) {
	dir := scepterCarrierTestConf(t)
	writeTestYml(t, dir, "ir", "mode: client\ncarrier: tls\npeer: 198.51.100.7:8443\npairing: true\n")
	doc := ScepterResult{Code: scepterCodeOK, Params: map[string]any{"v": float64(1), "ver": "4.5.0", "state_seq": float64(3),
		"tunnels": []any{map[string]any{"name": "ir", "carrier": "tls", "state": "active", "health": "ok"}}}}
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
	if restarts != 2 {
		t.Errorf("restarts = %d, want 2 (with the leg, then back)", restarts)
	}
}
