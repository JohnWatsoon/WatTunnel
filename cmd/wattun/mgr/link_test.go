package mgr

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A pairing link is hidden from the tunnel lists but kept running; its key file holds the whole token.
func TestPairingLinkHidden(t *testing.T) {
	dir := t.TempDir()
	old := P.Conf
	P.Conf = dir
	defer func() { P.Conf = old }()
	w := func(n, s string) { os.WriteFile(filepath.Join(dir, n), []byte(s), 0o600) }
	w("t1.yml", "mode: client\n")
	w("pair.yml", "mode: client\n")
	w("pair.link", "iran\n")

	if got := strings.Join(Tunnels(), ","); got != "t1" {
		t.Errorf("Tunnels() = %q, want t1 (the link hidden)", got)
	}
	if got := strings.Join(ManagedTunnels(), ","); got != "pair,t1" {
		t.Errorf("ManagedTunnels() = %q, want pair,t1", got)
	}
	if n := freeLinkName(); n != "pair-2" {
		t.Errorf("freeLinkName() = %q, want pair-2", n)
	}

	tok := MakeToken("auto", "203.0.113.7", "secretkey", "", "", "", "", "", "", "pair=full")
	if k := pskOf(tok + "\n"); k != "secretkey" {
		t.Errorf("pskOf(token) = %q, want the key field", k)
	}
	if k := pskOf("plainkey\n"); k != "plainkey" {
		t.Errorf("pskOf(plain) = %q", k)
	}
}

// Only the exit server's link token (pair field, allows just port 1) takes New tunnel's pair-then-create path.
func TestIsLinkPairToken(t *testing.T) {
	rd := func(ports, pair string) Token {
		tk, err := ReadToken(MakeToken("auto", "203.0.113.7", "k", "", "", "", ports, "", "", pair))
		if err != nil {
			t.Fatal(err)
		}
		return tk
	}
	if !isLinkPairToken(rd(MapsAllowStr([]string{"1"}), "pair=full")) {
		t.Error("the pairing token (ports 1, pair) must take the pair-then-create path")
	}
	if isLinkPairToken(rd("443,80", "pair=full")) {
		t.Error("a tunnel token that carries the pair field builds as before")
	}
	if isLinkPairToken(rd("1", "")) {
		t.Error("a token without the pair field is never a pairing token")
	}
}

// Mapping two entry ports to one exit target must send each target once to tunnel.create (4.5.5).
func TestDedupTargetPorts(t *testing.T) {
	got := dedupTargetPorts("8443:443, 9443:443, 443/tcp, 8053:53/udp, 53/udp, 2000-2010")
	want := []string{"443", "53/udp", "2000-2010"}
	if !slices.Equal(got, want) {
		t.Errorf("dedupTargetPorts = %v, want %v", got, want)
	}
}

// atPickFromSaved reuses the pairing test's rows on the new tunnel's token: refined rows beat screening rows,
// --pick bond builds a bond and emits one ATPICK per leg, and interactive mode lets the user pick any row.
func TestAtPickFromSaved(t *testing.T) {
	dir := t.TempDir()
	oldP, oldOut, oldNI, oldTTY, oldVer, oldPreset := P, Stdout, NonInteractive, IsTTY, engineVer, atPreset
	defer func() {
		P, Stdout, NonInteractive, IsTTY, engineVer, atPreset = oldP, oldOut, oldNI, oldTTY, oldVer, oldPreset
		atDone, atPicks, atFallback = nil, nil, atChoice{}
	}()
	P.Conf = dir
	engineVer = func() string { return "4.5.5" }
	// later refined rows overwrite the earlier screening rows for the same label
	res := "t=1700000000 preset=normal\n" +
		"ok|udp|10.0|8.0|30\n" +
		"ok|tcp|12.0|9.0|28\n" +
		"ok|udp|40.0|30.0|25\n" +
		"ok|tcp|35.0|28.0|26\n" +
		"fail|icmp|no link\n"
	os.WriteFile(filepath.Join(dir, "pair.atres"), []byte(res), 0o600)
	tok := Token{Carrier: "auto", Peer: "203.0.113.10", Path: "/newpath", Auto: "d=udp:14443,tcp:14444"}

	var buf bytes.Buffer
	Stdout = &buf
	NonInteractive, IsTTY = true, false
	ch, err := atPickFromSaved(tok, "pair", true, "best")
	if err != nil || ch.Carrier != "udp" || ch.Peer != "203.0.113.10:14443" {
		t.Fatalf("best: %+v err=%v", ch, err)
	}
	if !strings.Contains(buf.String(), "ATPICK=udp\n") {
		t.Errorf("best ATPICK missing in %q", buf.String())
	}

	buf.Reset()
	ch, err = atPickFromSaved(tok, "pair", true, "bond")
	if err != nil || ch.Carrier != "udp+tcp" || !strings.Contains(ch.Extra, "peer-udp: 203.0.113.10:14443") || !strings.Contains(ch.Extra, "peer-tcp: 203.0.113.10:14444") {
		t.Fatalf("bond: %+v err=%v", ch, err)
	}
	if !strings.Contains(buf.String(), "ATPICK=udp\n") || !strings.Contains(buf.String(), "ATPICK=tcp\n") {
		t.Errorf("bond must emit one ATPICK per leg, got %q", buf.String())
	}
	if len(atDone) != 5 {
		t.Errorf("atDone rows = %d, want 5 kept for the new tunnel", len(atDone))
	}

	// interactive console user picks row 2 (tcp) by hand instead of auto-picking row 1 (udp)
	buf.Reset()
	NonInteractive, IsTTY = false, false
	defer feed("2\n")()
	ch, err = atPickFromSaved(tok, "pair", false, "")
	if err != nil || ch.Carrier != "tcp" || ch.Peer != "203.0.113.10:14444" {
		t.Fatalf("interactive row 2: %+v err=%v", ch, err)
	}
}

type fnScepterClient func(string, map[string]any) (ScepterResult, error)

func (f fnScepterClient) Call(cmd string, args map[string]any) (ScepterResult, error) {
	return f(cmd, args)
}

// kharejCreateNamed sends a random high port (never hardcoded :4443), adds a random /api/ path for HTTP carriers,
// and retries with a new random port automatically when the exit server says that port is already bound (4.5.5).
func TestKharejCreateRandomPortAndRetry(t *testing.T) {
	dir := t.TempDir()
	oldP, oldDial := P, scepterDial
	defer func() { P, scepterDial = oldP, oldDial }()
	P.Conf = dir
	os.WriteFile(filepath.Join(dir, "pair.yml"), []byte("mode: client\ncarrier: tcp\npeer: 203.0.113.7:20001\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "pair.link"), []byte("iran\n"), 0o600)

	var seenPorts []string
	var seenPath string
	scepterDial = func(string) (ScepterClient, error) {
		return fnScepterClient(func(cmd string, args map[string]any) (ScepterResult, error) {
			if cmd == "state.get" {
				return ScepterResult{Code: scepterCodeOK, Params: map[string]any{"state_seq": float64(1)}}, nil
			}
			if cmd != "tunnel.create" {
				t.Fatalf("unexpected cmd %q", cmd)
			}
			params, _ := args["params"].(map[string]string)
			seenPorts = append(seenPorts, params["listen"])
			seenPath = params["path"]
			if len(seenPorts) == 1 {
				return ScepterResult{Code: scepterCodePortBusy, Params: map[string]any{"port": 12345, "user": "other"}}, nil
			}
			var lp float64
			if strings.HasPrefix(params["listen"], ":") {
				lp = float64(atoi(params["listen"][1:]))
			}
			return ScepterResult{Code: scepterCodeOK, Params: map[string]any{
				"name": "t1", "carrier": args["carrier"], "key": "k123",
				"listen_port": lp, "allow": args["ports"], "path": params["path"],
			}}, nil
		}), nil
	}

	rname, tok, err := kharejCreateNamed("pair", "t1", "ws", "9090", "")
	if err != nil {
		t.Fatalf("kharejCreateNamed: %v", err)
	}
	if rname != "t1" {
		t.Fatalf("rname = %q, want t1", rname)
	}
	if len(seenPorts) != 2 || seenPorts[0] == "" || seenPorts[1] == "" || seenPorts[0] == seenPorts[1] || seenPorts[0] == ":4443" {
		t.Fatalf("expected 2 distinct random high ports (never :4443), got %v", seenPorts)
	}
	if !strings.HasPrefix(seenPath, "/api/") {
		t.Fatalf("ws path = %q, want /api/...", seenPath)
	}
	tk, err := ReadToken(tok)
	if err != nil || tk.Path != seenPath || !strings.HasSuffix(tk.Peer, seenPorts[1]) {
		t.Fatalf("token mismatch: %+v err=%v want port=%s path=%s", tk, err, seenPorts[1], seenPath)
	}
}

func TestNIParseUDPHop(t *testing.T) {
	defer niReset()
	if err := niParse([]string{"--udp-hop", "12"}); err != nil || NI.UDPHop != 12 {
		t.Fatalf("valid --udp-hop 12: err=%v got=%d", err, NI.UDPHop)
	}
	if err := niParse([]string{"--udp-hop", "1"}); err == nil {
		t.Fatal("--udp-hop 1 (below min 2) must be rejected")
	}
}
