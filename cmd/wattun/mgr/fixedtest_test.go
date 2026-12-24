package mgr

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A fixed-carrier tunnel without a pairing cannot ask Kharej to open carriers: the test says why, nothing runs.
func TestFixedTestNeedsPairing(t *testing.T) {
	oldP := P
	defer func() { P = oldP }()
	P.Conf, P.Run = t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(P.Conf, "rws1.yml"), []byte("mode: client\ncarrier: ws\npairing: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := fixedTestOpen("rws1")
	if err == nil || !strings.Contains(err.Error(), "not paired") {
		t.Fatalf("err = %v, want the pairing explanation", err)
	}
	if err := autoTestCmd("rws1"); err == nil || !strings.Contains(err.Error(), "not paired") {
		t.Fatalf("autoTestCmd = %v, want the same refusal (no longer 'not an auto tunnel')", err)
	}
}

// The test-mode box reads the token it was handed (4.1.2): an extended token takes [a], Enter is the standard
// test, and the address is shown. Before, the box ran before the token was loaded and refused that test on every token.
func TestAtPresetAskUsesToken(t *testing.T) {
	oldIn, oldOut, oldTok := In, Stdout, avTok
	defer func() { In, Stdout, avTok = oldIn, oldOut, oldTok }()
	var out strings.Builder
	Stdout = &out
	avTok = Token{}
	tok := Token{Peer: "198.51.100.9", Auto: "d=udp:12196,tcp:19115,ptcp:10548,spray:31037;r=tcp:12917;e=1"}
	for keys, want := range map[string]string{"a": "all", "\r": "normal", "r": "reverse"} {
		In = strings.NewReader(keys)
		got, err := atPresetAsk(false, "", &tok)
		if err != nil || got != want {
			t.Fatalf("keys %q: %q %v, want %s", keys, got, err, want)
		}
	}
	if !strings.Contains(out.String(), "198.51.100.9") {
		t.Fatal("the box does not show the server's address")
	}
}

var testToken = "wat1:" + base64.StdEncoding.EncodeToString([]byte("auto|203.0.113.7|k|/wat|||18999||d=tcp:14444"))

// fakeExit is an exit server behind a plain pairing: it lists only the tunnel the pairing belongs to.
type fakeExit struct {
	own     string
	tunnels map[string]bool
	answers map[any]ScepterResult // the journal: a command id that was answered is never run again
	create  []func(name string) (ScepterResult, error)
	down    bool
	clients []any
	made    []string
	deleted []string
}

func (e *fakeExit) Call(cmd string, args map[string]any) (ScepterResult, error) {
	ok := func(p map[string]any) (ScepterResult, error) {
		return ScepterResult{Code: scepterCodeOK, Params: p}, nil
	}
	if e.down {
		return ScepterResult{}, errors.New("no link")
	}
	name, _ := args["name"].(string)
	if r, seen := e.answers[args["id"]]; seen && args["id"] != nil {
		return r, nil
	}
	res := ScepterResult{Code: scepterCodeOK, Params: map[string]any{"name": name}}
	var err error
	switch cmd {
	case "scepter.hello":
		return ok(map[string]any{"host": map[string]any{"tunnel": e.own}})
	case "state.get":
		return ok(map[string]any{"state_seq": float64(1), "pair": map[string]any{"uuid": "u1"},
			"tunnels": []any{map[string]any{"name": e.own, "ports": "18999"}}})
	case "tunnel.stats":
		return ok(map[string]any{"name": name, "clients": e.clients})
	case "tunnel.create":
		if e.tunnels[name] {
			res = ScepterResult{Code: scepterCodeNameTaken, Params: map[string]any{"name": name}}
			break
		}
		e.made = append(e.made, name)
		if len(e.create) > 0 {
			f := e.create[0]
			e.create = e.create[1:]
			res, err = f(name)
		} else {
			e.tunnels[name] = true
			res.Params["token"] = testToken
		}
	case "tunnel.delete":
		switch {
		case name == e.own:
			res = ScepterResult{Code: scepterCodeBad, Params: map[string]any{"self": name}}
		case !e.tunnels[name]:
			res.Code = scepterCodeNotFound
		default:
			delete(e.tunnels, name)
			e.deleted = append(e.deleted, name)
		}
	}
	e.answers[args["id"]] = res
	return res, err
}

func newFakeExit(t *testing.T) *fakeExit {
	t.Helper()
	oldP, oldDial, oldNI, oldOut, oldW, oldR := P, scepterDial, NonInteractive, Stdout, exitTestWait, kharejResendWait
	t.Cleanup(func() {
		P, scepterDial, NonInteractive, Stdout, exitTestWait, kharejResendWait = oldP, oldDial, oldNI, oldOut, oldW, oldR
		resetTwin("Gaming")
	})
	resetTwin("Gaming")
	P.Conf, P.Run = t.TempDir(), t.TempDir()
	NonInteractive, Stdout, exitTestWait, kharejResendWait = true, &strings.Builder{}, time.Millisecond, time.Millisecond
	os.WriteFile(filepath.Join(P.Conf, "Gaming.yml"), []byte("mode: client\ncarrier: tcp\npeer: 203.0.113.7:20001\npairing: true\nports:\n  - 18999\n"), 0o600)
	e := &fakeExit{own: "Gaming", tunnels: map[string]bool{"Gaming": true, "Gaming-auto1": true}, answers: map[any]ScepterResult{}}
	scepterDial = func(string) (ScepterClient, error) { return e, nil }
	return e
}

func resetTwin(n string) {
	twinMu.Lock()
	delete(twins, n)
	twinMu.Unlock()
}

// The exit server's Gaming-auto1 is not visible here (field, 2026-12-24: every test was refused, "the name is already
// used"). The test runs next to it, removes its own tunnel and never touches the other one.
func TestFixedTestNextToALeftover(t *testing.T) {
	e := newFakeExit(t)
	f, err := fixedTestOpen("Gaming")
	if err != nil {
		t.Fatal(err)
	}
	if got := exitTests("Gaming"); len(got) != 1 || got[0].tunnel != f.newTwin || got[0].pair != "u1" {
		t.Fatalf("the test tunnel is not written down: %v", got)
	}
	f.close()
	if len(e.tunnels) != 2 || !e.tunnels["Gaming-auto1"] || len(exitTests("Gaming")) != 0 {
		t.Fatalf("after the test: exit %v, record %v", e.tunnels, exitTests("Gaming"))
	}
}

// What each answer to the create means for the tunnel on the exit server.
func TestFixedTestCreateAnswers(t *testing.T) {
	refuse := func(code int) func(string) (ScepterResult, error) {
		return func(string) (ScepterResult, error) { return ScepterResult{Code: code}, nil }
	}
	t.Run("name taken twice", func(t *testing.T) {
		e := newFakeExit(t)
		e.create = append(e.create, refuse(scepterCodeNameTaken), refuse(scepterCodeNameTaken))
		f, err := fixedTestOpen("Gaming")
		if err != nil || len(e.made) != 3 || e.made[0] == e.made[1] || len(e.deleted) != 0 {
			t.Fatalf("err %v, tried %v, deleted %v", err, e.made, e.deleted)
		}
		if got := exitTests("Gaming"); len(got) != 1 || got[0].tunnel != f.newTwin {
			t.Fatalf("record %v", got)
		}
	})
	t.Run("too many new tunnels", func(t *testing.T) { // it waits instead of failing
		e := newFakeExit(t)
		oldSleep, slept := timeSleep, 0
		timeSleep = func(ms int) { slept += ms }
		defer func() { timeSleep = oldSleep }()
		e.create = append(e.create, func(string) (ScepterResult, error) {
			return ScepterResult{Code: scepterCodeRate, Params: map[string]any{"resource": "create"}}, nil
		})
		if _, err := fixedTestOpen("Gaming"); err != nil || slept < 10000 || len(exitTests("Gaming")) != 1 {
			t.Fatalf("err %v, slept %d ms, record %v", err, slept, exitTests("Gaming"))
		}
	})
	t.Run("failed halfway", func(t *testing.T) { // an exit server before 5.0.1 keeps the half-made tunnel
		e := newFakeExit(t)
		e.create = append(e.create, func(n string) (ScepterResult, error) {
			e.tunnels[n] = true
			return ScepterResult{Code: scepterCodeInternal, Params: map[string]any{"detail": "the auto wizard failed"}}, nil
		})
		if _, err := fixedTestOpen("Gaming"); err == nil || !strings.Contains(err.Error(), "the auto wizard failed") {
			t.Fatalf("err %v", err)
		}
		if len(e.tunnels) != 2 || len(exitTests("Gaming")) != 0 {
			t.Fatalf("left behind: %v, record %v", e.tunnels, exitTests("Gaming"))
		}
	})
	t.Run("answer lost", func(t *testing.T) { // the same command id is asked again and answered from the journal
		e := newFakeExit(t)
		e.create = append(e.create, func(n string) (ScepterResult, error) {
			e.tunnels[n] = true
			return ScepterResult{Code: scepterCodeOK, Params: map[string]any{"name": n,
				"token": testToken}}, errors.New("link broke")
		})
		if _, err := fixedTestOpen("Gaming"); err != nil || len(e.made) != 1 {
			t.Fatalf("err %v, creates %v", err, e.made)
		}
	})
	t.Run("link gone", func(t *testing.T) { // nothing can be deleted now: the record stays and the sweep does it later
		e := newFakeExit(t)
		var left string
		e.create = append(e.create, func(n string) (ScepterResult, error) {
			e.tunnels[n], e.down, left = true, true, n
			return ScepterResult{}, errors.New("link broke")
		})
		if _, err := fixedTestOpen("Gaming"); err == nil {
			t.Fatal("no error")
		}
		if got := exitTests("Gaming"); len(got) != 1 || got[0].tunnel != left {
			t.Fatalf("record %v, want %s", got, left)
		}
		sweepAllExitTests()
		if len(exitTests("Gaming")) != 1 {
			t.Fatal("forgotten while the link was down")
		}
		e.down = false
		sweepAllExitTests()
		if len(e.tunnels) != 2 || !e.tunnels["Gaming-auto1"] || len(exitTests("Gaming")) != 0 {
			t.Fatalf("after the sweep: %v, record %v", e.tunnels, exitTests("Gaming"))
		}
	})
}

// Two entry servers on one exit tunnel: the test of one deleted the exit side of the other.
func TestSharedSide(t *testing.T) {
	e := newFakeExit(t)
	f := &fixedTest{name: "Gaming", oldTwin: "Gaming", tok: Token{Peer: "203.0.113.7"}}
	cl := func(ip string, age float64) any { return map[string]any{"ip": ip, "age_ms": age} }
	for _, c := range []struct {
		clients []any
		want    int
	}{
		{nil, 0}, // an exit server before 5.0.2
		{[]any{cl("198.51.100.1", 20), cl("198.51.100.1", 30)}, 0},
		{[]any{cl("198.51.100.1", 20), cl("198.51.100.2", 90000)}, 0}, // gone
		{[]any{cl("198.51.100.1", 20), cl("198.51.100.2", 40)}, 1},
	} {
		e.clients = c.clients
		if got := f.sharedSide(); got != c.want {
			t.Errorf("%v: %d other servers, want %d", c.clients, got, c.want)
		}
	}
	f.tok.Peer = "203.0.113.99" // the tunnel goes through a CDN: its clients are the CDN's edges
	if f.sharedSide() != 0 {
		t.Error("CDN edges were counted as entry servers")
	}
}

// The sweep must not delete the tunnel this one runs on, nor a namesake on another exit server.
func TestSweepExitTestsKeepsLiveTunnels(t *testing.T) {
	e := newFakeExit(t)
	e.tunnels["other"] = true
	if err := saveExitTests("Gaming", []exitTest{{"Gaming", "u1"}, {"other", "u2"}, {"Gaming-auto1", "u1"}}); err != nil {
		t.Fatal(err)
	}
	sweepExitTests("Gaming")
	if len(exitTests("Gaming")) != 0 || strings.Join(e.deleted, ",") != "Gaming-auto1" {
		t.Fatalf("deleted %v, record %v", e.deleted, exitTests("Gaming"))
	}
	os.WriteFile(filepath.Join(P.Conf, "gone.exittest"), []byte("x u1\n"), 0o600)
	sweepAllExitTests()
	if fileExists(filepath.Join(P.Conf, "gone.exittest")) {
		t.Error("the record of a deleted tunnel stays")
	}
}

func TestTestTunnelName(t *testing.T) {
	for twin, base := range map[string]string{"Gaming": "Gaming", "rws1-auto1": "rws1", "rws1-auto12-r": "rws1", "cdn-r": "cdn",
		"a-very-long-tunnel-name-of-32-ch": "a-very-long-tunnel-name"} {
		n := testTunnelName(twin)
		if !strings.HasPrefix(n, base+"-auto") || len(n) != len(base)+9 || len(n) > 32 {
			t.Errorf("%s -> %s", twin, n)
		}
	}
}
