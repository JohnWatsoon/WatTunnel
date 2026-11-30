package mgr

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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

// The test-mode box reads the token it was handed (4.1.2): an extended token takes [x], Enter is the standard
// test, and the address is shown. Before, the box ran before the token was loaded and refused [x] on every token.
func TestAtPresetAskUsesToken(t *testing.T) {
	oldIn, oldOut, oldTok := In, Stdout, avTok
	defer func() { In, Stdout, avTok = oldIn, oldOut, oldTok }()
	var out strings.Builder
	Stdout = &out
	avTok = Token{}
	tok := Token{Peer: "198.51.100.9", Auto: "d=udp:12196,tcp:19115,ptcp:10548,spray:31037;r=tcp:12917;e=1"}
	for keys, want := range map[string]string{"x": "extended", "\r": "normal", "r": "reverse"} {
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
