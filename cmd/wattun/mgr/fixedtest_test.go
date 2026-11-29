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
