package panel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A panel config written before acme-auto existed tries ACME by itself; picking self-signed writes it off.
func TestACMEAutoConfig(t *testing.T) {
	f := filepath.Join(t.TempDir(), "panel.yml")
	os.WriteFile(f, []byte("port: 1234\npath: abcdefgh\nuser: u\npass: h\n"), 0o600)
	c, err := LoadConfig(f)
	if err != nil || !c.ACMEAuto || c.CertKind != "self" {
		t.Fatalf("old config: auto=%v kind=%q err=%v", c.ACMEAuto, c.CertKind, err)
	}
	c.ACMEAuto = false
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(f)
	if !strings.Contains(string(b), "acme-auto: off") {
		t.Fatalf("saved:\n%s", b)
	}
	if c, _ = LoadConfig(f); c.ACMEAuto {
		t.Fatal("acme-auto: off did not load")
	}
}
