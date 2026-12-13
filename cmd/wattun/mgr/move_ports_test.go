package mgr

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMovePorts(t *testing.T) {
	oldP := P
	P.Conf = t.TempDir()
	defer func() { P = oldP }()
	w := func(n, ports string) {
		os.WriteFile(filepath.Join(P.Conf, n+".yml"), []byte("mode: client\ncarrier: tcp\npairing: false\nports:\n"+ports), 0o600)
	}
	w("a", "  - \"39901:18999\"\n  - \"8443:443\"\n")
	w("b", "  - \"2000\"\n")
	if err := MovePorts("a", "b", []string{"8443:443"}); err != nil {
		t.Fatal(err)
	}
	if got := yamlOf("a"); got != "39901:18999" {
		t.Errorf("a = %q", got)
	}
	if got := yamlOf("b"); got != "2000,8443:443" {
		t.Errorf("b = %q", got)
	}
	if MovePorts("a", "b", []string{"39901:18999"}) == nil {
		t.Error("moved the last port of a")
	}
	if MovePorts("b", "a", []string{"9"}) == nil {
		t.Error("moved a port b does not forward")
	}
}

func TestAllowHas(t *testing.T) {
	for _, c := range []struct {
		list, t string
		want    bool
	}{
		{"", "443", true},
		{"443,2000-2010", "2005", true},
		{"443", "443/udp", false},
		{"53/udp", "53/udp", true},
		{"18999", "443", false},
		// 4.6.1: server-valid forms that previously triggered false "Ports refused"
		{"8089/tcp,10011", "8089", true},
		{"8089:8089,10011", "8089", true},
		{"9000:8088/tcp,10000", "8088", true},
		{"8089/both,10011", "8089", true},
		{"8089/both,10011", "8089/udp", true},
		{"8089 # panel,10011", "8089", true},
		{"8000-8010:9000-9010", "9005", true},
		{"53/UDP", "53/udp", true},
		{"8089/udp", "8089", false},
	} {
		if allowHas(c.list, c.t) != c.want {
			t.Errorf("allowHas(%q, %q) != %v", c.list, c.t, c.want)
		}
	}
}

func yamlOf(n string) string {
	var out []string
	for _, m := range YmlMaps(n) {
		out = append(out, SpecYaml(m))
	}
	return strings.Join(out, ",")
}

// The Kharej side is often named differently ("iran" here, "kharej" there): the old lookup by the same name failed.
func TestTwinByList(t *testing.T) {
	for _, c := range []struct {
		n     string
		names []string
		want  string
	}{{"iran", []string{"kharej"}, "kharej"}, {"rws1", []string{"kharej", "rws1"}, "rws1"}, {"x", []string{"a", "b"}, "x"}, {"x", nil, "x"}} {
		if got := twinByList(c.n, c.names); got != c.want {
			t.Fatalf("%s %v: %s want %s", c.n, c.names, got, c.want)
		}
	}
}

// Live 4.0.11: Kharej said "tunnel" in the hello but listed only "tunnel-r" for this pairing.
func TestTwinOf(t *testing.T) {
	for _, c := range []struct {
		hello string
		names []string
		want  string
	}{{"tunnel", []string{"tunnel-r"}, "tunnel-r"}, {"tunnel", []string{"tunnel", "rws1"}, "tunnel"}, {"tunnel", nil, "tunnel"},
		{"gaming", []string{"rws1"}, ""}, {"", []string{"a"}, ""}} {
		if got := twinOf(c.hello, c.names, false); got != c.want {
			t.Fatalf("%s %v: %q want %q", c.hello, c.names, got, c.want)
		}
	}
	// a reverse tunnel edits the dialer: NAME-r when Kharej lists both halves
	if got := twinOf("tunnel", []string{"tunnel", "tunnel-r"}, true); got != "tunnel-r" {
		t.Fatalf("reverse: %q want tunnel-r", got)
	}
	if got := twinOf("tunnel", []string{"tunnel", "tunnel-r"}, false); got != "tunnel" {
		t.Fatalf("forward: %q want tunnel", got)
	}
	if got := twinOf("kharej-e-l2tpv3", []string{"kharej", "Gaming"}, false); got != "kharej" {
		t.Fatalf("shaped helper: %q want kharej", got)
	}
}

type fakeHelloClient struct{ tunnel string }

func (f fakeHelloClient) Call(cmd string, _ map[string]any) (ScepterResult, error) {
	if cmd == "scepter.hello" {
		return ScepterResult{Code: scepterCodeOK, Params: map[string]any{"host": map[string]any{"tunnel": f.tunnel}}}, nil
	}
	return ScepterResult{Code: scepterCodeOK}, nil
}

// 4.6.2: when scepter.hello explicitly names this tunnel's own exit unit ("Gaming") and names came from a
// different non-link tunnel's single-item tunnels.list (["rws1-auto1-r"]), KharejTwin must NOT fall through
// to twinByList and match Gaming to rws1-auto1-r (which triggered false "Ports refused" on Gaming).
func TestKharejTwinNeverCrossMatchesUnrelatedSingleTunnel(t *testing.T) {
	oldP, oldDial := P, scepterDial
	P.Conf = t.TempDir()
	scepterDial = func(string) (ScepterClient, error) { return fakeHelloClient{tunnel: "Gaming"}, nil }
	t.Cleanup(func() {
		P, scepterDial = oldP, oldDial
		twinMu.Lock()
		delete(twins, "Gaming")
		twinMu.Unlock()
	})
	os.WriteFile(filepath.Join(P.Conf, "Gaming.yml"), []byte("mode: client\ncarrier: udp\n"), 0o600)
	if got := KharejTwin("Gaming", []string{"rws1-auto1-r"}); got != "Gaming" {
		t.Fatalf("KharejTwin(Gaming, [rws1-auto1-r]) = %q, want Gaming (never rws1-auto1-r)", got)
	}
}

func TestCachedKharejTwin(t *testing.T) {
	oldP := P
	P.Conf = t.TempDir()
	t.Cleanup(func() {
		P = oldP
		twinMu.Lock()
		delete(twins, "iran")
		delete(twins, "stopped")
		twinMu.Unlock()
	})
	os.WriteFile(filepath.Join(P.Conf, "iran.yml"), []byte("mode: client\ncarrier: udp\n"), 0o600)
	os.WriteFile(filepath.Join(P.Conf, "stopped.yml"), []byte("mode: client\ncarrier: ws\nreverse: true\n"), 0o600)
	twinMu.Lock()
	twins["iran"] = "kharej"
	twinMu.Unlock()

	if got := CachedKharejTwin("iran", nil); got != "" {
		t.Fatalf("empty names should return empty, got %q", got)
	}
	if got := CachedKharejTwin("iran", []string{"kharej", "other"}); got != "kharej" {
		t.Fatalf("cached twin = %q, want kharej", got)
	}
	if got := CachedKharejTwin("stopped", []string{"stopped-r", "other"}); got != "stopped-r" {
		t.Fatalf("name-matched reverse twin = %q, want stopped-r", got)
	}
	if got := CachedKharejTwin("unrelated", []string{"only-one"}); got != "" {
		t.Fatalf("unrelated tunnel must not cross-match single item, got %q", got)
	}
}

// A tunnel switched to reverse after its twin was cached: the cache still said "tunnel", so moved ports went to
// the direct half's allowlist and every one was refused (field 4.5.3). The cached name follows the switch.
func TestKharejTwinFollowsReverse(t *testing.T) {
	oldP := P
	P.Conf = t.TempDir()
	t.Cleanup(func() {
		P = oldP
		twinMu.Lock()
		delete(twins, "ir")
		twinMu.Unlock()
	})
	os.WriteFile(filepath.Join(P.Conf, "ir.yml"), []byte("mode: client\ncarrier: tcp\nreverse: true\n"), 0o600)
	twinMu.Lock()
	twins["ir"] = "tunnel"
	twinMu.Unlock()
	names := []string{"tunnel", "tunnel-r"}
	if got := KharejTwin("ir", names); got != "tunnel-r" {
		t.Errorf("reverse: twin = %q, want tunnel-r", got)
	}
	os.WriteFile(filepath.Join(P.Conf, "ir.yml"), []byte("mode: client\ncarrier: tcp\n"), 0o600)
	twinMu.Lock()
	twins["ir"] = "tunnel-r"
	twinMu.Unlock()
	if got := KharejTwin("ir", names); got != "tunnel" {
		t.Errorf("direct: twin = %q, want tunnel", got)
	}
}

// A tunnel whose target ports the exit side does not allow is flagged; an empty allowlist allows every port.
func TestPortsNotAllowed(t *testing.T) {
	oldP := P
	P.Conf = t.TempDir()
	defer func() { P = oldP }()
	os.WriteFile(filepath.Join(P.Conf, "a.yml"), []byte("mode: client\nports:\n  - \"39901:18999\"\n  - \"8443:443\"\n  - \"2005\"\n"), 0o600)
	if got := strings.Join(PortsNotAllowed("a", "1"), ","); got != "18999,443,2005" {
		t.Errorf("allow 1: got %q", got)
	}
	if got := strings.Join(PortsNotAllowed("a", "443,2000-2010"), ","); got != "18999" {
		t.Errorf("allow 443,2000-2010: got %q", got)
	}
	if got := PortsNotAllowed("a", ""); got != nil {
		t.Errorf("empty allowlist allows every port, got %v", got)
	}
}
