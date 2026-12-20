package mgr

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetPortsOpensUDPFirewallAndExpandsBoth(t *testing.T) {
	dir := t.TempDir()
	oldP, oldFW := P, p2FWOpen
	t.Cleanup(func() { P, p2FWOpen = oldP, oldFW })
	P = Paths{Conf: dir, Run: dir}

	if err := os.WriteFile(filepath.Join(dir, "ir.yml"), []byte("mode: client\ncarrier: udp\npeer: 198.51.100.7:4443\npairing: false\nports:\n  - 443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var opened []string
	p2FWOpen = func(specs ...string) { opened = append(opened, specs...) }

	if err := SetPorts("ir", []string{"443", "51820/udp", "9990/both"}); err != nil {
		t.Fatalf("SetPorts: %v", err)
	}
	yml := mustRead(filepath.Join(dir, "ir.yml"))
	for _, want := range []string{"443", "51820/udp", "9990", "9990/udp"} {
		if !strings.Contains(yml, want) {
			t.Fatalf("ir.yml missing %q:\n%s", want, yml)
		}
	}
	joined := strings.Join(opened, ",")
	for _, want := range []string{"51820/udp", "9990/tcp", "9990/udp"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("firewall opened %q, missing %q", joined, want)
		}
	}
	if strings.Contains(joined, "443/tcp") {
		t.Fatalf("existing port 443/tcp should not be re-opened: %q", joined)
	}
}

func TestWizardKharejAutoNormalizesUDPAndBoth(t *testing.T) {
	dir := t.TempDir()
	oldP, oldIP, oldMP, oldRand, oldCF, oldFW, oldVer := P, envPublicIP, envFreeMetricsPort, envRandOpenPort, envPickCFPort, envFWOpen, engineVer
	t.Cleanup(func() {
		P, envPublicIP, envFreeMetricsPort, envRandOpenPort, envPickCFPort, envFWOpen, engineVer =
			oldP, oldIP, oldMP, oldRand, oldCF, oldFW, oldVer
	})
	P = Paths{Conf: dir, Run: dir}
	envPublicIP = func() string { return "198.51.100.9" }
	envFreeMetricsPort = func() int { return 19751 }
	portSeq := 21000
	envRandOpenPort = func(string, []string) (int, error) { portSeq++; return portSeq, nil }
	envPickCFPort = func(string, []string) (int, bool, error) { portSeq++; return portSeq, true, nil }
	envFWOpen = func(...string) {}
	engineVer = func() string { return "3.2.0" } // skip shaped helpers in unit test

	res := wizardKharejAuto("kh", autoWizardOpts{Name: "kh", Ports: "51820/UDP,9990/both"})
	if res.Error != nil {
		t.Fatalf("wizardKharejAuto: %v", res.Error)
	}
	yml := mustRead(filepath.Join(dir, "kh.yml"))
	if strings.Contains(yml, "/both") || strings.Contains(yml, "/UDP") {
		t.Fatalf("kh.yml must normalize /both and /UDP:\n%s", yml)
	}
	for _, want := range []string{`"51820/udp"`, `"9990"`, `"9990/udp"`} {
		if !strings.Contains(yml, want) {
			t.Fatalf("kh.yml missing %s:\n%s", want, yml)
		}
	}
	tok, err := ReadToken(res.Token)
	if err != nil {
		t.Fatalf("ReadToken: %v", err)
	}
	if tok.Ports != "51820/udp,9990,9990/udp" {
		t.Fatalf("token ports = %q, want 51820/udp,9990,9990/udp", tok.Ports)
	}
}

func TestBondAddReverseRejectsL2TPv3(t *testing.T) {
	dir := t.TempDir()
	oldP := P
	t.Cleanup(func() { P = oldP })
	P = Paths{Conf: dir, Run: dir}

	_ = os.WriteFile(filepath.Join(dir, "l2.yml"), []byte("mode: client\ncarrier: l2tpv3\npeer: 198.51.100.7\nkey-file: "+filepath.Join(dir, "l2.key")+"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "l2.key"), []byte(MakeToken("l2tpv3", "198.51.100.7", "kk", "", "", "", "443", "", "", "pair=full")+"\n"), 0o600)

	err := bondAddReverse("l2", "tls", func(string) {})
	if err == nil || !strings.Contains(err.Error(), "l2tpv3") {
		t.Fatalf("bondAddReverse on l2tpv3 = %v, want error mentioning l2tpv3", err)
	}
}

type fakeExitedProc struct{}

func (fakeExitedProc) Kill() error  { return nil }
func (fakeExitedProc) Exited() bool { return true }

func TestAtProbeFastFailAndAutoApplyKeepsTuneKeys(t *testing.T) {
	dir := t.TempDir()
	oldP, oldSpawn, oldStats, oldSpeed, oldSleep, oldVer, oldPreset, oldQuiet, oldOut :=
		P, envSpawnClient, p1FetchStats, p1Speedtest, timeSleep, engineVer, atPreset, atQuiet, Stdout
	t.Cleanup(func() {
		P, envSpawnClient, p1FetchStats, p1Speedtest, timeSleep, engineVer, atPreset, atQuiet, Stdout =
			oldP, oldSpawn, oldStats, oldSpeed, oldSleep, oldVer, oldPreset, oldQuiet, oldOut
	})
	P = Paths{Conf: dir, Run: dir}
	engineVer = func() string { return "4.6.5" }
	Stdout = &bytes.Buffer{}
	atQuiet = true
	sleeps := 0
	timeSleep = func(int) { sleeps++ }
	p1FetchStats = func(string) string { return "" }

	// 1. Fast-fail on CAP_NET_RAW error: first fake-sni row exits immediately with log line;
	// remaining fake-sni rows are short-circuited without spawning, while tls-frag row still spawns.
	spawns := 0
	envSpawnClient = func(args []string, logFile string) (clientProc, error) {
		spawns++
		hasFS := false
		for _, a := range args {
			if a == "-fake-sni" {
				hasFS = true
			}
		}
		if hasFS && logFile != "" {
			_ = os.WriteFile(logFile, []byte("2026/12/20 20:00:00 fake-sni: wat: -fake-sni needs CAP_NET_RAW: operation not permitted\n"), 0o600)
		}
		return fakeExitedProc{}, nil
	}
	tok := Token{
		Carrier: "auto",
		Peer:    "198.51.100.7",
		Key:     "k123",
		Path:    "/wat",
		Auto:    "d=tcp:10001,tls:10002",
	}
	atPreset = "fast"
	done := autoTest(tok)
	done()
	if spawns != 1 {
		t.Fatalf("expected 1 spawn before short-circuiting CAP_NET_RAW across fast grid, got %d", spawns)
	}
	if sleeps != 0 {
		t.Fatalf("exited probe must not sleep waiting for timeout, slept %d times", sleeps)
	}
	if !strings.Contains(ar[0].Why, "CAP_NET_RAW") {
		t.Fatalf("ar[0].Why = %q, want CAP_NET_RAW error from probe log", ar[0].Why)
	}

	// 2. autoApply must keep tuned sessions/conns and clear stale fake-sni when switching to non-pool or fp variant.
	_ = os.WriteFile(filepath.Join(dir, "t.yml"), []byte("mode: client\ncarrier: tcp\npeer: 198.51.100.7:10001\nfake-sni: mci.ir\nfake-mode: rst\nsessions: 2\n"), 0o600)
	atQuiet = true
	atVerify = false
	ch := atChoice{
		Carrier: "tls",
		Peer:    "198.51.100.7:10002",
		Extra:   "fp: chrome\nsessions: 4\nconns: 16",
		Label:   "tls fp chrome",
	}
	if err := autoApply("t", ch, []string{"sessions", "conns"}); err != nil {
		t.Fatalf("autoApply: %v", err)
	}
	got := mustRead(filepath.Join(dir, "t.yml"))
	if strings.Contains(got, "fake-sni:") || strings.Contains(got, "fake-mode:") {
		t.Fatalf("autoApply kept stale fake-sni/fake-mode when switching to fp variant:\n%s", got)
	}
	if !strings.Contains(got, "sessions: 4") || !strings.Contains(got, "conns: 16") {
		t.Fatalf("autoApply wiped tuned sessions/conns:\n%s", got)
	}
}
