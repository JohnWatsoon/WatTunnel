package mgr

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const (
	x4, x6 = "198.51.100.9", "2001:db8:9::9" // the exit server
	h4, h6 = "192.0.2.77", "2001:db8:5::5"   // this one
)

// ip6Env is one entry server with tunnel "t" (YML) whose restarts and link checks are played by the test.
func ip6Env(t *testing.T, yml string, exit func(cmd string, args map[string]any) (ScepterResult, error)) (up *bool, restarts *int) {
	t.Helper()
	oldP, oldR, oldL, oldT, oldH, oldD, oldPoll, oldIP := P, ip6Restart, ip6Link, ip6Test, ip6Here, scepterDial, reversePoll, p2PublicIP
	oldOut, oldErr := Stdout, Stderr
	t.Cleanup(func() {
		P, ip6Restart, ip6Link, ip6Test, ip6Here, scepterDial, reversePoll, p2PublicIP = oldP, oldR, oldL, oldT, oldH, oldD, oldPoll, oldIP
		Stdout, Stderr = oldOut, oldErr
	})
	P.Conf, P.Run = t.TempDir(), t.TempDir()
	Stdout, Stderr = &strings.Builder{}, &strings.Builder{}
	up, restarts = new(bool), new(int)
	*up = true
	ip6Restart = func(string) error { *restarts++; return nil }
	ip6Link = func(string, int) bool { return *up }
	ip6Here = func() string { return h6 }
	p2PublicIP = func() string { return h4 }
	reversePoll = time.Millisecond
	scepterDial = func(string) (ScepterClient, error) { return ip6Exit(exit), nil }
	twinMu.Lock()
	twins["t"] = "t"
	twinMu.Unlock()
	t.Cleanup(func() { resetTwin("t") })
	if err := os.WriteFile(filepath.Join(P.Conf, "t.yml"), []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	return up, restarts
}

type ip6Exit func(cmd string, args map[string]any) (ScepterResult, error)

func (f ip6Exit) Call(cmd string, args map[string]any) (ScepterResult, error) {
	if cmd == "scepter.hello" {
		return ScepterResult{Params: map[string]any{"host": map[string]any{"ip": x4, "ip6": x6, "tunnel": "t"}}}, nil
	}
	if f == nil {
		return ScepterResult{}, errors.New("not expected: " + cmd)
	}
	return f(cmd, args)
}

func ymlOf(n string) string { return mustRead(filepath.Join(P.Conf, n+".yml")) }

// On, off: the legs that can cross IPv6 move and the others stay; off gives the same file back, byte for byte; in
// between it is still the same exit server for everything that tells servers apart by address.
func TestIPv6OnOff(t *testing.T) {
	for _, c := range []struct{ yml, on string }{
		{"mode: client\ncarrier: tls\npeer: " + x4 + ":443\nports:\n  - 1:2\n", "peer: [" + x6 + "]:443"},
		{"mode: client\ncarrier: icmp+tls+udp\npeer: " + x4 + "\npeer-icmp: " + x4 + "\npeer-tls: " + x4 + ":443\npeer-udp: " + x4 + ":53\n",
			"peer: " + x4 + "\npeer-icmp: " + x4 + "\npeer-tls: [" + x6 + "]:443\npeer-udp: [" + x6 + "]:53"},
	} {
		up, _ := ip6Env(t, c.yml, nil)
		if err := ipv6On("t", ""); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(ymlOf("t"), c.on) {
			t.Fatalf("on:\n%s\nwant %s", ymlOf("t"), c.on)
		}
		if h := PairHost("t"); h != x4 {
			t.Fatalf("on IPv6 the exit server became another one: %s", h)
		}
		if !IPv6Of("t").Link || mainHost(x6) != x4 {
			t.Fatal("the state does not say IPv6")
		}
		*up = false // off is off, linked or not
		_ = ipv6Off("t", "")
		if ymlOf("t") != c.yml || IPv6Of("t").Link {
			t.Fatalf("off left:\n%s", ymlOf("t"))
		}
	}
}

func TestIPv6NoLinkGoesBack(t *testing.T) {
	yml := "mode: client\ncarrier: tls\npeer: " + x4 + ":443\n"
	up, restarts := ip6Env(t, yml, nil)
	*up = false
	if err := ipv6On("t", ""); err == nil || !strings.Contains(err.Error(), "IPv4") {
		t.Fatalf("err = %v", err)
	}
	if ymlOf("t") != yml || IPv6Of("t").Link || *restarts != 2 {
		t.Fatalf("not back on IPv4 (restarts %d):\n%s", *restarts, ymlOf("t"))
	}
	// auto-heal's fallback leaves a tunnel on IPv6 that IPv4 does not bring up either, and says why once it does
	*up = true
	_ = ipv6On("t", x6)
	*up = false
	if err := ipv6Cmd("t", "fallback", ""); err == nil || !IPv6Of("t").Link || !strings.Contains(ymlOf("t"), x6) {
		t.Fatalf("fallback with both down: %v\n%s", err, ymlOf("t"))
	}
	*up = true
	if err := ipv6Cmd("t", "fallback", ""); err != nil || ymlOf("t") != yml || IPv6Of("t").Note == "" {
		t.Fatalf("fallback: %v\n%s", err, ymlOf("t"))
	}
}

// A carrier that is IPv4 only needs a test; when that ends on one again nothing has changed.
func TestIPv6TestsAnIPv4OnlyCarrier(t *testing.T) {
	yml := "mode: client\ncarrier: icmp\npeer: " + x4 + "\n"
	ip6Env(t, yml, nil)
	if st := IPv6Of("t"); !st.Test || st.Why != "" {
		t.Fatalf("%+v", st)
	}
	ip6Test = func(string) error { return nil }
	if err := ipv6On("t", ""); err == nil || ymlOf("t") != yml || IPv6Of("t").Link {
		t.Fatalf("a test without a result switched it on: %v", err)
	}
	ip6Test = func(n string) error {
		if tok := ip6Tok(n, Token{Peer: x4, SNI: "cdn.example.com"}); tok.Peer != x6 || tok.SNI != "" {
			t.Fatalf("the test plan has %+v", tok)
		}
		_ = SetValue(n, "carrier", "tls")
		_ = SetValue(n, "peer", JoinHP(x6, "443"))
		ip6Tidy(n)
		return nil
	}
	if err := ipv6On("t", ""); err != nil || !IPv6Of("t").Link {
		t.Fatalf("%v", err)
	}
	_ = SetValue("t", "peer", "192.0.2.1:443") // moved to another address: no longer this switch's business
	if ip6Tidy("t"); IPv6Of("t").Link || PairHost("t") != "192.0.2.1" {
		t.Fatal("a stale switch stayed")
	}
}

// The rows of a carrier test over IPv6 are the ones that can cross it.
func TestIPv6TestRows(t *testing.T) {
	ip6Env(t, "mode: client\ncarrier: tls\npeer: "+x4+":443\n", nil)
	oldPre, oldVer, oldNI := atPreset, engineVer, NI
	defer func() { atPreset, engineVer, NI = oldPre, oldVer, oldNI }()
	engineVer = func() string { return "5.0.2" }
	atPreset = "all"
	tok := Token{Peer: x6, Auto: "d=udp:1001,tcp:1002,gre,gre-tcp,ptcp:1003,spray:1004,vxlan:1005,sit;r=tcp:1006,udp:1007"}
	rows := func() (out []string) {
		autoVariants(tok)
		for _, v := range av {
			if !carrierIPv6(v.Car) {
				t.Fatalf("%s cannot cross IPv6", v.Label)
			}
			out = append(out, v.Label)
		}
		return out
	}
	if r := strings.Join(rows(), ","); !strings.Contains(r, "vxlan") || !strings.Contains(r, "tcp reverse") {
		t.Fatalf("rows: %s", r)
	}
	tok.Peer, NI.IPv6 = x4, true // a new tunnel that moves right after its test
	rows()
}

// A reverse tunnel moves on the exit server, whose config names the new address before the link is checked: only the
// answer without "pending" counts, and an exit server that went back is a failure here.
func TestIPv6Reverse(t *testing.T) {
	yml := "mode: client\ncarrier: tls\nreverse: true\npeer: " + x4 + ":443\nlisten: \":443\"\n"
	at, polls, works, known := h4, 0, true, true
	exit := func(cmd string, args map[string]any) (ScepterResult, error) {
		if cmd != "reverse.address" {
			return ScepterResult{}, errors.New(cmd)
		}
		if !known {
			return ScepterResult{Code: scepterCodeUnknownCmd}, nil
		}
		if ip, _ := args["ip"].(string); ip != "" {
			polls = 0
			if works {
				at = ip
			}
			return ScepterResult{Params: map[string]any{"ip": h4, "pending": true}}, nil
		}
		if polls++; polls < 3 {
			return ScepterResult{Params: map[string]any{"ip": h6, "pending": true}}, nil // tried, not decided
		}
		return ScepterResult{Params: map[string]any{"ip": at, "pending": false}}, nil
	}
	_, restarts := ip6Env(t, yml, exit)
	known = false
	if err := ipv6On("t", ""); err == nil || !strings.Contains(err.Error(), "5.0.2") || IPv6Of("t").Link {
		t.Fatalf("an older exit server: %v", err)
	}
	known, works = true, false
	if err := ipv6On("t", ""); err == nil || IPv6Of("t").Link || ymlOf("t") != yml {
		t.Fatalf("the exit server went back, and this side says: %v", err)
	}
	works = true
	if err := ipv6On("t", ""); err != nil || !IPv6Of("t").Link || PairHost("t") != x4 {
		t.Fatalf("on: %v", err)
	}
	if err := ipv6Off("t", ""); err != nil || at != h4 || ymlOf("t") != yml || *restarts != 0 {
		t.Fatalf("off: %v, the exit dials %s, %d restarts here", err, at, *restarts)
	}
	// auto-heal follows an exit server that went back to IPv4 by itself, and only then
	_ = ipv6On("t", "")
	if followReverse("t"); !IPv6Of("t").Link {
		t.Fatal("heal switched off a link that is on IPv6")
	}
	at = h4
	if followReverse("t"); IPv6Of("t").Link || IPv6Of("t").Note == "" || ymlOf("t") != yml {
		t.Fatalf("heal did not follow the exit server:\n%s", ymlOf("t"))
	}
}

// A switch killed during its carrier test leaves NAME.ip6 behind while the link never moved. Heal removes it, but not
// while a switch is running, and not from a tunnel that is on IPv6.
func TestHealForgetsAKilledSwitch(t *testing.T) {
	yml := "mode: client\ncarrier: icmp\npeer: " + x4 + "\n"
	ip6Env(t, yml, nil)
	ip6Test = func(n string) error {
		if healIPv6(true); runtime.GOOS == "linux" && !IPv6Of(n).Link { // the lock is a Linux one
			t.Error("heal ended a switch that is running")
		}
		if err := ipv6Cmd(n, "fallback", ""); runtime.GOOS == "linux" && err == nil {
			t.Error("two switches of one tunnel at once")
		}
		return nil
	}
	_ = ipv6On("t", "")
	setIP6Pair("t", x4, x6, "")
	if healIPv6(true); IPv6Of("t").Link || ymlOf("t") != yml {
		t.Fatalf("the switch still says IPv6:\n%s", ymlOf("t"))
	}
	_ = SetValue("t", "carrier", "tls")
	_ = SetValue("t", "peer", JoinHP(x6, "443"))
	setIP6Pair("t", x4, x6, "")
	if healIPv6(true); !IPv6Of("t").Link {
		t.Fatal("heal switched off a tunnel that is on IPv6")
	}
}

// The exit server's half: moved, checked, and back when no link comes up; the IPv4 address stays on record for auto-heal.
func TestReverseMove(t *testing.T) {
	yml := "mode: server\ncarrier: tls\nreverse: true\npeer: " + h4 + ":443\n"
	up, _ := ip6Env(t, yml, nil)
	oldSleep := timeSleep
	defer func() { timeSleep = oldSleep }()
	timeSleep = func(int) {}
	move := func(ip string) error { // a real move is its own process, and its lock ends with it
		P.Run = t.TempDir()
		return reverseMove("t", ip)
	}
	mark, back := filepath.Join(P.Conf, "t.raddr.moving"), filepath.Join(P.Conf, "t.raddr")
	os.WriteFile(mark, nil, 0o600)
	*up = false
	if err := move(h6); err == nil || ymlOf("t") != yml || fileExists(mark) || fileExists(back) {
		t.Fatalf("%v\n%s", err, ymlOf("t"))
	}
	*up = true
	if err := move(h6); err != nil || !strings.Contains(ymlOf("t"), "["+h6+"]:443") || strings.TrimSpace(mustRead(back)) != h4 {
		t.Fatalf("%v\n%s", err, ymlOf("t"))
	}
	if err := move(h4); err != nil || ymlOf("t") != yml || fileExists(back) {
		t.Fatalf("%v\n%s", err, ymlOf("t"))
	}
}
