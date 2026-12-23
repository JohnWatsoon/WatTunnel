package main

import (
	"encoding/json"
	"net"
	"reflect"
	"strings"
	"testing"
)

func kfTestLink() *kfLink {
	return &kfLink{id: 0xb7392ce5, entry: true, nic: "eth0", local: "192.0.2.1", remote: "192.0.2.2", echo: 4000,
		keys: [2]string{strings.Repeat("ab", 20), strings.Repeat("cd", 20)}, spi: [2]uint32{70000, 80000}}
}

func TestKFArgs(t *testing.T) {
	k := kfTestLink()
	ports := []kfPort{{443, 8443}, {80, 80}}
	trip := func(a map[string]any) (*kfLink, string, []kfPort, error) {
		b, _ := json.Marshal(a)
		var m map[string]any
		json.Unmarshal(b, &m)
		return kfParseArgs(m)
	}
	got, to, ps, err := trip(k.kfArgs(ports, true))
	if err != nil || got.id != k.id || got.keys != k.keys || got.spi != k.spi || to != k.remote || !reflect.DeepEqual(ps, ports) {
		t.Fatalf("%+v %q %v %v", got, to, ps, err)
	}
	if got, _, ps, err := trip(k.kfArgs(ports, false)); err != nil || got.keys[0] != "" || len(ps) != 2 {
		t.Fatalf("ports only: %+v %v %v", got, ps, err)
	}
	// the arguments end up in commands: nothing but numbers and hex may pass
	for name, bad := range map[string]func(map[string]any){
		"key with a command": func(a map[string]any) { a["keys"] = []string{k.keys[0][:38] + "\nx", k.keys[1]} },
		"short key":          func(a map[string]any) { a["keys"] = []string{"ab", k.keys[1]} },
		"same keys":          func(a map[string]any) { a["keys"] = []string{k.keys[0], k.keys[0]} },
		"port 0":             func(a map[string]any) { a["ports"] = [][]int{{0, 80}} },
		"port 65536":         func(a map[string]any) { a["ports"] = [][]int{{80, 65536}} },
		"fraction":           func(a map[string]any) { a["ports"] = [][]float64{{80, 80.5}} },
		"text id":            func(a map[string]any) { a["id"] = "1; reboot" },
		"spi 0":              func(a map[string]any) { a["spi"] = []int{0, 1} },
	} {
		a := k.kfArgs(ports, true)
		bad(a)
		if _, _, _, err := trip(a); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestKFRules(t *testing.T) {
	e := kfTestLink()
	x := *e
	x.entry, x.local, x.remote = false, e.remote, e.local
	if e.dev() != "wtkcb7392ce5" || x.dev() != "wtksb7392ce5" || len(e.dev()) > 15 {
		t.Fatal(e.dev(), x.dev())
	}
	if a, b := net.ParseIP(e.inner(0)), net.ParseIP(e.inner(1)); a == nil || b == nil || a.Equal(b) || e.inner(1) != x.inner(1) {
		t.Fatal(e.inner(0), e.inner(1))
	}
	// what one end sends with, the other receives with
	for _, s := range []string{"src 192.0.2.1 dst 192.0.2.2 proto esp spi 70000", "src 192.0.2.2 dst 192.0.2.1 proto esp spi 80000"} {
		if !strings.Contains(e.ipAdd(), s) || !strings.Contains(x.ipAdd(), s) {
			t.Errorf("no %q on both ends", s)
		}
	}
	ports := []kfPort{{443, 8443}, {444, 8443}}
	if r := e.chains(ports, false); strings.Contains(r, "DNAT --to") {
		t.Error("a path that is down still takes new connections:\n", r)
	}
	if r := x.chains(ports, true); strings.Count(r, "--sport 8443") != 1 || !strings.Contains(r, "--dport 444 -j DNAT --to-destination 127.0.0.1:8443") {
		t.Error("two public ports of one service:\n", r)
	}
	bytes, pkts := kfCounters(`-N wtksb7392ce5
-A wtksb7392ce5 -i wtksb7392ce5 -p tcp -m tcp --dport 8443 -m conntrack --ctstate DNAT -c 10 1000 -j ACCEPT
-A wtksb7392ce5 -d 10.1.2.3/32 -p tcp -m tcp --sport 8443 -c 7 90000 -j RETURN
-A wtksb7392ce5 -i wtksb7392ce5 -p udp -m udp --dport 4000 -c 99 99999 -j ACCEPT
-A wtksb7392ce5 -i wtksb7392ce5 -c 5 500 -j DROP`)
	if len(bytes) != 1 || bytes[8443] != [2]int64{1000, 90000} || pkts[8443] != [2]int64{10, 7} {
		t.Error(bytes, pkts)
	}
	save := `*filter
:INPUT ACCEPT [1:2]
:wtkcb7392ce5 - [0:0]
:wtkc00000001 - [0:0]
-A INPUT -i wtkcb7392ce5 -j wtkcb7392ce5
-A INPUT -i wtkc00000001 -j wtkc00000001
-A INPUT -p tcp -m comment --comment "my rule" -j ACCEPT
-A wtkcb7392ce5 -j DROP
COMMIT
`
	want := "*filter\n-D INPUT -i wtkcb7392ce5 -j wtkcb7392ce5\n-F wtkcb7392ce5\n-X wtkcb7392ce5\nCOMMIT\n"
	if got := kfUnhook(save, e.dev()); got != want {
		t.Errorf("got %q", got)
	}
	if got := kfUnhook(save, "wtkc00000002"); got != "" {
		t.Errorf("nothing to remove, got %q", got)
	}
}
