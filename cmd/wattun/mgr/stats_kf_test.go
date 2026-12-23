package mgr

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestKernFwdText(t *testing.T) {
	for in, want := range map[string][2]string{
		`null`:                         {"", ""},
		`{"state":"on","ports":[443]}`: {"on, 1 port", ""},
		`{"state":"on","ports":[80,443],"tunnel":{"9000":"has a limit","8443":"has a limit"}}`:     {"on, 2 ports", "on the normal tunnel: port 8443 has a limit, port 9000 has a limit"},
		`{"state":"off","ports":null,"reason":"the exit server needs 5.0.0 or newer","tunnel":{}}`: {"off", "the exit server needs 5.0.0 or newer"},
	} {
		var v any
		if err := json.Unmarshal([]byte(in), &v); err != nil {
			t.Fatal(err)
		}
		if a, b := KernFwdText(v); a != want[0] || b != want[1] {
			t.Errorf("%s: %q %q", in, a, b)
		}
	}
}

func TestDropLiveRules(t *testing.T) {
	const own = `*filter
:INPUT ACCEPT [0:0]
-A INPUT -p tcp --dport 22 -j ACCEPT
COMMIT
`
	live := strings.Replace(own, "COMMIT", `:wtkcb7392ce5 - [0:0]
-A INPUT -i wtkcb7392ce5 -j wtkcb7392ce5
-A FORWARD -i eth0 -m comment --comment wattun-kf-guard -j DROP
-A OUTPUT -p tcp -m comment --comment wattun-ptcp -j DROP
COMMIT`, 1)
	if got := dropLiveRules(live); got != own {
		t.Errorf("got:\n%s", got)
	}
}
