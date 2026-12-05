package mgr

import (
	"strings"
	"testing"

	"github.com/JohnWatsoon/WatTunnel/cmd/wattun/panel"
)

// A panel set up on a domain prints that domain, not the IP; an IP or a bare word is not taken as one (4.5.2).
func TestPanelDomain(t *testing.T) {
	cfg := &panel.Config{Port: 31234, Path: "abc", ACMEName: "panel.example.com"}
	if u := panelURL(cfg); !strings.HasPrefix(u, "https://panel.example.com:31234/abc/") {
		t.Errorf("url = %s", u)
	}
	for _, d := range []string{"203.0.113.5", "localhost", "bad_name.com", ""} {
		if panelDomainOK(d) {
			t.Errorf("%q taken as a domain", d)
		}
	}
}
