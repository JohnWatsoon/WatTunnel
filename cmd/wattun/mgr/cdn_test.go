package mgr

import (
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/JohnWatsoon/WatTunnel/wat"
)

func TestCDNPure(t *testing.T) {
	got := cdnPickEdges([]string{"104.16.0.1", "104.16.0.2", "172.64.0.1", "104.16.0.3", "188.114.96.1"})
	if want := []string{"104.16.0.1", "172.64.0.1", "188.114.96.1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("one per /24: %v", got)
	}
	if got := cdnPickEdges([]string{"104.16.0.1", "104.16.0.2", "104.16.0.3", "104.16.0.4"}); len(got) != 3 || got[2] != "104.16.0.3" {
		t.Errorf("fill up in order: %v", got)
	}
	if got := cdnPickEdges([]string{"2606:4700:3030::1", "2606:4700:3030::2", "2a06:98c1:3121::7"}); got[1] != "2a06:98c1:3121::7" {
		t.Errorf("v6 /48: %v", got)
	}
	if s := cdnPeerList([]string{"1.2.3.4", "2606:4700::1"}, "443"); s != "1.2.3.4:443,[2606:4700::1]:443" {
		t.Errorf("peer list: %s", s)
	}
	raw := `{"alive":true,"edges":[{"addr":"1.2.3.4:443","up":true},{"addr":"[2606:4700::1]:443","up":true},{"addr":"5.6.7.8:443","up":false}]}`
	if got := cdnParseEdges(raw); !reflect.DeepEqual(got, []string{"1.2.3.4", "2606:4700::1"}) {
		t.Errorf("edges: %v", got)
	}
	v := variant{Peer: "1.2.3.4:443,5.6.7.8:443", FP: "chrome", ECH: "auto"}
	if d := cdnDesc(v); d != "chrome fingerprint, ECH (hidden domain), 2 Cloudflare edges" {
		t.Errorf("desc: %s", d)
	}
	if d := cdnDesc(variant{Peer: "x.example:443"}); d != "default settings" {
		t.Errorf("desc default: %s", d)
	}
	if a := probeArgs(variant{SNI: "d.io", FP: "chrome", Frag: "0", FS: "mci.ir", FM: "rst", X: "-conns=4"}); !reflect.DeepEqual(a,
		[]string{"-sni", "d.io", "-host", "d.io", "-fp", "chrome", "-fake-sni", "mci.ir", "-fake-mode", "rst", "-conns=4"}) {
		t.Errorf("probeArgs: %v", a)
	}
}

// testECHList builds a syntactically valid base64 ECHConfigList accepted by wat.ParseECHFlag.
func testECHList() string {
	body := []byte("0123456789abcdef01234567")
	buf := make([]byte, 2+len(body))
	binary.BigEndian.PutUint16(buf[:2], uint16(len(body)))
	copy(buf[2:], body)
	return base64.StdEncoding.EncodeToString(buf)
}

func TestParseHTTPSRecordAndSeedECHCache(t *testing.T) {
	ech := testECHList()

	// dig +short HTTPS format
	digOut := `1 . alpn="h3,h2" ipv4hint=104.21.1.2,172.67.1.2 ech=` + ech + ` ipv6hint=2606:4700::1`
	ips, gotECH := parseHTTPSRecord(digOut)
	if want := []string{"104.21.1.2", "172.67.1.2"}; !reflect.DeepEqual(ips, want) {
		t.Fatalf("dig ips = %v, want %v", ips, want)
	}
	if gotECH != ech {
		t.Fatalf("dig ech = %q, want %q", gotECH, ech)
	}

	// DNS-JSON format with escaped quotes around ech value
	jsonOut := `{"Answer":[{"data":"1 . alpn=\"h2\" ipv4hint=104.21.1.2 ech=\"` + ech + `\""}]}`
	ips2, gotECH2 := parseHTTPSRecord(jsonOut)
	if want := []string{"104.21.1.2"}; !reflect.DeepEqual(ips2, want) || gotECH2 != ech {
		t.Fatalf("json parse = (%v, %q), want (%v, %q)", ips2, gotECH2, want, ech)
	}

	// cdnExtra writes ech-cache for ladder too (without hidden disk side effects); cdnSeedECHCache writes the cache file
	oldConf, oldLast, oldVer := P.Conf, csLast, engineVer
	P.Conf = t.TempDir()
	csLast = cdnScanRes{ECH: ech}
	engineVer = func() string { return "4.6.1" }
	t.Cleanup(func() { P.Conf, csLast, engineVer = oldConf, oldLast, oldVer })

	var outECH string
	lines := cdnExtra("cf1", variant{SNI: "CDN.Example.com", FP: "chrome", ECH: "ladder"}, &outECH)
	if outECH != "ladder" {
		t.Fatalf("outECH = %q, want ladder", outECH)
	}
	wantCache := filepath.Join(P.Conf, "cf1.ech")
	if !strings.Contains(strings.Join(lines, "\n"), "ech-cache: "+wantCache) {
		t.Fatalf("cdnExtra missing ech-cache for ladder: %v", lines)
	}
	if _, err := os.Stat(wantCache); err == nil {
		t.Fatal("cdnExtra must stay pure and not write files itself")
	}
	if !cdnSeedECHCache(wantCache, "CDN.Example.com", csLast.ECH) {
		t.Fatal("cdnSeedECHCache returned false")
	}
	raw, err := os.ReadFile(wantCache)
	if err != nil {
		t.Fatalf("seeded cache not written: %v", err)
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 2 || fields[0] != "cdn.example.com" || fields[1] != ech {
		t.Fatalf("seeded cache = %q, want %q", string(raw), "cdn.example.com "+ech)
	}
	if mode, _, err := wat.ParseECHFlag(fields[1]); err != nil || mode != "static" {
		t.Fatalf("seeded ECH invalid: %q %v", mode, err)
	}
}

func TestDirectCDNTokenUsesDomainAndCFPorts(t *testing.T) {
	// scepterCreatedTokenHost uses the CDN domain override as peer host for direct CDN carriers, not Kharej's raw IP,
	// while scepterCreatedToken keeps Kharej's IP when params["sni"] is only a TLS SNI disguise.
	oldConf := P.Conf
	P.Conf = t.TempDir()
	t.Cleanup(func() { P.Conf = oldConf })
	os.WriteFile(filepath.Join(P.Conf, "pair1.yml"), []byte("mode: client\npeer: 198.51.100.7:4443\n"), 0o600)

	p := map[string]any{"carrier": "wss", "key": "secretkey", "listen_port": float64(2083), "path": "/api/abc", "allow": "443"}
	tokStr := scepterCreatedTokenHost("pair1", p, map[string]string{"sni": "cdn.example.com"}, "cdn.example.com")
	tok, err := ReadToken(tokStr)
	if err != nil {
		t.Fatalf("ReadToken: %v (%q)", err, tokStr)
	}
	if tok.Peer != "cdn.example.com:2083" || tok.SNI != "cdn.example.com" {
		t.Fatalf("direct CDN token peer=%q sni=%q, want cdn.example.com:2083 / cdn.example.com", tok.Peer, tok.SNI)
	}

	// Non-CDN carrier (or spoofed SNI with empty override) still dials Kharej's raw IP
	pTCP := map[string]any{"carrier": "tcp", "key": "secretkey", "listen_port": float64(15432), "allow": "443"}
	tokTCP, err := ReadToken(scepterCreatedToken("pair1", pTCP, map[string]string{}))
	if err != nil || tokTCP.Peer != "198.51.100.7:15432" {
		t.Fatalf("direct tcp token = %+v %v", tokTCP, err)
	}

	// cfRemotePorts returns Cloudflare pools for CDN carriers and nil otherwise
	if ps := cfRemotePorts("wss"); len(ps) != len(cfHTTPSPorts) {
		t.Fatalf("cfRemotePorts(wss) = %v", ps)
	}
	if ps := cfRemotePorts("ws"); len(ps) != len(cfHTTPPorts) {
		t.Fatalf("cfRemotePorts(ws) = %v", ps)
	}
	if ps := cfRemotePorts("tcp"); ps != nil {
		t.Fatalf("cfRemotePorts(tcp) = %v, want nil", ps)
	}
}
