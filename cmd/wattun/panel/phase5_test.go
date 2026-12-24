package panel

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestBackupSealRoundTrip(t *testing.T) {
	raw := tgz(t, "wattun/a.yml")
	sealed, err := sealBackup(raw, "correct horse battery")
	if err != nil || bytes.Contains(sealed, raw[10:]) {
		t.Fatalf("seal: %v", err)
	}
	if _, err := openBackup(sealed, ""); err != errNeedPass {
		t.Fatalf("no passphrase: %v", err)
	}
	if _, err := openBackup(sealed, "wrong passphrase!"); err == nil {
		t.Fatal("wrong passphrase opened it")
	}
	if got, err := openBackup(sealed, "correct horse battery"); err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("open: %v", err)
	}
	if got, _ := openBackup(raw, ""); !bytes.Equal(got, raw) {
		t.Fatal("a plain backup must pass through")
	}
}

func TestRestorePreviewMasksSecrets(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.yml"), []byte("mode: client\npeer: 1.2.3.4:443\nkey: OLDSECRET\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "a.key"), []byte("old"), 0o600)
	os.WriteFile(filepath.Join(dir, "b.yml"), []byte("mode: client\n"), 0o600)
	files := map[string][]byte{
		"wattun/a.yml": []byte("mode: client\npeer: 5.6.7.8:443\nkey: NEWSECRET\n"),
		"wattun/a.key": []byte("new"),
		"wattun/c.yml": []byte("mode: server\n"),
	}
	diff, kept := preview(files, dir)
	got := map[string]fileDiff{}
	for _, d := range diff {
		got[d.File] = d
	}
	if got["a.yml"].Status != "changed" || got["a.key"].Status != "secret" || got["c.yml"].Status != "new" || len(got["a.key"].Diff) != 0 {
		t.Fatalf("%+v", diff)
	}
	all := fmt.Sprint(got["a.yml"].Diff)
	if strings.Contains(all, "SECRET") || !strings.Contains(all, "5.6.7.8") {
		t.Fatalf("diff: %s", all)
	}
	if len(kept) != 1 || kept[0] != "b.yml" {
		t.Fatalf("kept %v", kept)
	}
}

func TestEncryptedRestoreNeedsPassphrase(t *testing.T) {
	s, _ := newTestServer(t, "")
	ck := signIn(t, s, "")
	top := filepath.Base(s.dataDir) // newTestServer keeps panel.conf in dataDir
	sealed, _ := sealBackup(tgz(t, top+"/a.yml"), "correct horse battery")
	b64 := base64.StdEncoding.EncodeToString(sealed)
	if w := do(s, "POST", api+"restore/preview", `{"data":"`+b64+`"}`, xr, ck); w.Code != 400 || !strings.Contains(w.Body.String(), "passphrase") {
		t.Fatalf("no passphrase: %d %s", w.Code, w.Body)
	}
	if w := do(s, "POST", api+"restore/preview", `{"data":"`+b64+`","passphrase":"correct horse battery"}`, xr, ck); w.Code != 200 || !strings.Contains(w.Body.String(), `"a.yml"`) {
		t.Fatalf("with passphrase: %d %s", w.Code, w.Body)
	}
}

func TestPanelPortRules(t *testing.T) {
	if checkPort(8443, 30000) == nil || checkPort(443, 30000) == nil || checkPort(70000, 30000) == nil {
		t.Fatal("a common or invalid port passed")
	}
	if checkPort(30000, 30000) != nil {
		t.Fatal("the current port must always pass")
	}
	if p := randomPort(); p < 20000 || p >= 60000 || commonPorts[p] {
		t.Fatalf("random port %d", p)
	}
}

func TestNewerVersion(t *testing.T) {
	for _, c := range [][3]string{{"3.6.10", "3.6.9", "y"}, {"3.6.0", "3.6.0", ""}, {"3.5.9", "3.6.0", ""}, {"4.0", "3.9.9", "y"}} {
		if newer(c[0], c[1]) != (c[2] == "y") {
			t.Fatalf("%v", c)
		}
	}
}

func TestDeleteAlsoOnKharej(t *testing.T) {
	fakePaired, fakeCalls = true, nil
	setFakeKharej([]Kharej{{Host: "1.2.3.4", Via: []string{"t1"}, Online: true}})
	defer func() { fakePaired = false; setFakeKharej(nil) }()
	sec := NewTOTPSecret()
	s, _ := newTestServer(t, sec)
	s.kh = fakeBE{}.Kharej()
	ck := signIn(t, s, codeAt(sec, time.Now()))
	body := fmt.Sprintf(`{"password":"correct horse battery","code":%q,"confirm":"t1","kharej":"t1"}`, codeAt(sec, time.Now().Add(30*time.Second)))
	if w := do(s, "POST", api+"tunnels/t1/delete", body, xr, ck); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if len(fakeCalls) == 0 || fakeCalls[0] != "kharej tunnel.delete" {
		t.Fatalf("The exit server delete must run first: %v", fakeCalls)
	}
}

// An unpaired tunnel here (made by the panel on both sides) still deletes its Kharej half: found by name.
func TestDeleteUnpairedAlsoOnKharej(t *testing.T) {
	fakeCalls = nil
	setFakeKharej([]Kharej{{Host: "1.2.3.4", Via: []string{"lnk"}, Link: "lnk", Online: true, Tunnels: []RemoteTunnel{{Name: "t1"}}}})
	defer setFakeKharej(nil)
	sec := NewTOTPSecret()
	s, _ := newTestServer(t, sec)
	s.kh = fakeBE{}.Kharej()
	ck := signIn(t, s, codeAt(sec, time.Now()))
	body := fmt.Sprintf(`{"password":"correct horse battery","code":%q,"kharej":"t1"}`, codeAt(sec, time.Now().Add(30*time.Second)))
	if w := do(s, "POST", api+"tunnels/t1/delete", body, xr, ck); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if len(fakeCalls) == 0 || fakeCalls[0] != "kharej tunnel.delete" {
		t.Fatalf("The exit half must be deleted: %v", fakeCalls)
	}
}

func TestKharejTunnelAction(t *testing.T) {
	fakePaired, fakeCalls = true, nil
	setFakeKharej([]Kharej{{Host: "1.2.3.4", Via: []string{"t1"}, Online: true}})
	defer func() { fakePaired = false; setFakeKharej(nil) }()
	s, _ := newTestServer(t, "")
	s.kh = fakeBE{}.Kharej()
	ck := signIn(t, s, "")
	if w := do(s, "POST", api+"kharej/1.2.3.4/tunnel", `{"name":"k1","action":"restart"}`, xr, ck); w.Code != 200 || len(fakeCalls) != 1 {
		t.Fatalf("%d %s %v", w.Code, w.Body, fakeCalls)
	}
}

func TestGeoRefreshCachesAndSkips(t *testing.T) {
	s, c := newTestServer(t, "")
	s.kh = []Kharej{{Host: "198.51.100.7"}, {Host: "10.0.0.5"}}
	now := time.Now()
	s.geoRefresh(now)
	g := s.geoAll()
	if g["203.0.113.9"].CC != "IR" || len(g) != 1 {
		t.Fatalf("geo = %v", g)
	}
	if s.geo.tried["198.51.100.7"].IsZero() || !s.geo.tried["10.0.0.5"].IsZero() {
		t.Fatal("a failed lookup is remembered, a private address is never asked")
	}
	s2 := New(c, fakeBE{}, s.dataDir) // the answer survives a restart
	if s2.geoAll()["203.0.113.9"].City != "Tehran" {
		t.Fatal("geo.json not reloaded")
	}
}

// The carrier switch and bond endpoints: labels and modes are checked before any manager command runs.
func TestUseAndBondValidation(t *testing.T) {
	s, _ := newTestServer(t, "")
	ck := signIn(t, s, "")
	for _, c := range []struct {
		path, body string
		want       int
	}{
		{"tunnels/t1/use", `{"labels":["tcp :443"]}`, 200},
		{"tunnels/t1/use", `{"labels":["tcp :443","udp :51820"]}`, 200},
		{"tunnels/t1/use", `{"labels":[]}`, 400},
		{"tunnels/t1/use", `{"labels":["tcp;rm -rf /"]}`, 400},
		{"tunnels/nope/use", `{"labels":["tcp :443"]}`, 400},
		{"tunnels/t1/bond-mode", `{"mode":"balanced"}`, 400}, // t1 has one carrier
		{"tunnels/t1/bond-mode", `{"mode":"fastest"}`, 400},
		{"tunnels/t1/mute", `{"path":"udp","mute":true}`, 200},
		{"tunnels/t1/mute", `{"path":"udp\nx","mute":true}`, 400},
		{"tunnels/t1/retest", `{"pick":"bond","test":"fast"}`, 200},
		{"tunnels/t1/retest", `{"pick":"all"}`, 400},
	} {
		if w := do(s, "POST", api+c.path, c.body, xr, ck); w.Code != c.want {
			t.Errorf("%s %s: %d %s", c.path, c.body, w.Code, w.Body)
		}
	}
	if w := do(s, "GET", api+"tunnels/t1/paths", "", xr, ck); w.Code != 200 || !strings.Contains(w.Body.String(), `"muted":true`) {
		t.Fatalf("paths: %d %s", w.Code, w.Body)
	}
}

// TestThroughputHistory: the chart reads the server's per-minute totals, not the page's visit (field report
// 2026-12-04). A minute with no traffic reads 0; moved sums the window.
func TestThroughputHistory(t *testing.T) {
	s, _ := newTestServer(t, "")
	ck := signIn(t, s, "")
	now := time.Now()
	s.tr.mark(now.Add(-10*time.Minute), 0, 0)
	s.tr.add("a", 6000, 600, 60, now.Add(-5*time.Minute))
	s.tr.add("b", 6000, 0, 60, now.Add(-5*time.Minute))
	w := do(s, "GET", api+"throughput?h=1", "", xr, ck)
	var j struct {
		Points    [][3]float64 `json:"points"`
		MovedDown float64      `json:"moved_down"`
		MovedUp   float64      `json:"moved_up"`
		PeakDown  float64      `json:"peak_down"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &j) != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if j.MovedDown != 12000 || j.MovedUp != 600 || len(j.Points) != 2 {
		t.Fatalf("moved %v/%v points %v", j.MovedDown, j.MovedUp, j.Points)
	}
	if j.Points[0][1] != 0 || j.Points[1][1] != 200 || j.PeakDown != 200 { // 12000 bytes over one minute
		t.Fatalf("rates %v peak %v", j.Points, j.PeakDown)
	}
}

// meterBE counts the bytes a test puts in; a tunnel in "dead" does not answer.
type meterBE struct {
	fakeBE
	in   map[string]float64
	dead map[string]bool
	from map[string]string
}

func (b meterBE) Tunnels() []Tunnel {
	return []Tunnel{{Name: "a", Role: "Iran", Active: true}, {Name: "b", Role: "Iran", Active: true}}
}
func (b meterBE) Stats(n string) (Counters, bool) {
	return Counters{Alive: true, BytesIn: b.in[n], PktsOut: b.in[n], From: b.from[n]}, !b.dead[n]
}

// TestHelperMissesOneAnswer: the numbers of a tunnel with helpers are the sum of what its processes moved in their whole
// life. When one misses an answer the sum falls and then comes back, and that is not traffic.
func TestHelperMissesOneAnswer(t *testing.T) {
	s, _ := newTestServer(t, "")
	be := meterBE{in: map[string]float64{}, dead: map[string]bool{}, from: map[string]string{}}
	s.be = be
	at := time.Now().Truncate(time.Hour).Add(-30 * time.Minute)
	for _, x := range []struct {
		from string
		in   float64
	}{{"main helper", 5e11}, {"main helper", 5e11 + 1000}, {"main", 3000}, {"main", 4000}, {"main helper", 5e11 + 5000}, {"main helper", 5e11 + 6000}} {
		at = at.Add(time.Second)
		be.in["a"], be.from["a"] = x.in, x.from
		s.sample(at)
	}
	if r := s.tr.perTunnel(at.Add(-time.Minute), at)["a"]; len(r) != 1 || r[0][3] != 1000 {
		t.Errorf("fastest moment: %v, want 1000 B/s", r)
	}
	if n := len(s.lossW["a"]); n != 2 {
		t.Errorf("the loss is counted over %d answers, want the 2 since the helper came back", n)
	}
}

// TestThroughputPeak: a day is drawn as averages of many minutes, so the fastest moment is kept next to them. The owner
// saw 7.5 MB/s in the 5 minute view and "Peak 2.3" for the whole day (2026-12-24).
func TestThroughputPeak(t *testing.T) {
	s, _ := newTestServer(t, "")
	ck := signIn(t, s, "")
	be := meterBE{in: map[string]float64{}, dead: map[string]bool{}}
	s.be = be
	at := time.Now().Truncate(quarter).Add(-30 * time.Minute)
	tick := func(secs, a, b float64) {
		at = at.Add(time.Duration(secs * float64(time.Second)))
		be.in["a"] += a
		be.in["b"] += b
		s.sample(at)
	}
	tick(1, 0, 0)
	tick(1, 1000, 1000)
	tick(1, 9000, 500) // the fastest second: 9000 on a, 9500 on both
	tick(1, 1000, 3000)
	be.dead["a"] = true // no answer for 9 s, then 20000 bytes at once: 2000 a second, not 20000
	for range 9 {
		tick(1, 2000, 0)
	}
	be.dead["a"] = false
	tick(1, 2000, 0)

	near := func(got, want float64) bool { return got > want*.99 && got < want*1.01 }
	check := func(when string) {
		for _, h := range []string{"1", "24"} {
			w := do(s, "GET", api+"throughput?h="+h, "", xr, ck)
			var j struct {
				Points  [][]float64
				Tunnels map[string][][]float64
				Peak    float64 `json:"peak_down"`
			}
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &j) != nil {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
			top := func(rows [][]float64) (m float64) {
				for _, r := range rows {
					if len(r) != 5 {
						t.Fatalf("%s, %s h: a point is [time, down, up, fastest down, fastest up]: %v", when, h, r)
					}
					m = max(m, r[3])
				}
				return m
			}
			if a, b, all := top(j.Tunnels["a"]), top(j.Tunnels["b"]), top(j.Points); !near(a, 9000) || !near(b, 3000) || !near(all, 9500) || !near(j.Peak, 9500) {
				t.Errorf("%s, %s h: fastest a %v, b %v, both %v, peak_down %v; want 9000, 3000, 9500, 9500", when, h, a, b, all, j.Peak)
			}
		}
	}
	check("live")
	s.tr.saved = time.Time{}
	s.tr.mark(at, 0, 0)
	s.tr = newTraffic(s.dataDir)
	check("after a restart")
}

// A history file of an older version has no fastest moments: its averages stand in for them.
func TestThroughputOldFile(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	m := now.Add(-5 * time.Minute).Truncate(time.Minute).Unix()
	old := fmt.Sprintf(`{"Hour":%d,"Cur":{},"Min":{"%d":[6000,600]},"Fine":{"a":{"%d":[6000,600]}},"Coarse":{"a":{}}}`, now.Truncate(time.Hour).Unix(), m, m)
	if err := os.WriteFile(filepath.Join(dir, "traffic.jsonl.cur"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	r := newTraffic(dir).perTunnel(now.Add(-time.Hour), now)["a"]
	if len(r) != 1 || r[0][1] != 100 || r[0][2] != 10 || r[0][3] != 100 || r[0][4] != 10 {
		t.Fatalf("%v", r)
	}
}

// An older version wrote a row without an action when a read from an exit server failed; one such row kept the Activity
// page on its grey placeholder for good (2026-12-24).
func TestAuditLeavesOutReads(t *testing.T) {
	s, _ := newTestServer(t, "")
	ck := signIn(t, s, "")
	rows := `{"t":1,"user":"owner","ip":"::1","action":"start","target":"a","result":"ok"}
{"t":2,"user":"owner","ip":"::1","action":"","target":"203.0.113.9","result":"no answer"}
`
	if err := os.WriteFile(filepath.Join(s.dataDir, "audit.jsonl"), []byte(rows), 0o600); err != nil {
		t.Fatal(err)
	}
	w := do(s, "GET", api+"audit", "", xr, ck)
	if w.Code != 200 || strings.Contains(w.Body.String(), `"action":""`) || !strings.Contains(w.Body.String(), `"action":"start"`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

// Visiting /api/me wakes the exit-server & geo pollers right away and checks for a new WatTunnel release in
// the background, pushing an SSE refresh event so the update banner appears without a manual refresh (4.5.7).
func TestVisitTriggersVersionAndWakesPollers(t *testing.T) {
	s, _ := newTestServer(t, "")
	ck := signIn(t, s, "")
	ch := s.hub.sub()
	defer s.hub.unsub(ch)

	w := do(s, "GET", api+"me", "", nil, ck)
	if w.Code != 200 {
		t.Fatalf("me: %d %s", w.Code, w.Body)
	}
	select {
	case <-s.khWake:
	default:
		t.Error("/api/me must wake pollKharej immediately")
	}
	select {
	case <-s.geoWake:
	default:
		t.Error("/api/me must wake pollGeo immediately")
	}
	select {
	case msg := <-ch:
		if !strings.Contains(string(msg), `"refresh":true`) {
			t.Errorf("SSE message = %s, want refresh:true", msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SSE refresh after version check on visit")
	}
	if got := s.latestVersion(); got != "9.9.9" {
		t.Fatalf("latestVersion = %q, want 9.9.9", got)
	}
	if s.ovSeq.Load() == 0 {
		t.Fatal("ovSeq must advance when latestVersion changes")
	}
}

// syncKharej wakes pollGeo and pushes an SSE refresh frame as soon as a newly paired exit server appears (4.5.7).
func TestSyncKharejWakesGeoAndNotifiesSSE(t *testing.T) {
	setFakeKharej([]Kharej{{Host: "95.182.93.101", Via: []string{"pair"}, Online: true, Version: "4.5.7"}})
	defer setFakeKharej(nil)
	s, _ := newTestServer(t, "")
	ch := s.hub.sub()
	defer s.hub.unsub(ch)

	s.syncKharej()
	select {
	case <-s.geoWake:
	default:
		t.Error("syncKharej must wake pollGeo when an unplaced exit server appears")
	}
	select {
	case msg := <-ch:
		if !strings.Contains(string(msg), `"refresh":true`) {
			t.Errorf("SSE message = %s, want refresh:true", msg)
		}
	case <-time.After(time.Second):
		t.Fatal("syncKharej must notify open browsers via SSE when exit servers change")
	}
}

// geoRefresh must return false while any exit server is still unplaced (so pollGeo retries quickly instead of
// sleeping 2 minutes) and must bump ovSeq when any location resolves (4.5.7).
func TestGeoRefreshTracksExitServersAndNotifies(t *testing.T) {
	s, _ := newTestServer(t, "")
	s.kh = []Kharej{{Host: "198.51.100.7"}} // fakeBE fails lookup for this IP, succeeds for 203.0.113.9
	allPlaced := s.geoRefresh(time.Now())
	if allPlaced {
		t.Fatal("geoRefresh returned true even though exit server 198.51.100.7 has no location yet")
	}
	if s.ovSeq.Load() == 0 {
		t.Fatal("geoRefresh must bump ovSeq when a location resolves")
	}
}

func TestApiAllowPorts(t *testing.T) {
	fakeCalls = nil
	s, _ := newTestServer(t, "")
	ck := signIn(t, s, "")
	if w := do(s, "POST", api+"tunnels/t1/allow-ports", `{}`, xr, ck); w.Code != 200 {
		t.Fatalf("allow-ports: %d %s", w.Code, w.Body)
	}
	if !slices.Contains(fakeCalls, "allow-ports t1") {
		t.Fatalf("fakeCalls = %v, want allow-ports t1", fakeCalls)
	}
	if w := do(s, "POST", api+"tunnels/missing/allow-ports", `{}`, xr, ck); w.Code != 404 {
		t.Fatalf("missing tunnel: %d %s", w.Code, w.Body)
	}
}

// 4.6.3: viaOfExcept routes tunnel.delete / stop / restart around the tunnel being acted on when a sibling
// channel (or pairing link) exists to the same exit server, preventing Kharej refuseSelf errors.
func TestViaOfExceptAvoidsTargetTunnel(t *testing.T) {
	s, _ := newTestServer(t, "")
	s.kh = []Kharej{{
		Host:   "203.0.113.9",
		Online: true,
		Via:    []string{"t1", "t2"},
		Twins:  map[string]string{"t1": "t1-r", "t2": "t2"},
	}}
	// t1 is active in fakeBE; add a second active tunnel via viaOfExcept check against fakeBE's t1 and t2.
	// fakeBE has t1 (Active:true) and t2 (Active:false) — verify link preference and fallback when only t1 is active.
	if via, _, _ := s.viaOfExcept("203.0.113.9", "t1", "t1-r"); via != "t1" {
		t.Fatalf("single active fallback via = %q, want t1", via)
	}
	s.kh[0].Link = "link-kh"
	s.kh[0].Via = []string{"t1", "link-kh"}
	if via, _, _ := s.viaOfExcept("203.0.113.9", "t1", "t1-r"); via != "link-kh" {
		t.Fatalf("link channel via = %q, want link-kh", via)
	}
}

type l2tpv3BE struct{ fakeBE }

func (l2tpv3BE) Tunnels() []Tunnel {
	return []Tunnel{{Name: "l2", Role: "Iran", Carrier: "l2tpv3", Active: true, Paired: true}}
}

func TestPanelRejectsAddRevOnShapedCarrier(t *testing.T) {
	s, _ := newTestServer(t, "")
	s.be = l2tpv3BE{}
	ck := signIn(t, s, "")
	w := do(s, "POST", api+"tunnels/l2/tool", `{"op":"addrev","carrier":"tls"}`, xr, ck)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "l2tpv3") {
		t.Fatalf("addrev on l2tpv3 = %d %s, want 400 mentioning l2tpv3", w.Code, w.Body)
	}
}

// The job list says how each job ended and for which tunnel, and never carries a token.
func TestJobListOutcome(t *testing.T) {
	j := newJobs(t.TempDir())
	id, err := j.do("speedtest", "Speed test of a", "owner", func(say func(string, ...any)) error {
		say("down: 12.00 MB/s in 0.8 s")
		say("RESULT=12.00/9.00")
		say("TOKEN=wat1:secret")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	j.tag(id, "a")
	for i := 0; j.isRunning(id) && i < 200; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	l := j.list()
	if len(l) != 1 || l[0].Tunnel != "a" || l[0].Ended == 0 || l[0].Last != "down: 12.00 MB/s in 0.8 s" ||
		l[0].Result["RESULT"] != "12.00/9.00" || l[0].Result["TOKEN"] != "" || l[0].Log != nil {
		t.Fatalf("%+v", l)
	}
}

// One tunnel's chart: minutes for an hour, quarter hours for a day, both still there after a restart.
func TestTrafficPerTunnel(t *testing.T) {
	dir := t.TempDir()
	tr := newTraffic(dir)
	now := time.Now().Truncate(quarter).Add(5 * time.Minute)
	tr.add("a", 6e6, 6e5, 60, now.Add(-20*time.Hour))
	tr.add("a", 6e7, 6e6, 60, now.Add(-10*time.Minute))
	tr.saved = time.Time{}
	tr.add("b", 60, 60, 60, now.Add(-10*time.Minute))
	tr = newTraffic(dir)
	h := tr.perTunnel(now.Add(-time.Hour), now)
	if len(h["a"]) != 1 || h["a"][0][1] != 1e6 || h["b"][0][2] != 1 {
		t.Fatalf("hour: %v", h)
	}
	if d := tr.perTunnel(now.Add(-24*time.Hour), now); len(d["a"]) != 2 {
		t.Fatalf("day: %v", d)
	}
}

func TestOutageList(t *testing.T) {
	w := newWatchdog("")
	now := time.Now()
	w.observe("a", true, false, now.Add(-time.Hour))
	w.observe("a", true, true, now.Add(-50*time.Minute))
	w.observe("b", true, false, now.Add(-time.Minute))
	l := w.list(now.Add(-24*time.Hour).Unix(), now)
	if len(l) != 2 || l[0].Tunnel != "b" || l[0].End != now.Unix() || !l[0].Open || l[1].Open || l[1].End-l[1].Start != 600 {
		t.Fatalf("%+v", l)
	}
}
