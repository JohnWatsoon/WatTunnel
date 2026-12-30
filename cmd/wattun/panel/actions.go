package panel

// Phase 2: actions. Every one calls the console's own function (Backend) or runs the console's unattended
// command as a job (Backend.ManagerArgv); nothing here knows how a tunnel is built.

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/JohnWatsoon/WatTunnel/internal/sysutil"
	"github.com/JohnWatsoon/WatTunnel/wat"
)

var nameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$`)

// domainRe: a DNS name with at least one dot (the Cloudflare domain of an auto tunnel).
var domainRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

func (s *Server) tunnel(name string) (Tunnel, bool) {
	for _, t := range s.be.Tunnels() {
		if t.Name == name {
			return t, true
		}
	}
	return Tunnel{}, false
}

func (s *Server) kharejSnap() []Kharej {
	s.khMu.Lock()
	defer s.khMu.Unlock()
	return s.kh
}

// lastLink: NAME is the only running paired tunnel to its Kharej, so stopping, deleting or re-keying it cuts the
// panel off from that Kharej (features §3.3). Returns the Kharej host when so.
func (s *Server) lastLink(name string) (string, bool) {
	t, ok := s.tunnel(name)
	if !ok || t.Role != "Iran" || !t.Paired || !t.Active {
		return "", false
	}
	active := map[string]bool{}
	for _, x := range s.be.Tunnels() {
		active[x.Name] = x.Active
	}
	for _, k := range s.kharejSnap() {
		mine, up := false, 0
		for _, v := range k.Via {
			if v == name {
				mine = true
			}
			if active[v] {
				up++
			}
		}
		if mine {
			return k.Host, up <= 1
		}
	}
	return "", false
}

// guardLast answers 409 with the warning unless CONFIRM is the tunnel's name.
func (s *Server) guardLast(c *call, name, confirm string) bool {
	host, last := s.lastLink(name)
	if !last || confirm == name {
		return true
	}
	writeJSON(c.w, http.StatusConflict, map[string]any{"lastlink": true, "name": name, "host": host,
		"error": "This is the last link to " + host + ". After this, " + host + " can only be managed from its own console. Type " + name + " to go ahead."})
	return false
}

func lastSeg(p string) string { return p[strings.LastIndex(p, "/")+1:] }

func (s *Server) apiUnit(c *call) {
	name, action := c.arg[0], lastSeg(c.r.URL.Path)
	var in struct{ Confirm string }
	c.json(&in)
	if _, ok := s.tunnel(name); !ok {
		c.fail(http.StatusNotFound, "no such tunnel")
		return
	}
	if action == "stop" && !s.guardLast(c, name, in.Confirm) {
		return
	}
	err := s.be.Unit(name, action)
	s.audit(c, action, name, errText(err))
	if err != nil {
		c.fail(http.StatusInternalServerError, err.Error())
		return
	}
	c.ok(map[string]bool{"ok": true})
}

func errText(err error) string {
	if err != nil {
		return err.Error()
	}
	return "ok"
}

func (s *Server) apiBulk(c *call) {
	var in struct {
		Action  string
		Names   []string
		Confirm []string
	}
	if c.json(&in) != nil || (in.Action != "start" && in.Action != "stop" && in.Action != "restart") {
		c.fail(http.StatusBadRequest, "action is start, stop or restart")
		return
	}
	if len(in.Names) == 0 {
		for _, t := range s.be.Tunnels() {
			in.Names = append(in.Names, t.Name)
		}
	}
	confirmed := map[string]bool{}
	for _, n := range in.Confirm {
		confirmed[n] = true
	}
	if in.Action == "stop" {
		for _, n := range in.Names {
			ok := ""
			if confirmed[n] {
				ok = n
			}
			if !s.guardLast(c, n, ok) {
				return
			}
		}
	}
	res := map[string]string{}
	for _, n := range in.Names {
		if _, ok := s.tunnel(n); !ok {
			res[n] = "no such tunnel"
			continue
		}
		res[n] = errText(s.be.Unit(n, in.Action))
	}
	s.audit(c, "bulk "+in.Action, strings.Join(in.Names, ","), fmt.Sprint(res))
	c.ok(map[string]any{"results": res})
}

func (s *Server) apiPorts(c *call) {
	var in struct{ Ports []string }
	if c.json(&in) != nil {
		c.fail(http.StatusBadRequest, "bad request")
		return
	}
	if _, ok := s.tunnel(c.arg[0]); !ok {
		c.fail(http.StatusNotFound, "no such tunnel")
		return
	}
	err := s.be.SetPorts(c.arg[0], in.Ports)
	s.audit(c, "ports", c.arg[0], errText(err))
	if err != nil {
		c.fail(http.StatusBadRequest, err.Error())
		return
	}
	s.refreshKharej()
	c.ok(map[string]any{"ok": true, "note": "Saved. Both servers pick the new ports up within a few seconds, no restart."})
}

func (s *Server) apiAllowPorts(c *call) {
	if _, ok := s.tunnel(c.arg[0]); !ok {
		c.fail(http.StatusNotFound, "no such tunnel")
		return
	}
	err := s.be.AllowPorts(c.arg[0])
	s.audit(c, "allow ports", c.arg[0], errText(err))
	if err != nil {
		c.fail(http.StatusBadRequest, err.Error())
		return
	}
	s.refreshKharej()
	c.ok(map[string]any{"ok": true, "note": "Allowed on the exit server. Applies in a few seconds, no restart."})
}

func (s *Server) apiLimit(c *call) {
	var in struct{ Port, Rate, Quota, Period string }
	if c.json(&in) != nil {
		c.fail(http.StatusBadRequest, "bad request")
		return
	}
	if _, ok := s.tunnel(c.arg[0]); !ok {
		c.fail(http.StatusNotFound, "no such tunnel")
		return
	}
	err := s.be.SetLimit(c.arg[0], in.Port, in.Rate, in.Quota, in.Period)
	s.audit(c, "limit", c.arg[0]+":"+in.Port, errText(err))
	if err != nil {
		c.fail(http.StatusBadRequest, err.Error())
		return
	}
	c.ok(map[string]bool{"ok": true})
}

// ---- speed tests ----

type speedRun struct {
	T       int64   `json:"t"`
	Name    string  `json:"name"`
	Carrier string  `json:"carrier"`
	MB      int     `json:"mb"`
	Down    float64 `json:"down"` // MB/s, 0 = failed
	Up      float64 `json:"up"`
	Error   string  `json:"error,omitempty"`
	Auto    bool    `json:"auto,omitempty"` // scheduled
}

func (s *Server) runSpeedTest(t Tunnel, mb int, auto bool, say func(string, ...any)) error {
	run := speedRun{T: time.Now().Unix(), Name: t.Name, Carrier: t.Carrier, MB: mb, Auto: auto}
	// a stopped or unlinked tunnel cannot be measured: say so now instead of after a minute of "connection refused"
	if !t.Active {
		return fmt.Errorf("%s is stopped: start it, then run the test", t.Name)
	}
	if c, ok := s.be.Stats(t.Name); ok && !c.Alive {
		return fmt.Errorf("%s has no session with the exit server right now: the test needs a live link (Re-test carriers, or check the journal)", t.Name)
	}
	var errs []string
	for _, dir := range []string{"down", "up"} {
		say("%s: %d MB %s ...", t.Name, mb, map[string]string{"down": "download", "up": "upload"}[dir])
		end := s.speedProgress(t.Name, dir, say)
		r, err := s.be.SpeedTest(t.Name, dir, mb)
		end()
		if err != nil || !r.OK {
			// the usual cause of "session closed" / "connection refused" mid-test: the tunnel was stopped or restarted
			if now, ok := s.tunnel(t.Name); ok && !now.Active {
				errs = append(errs, dir+": "+t.Name+" was stopped during the test")
				break
			}
		}
		switch {
		case err != nil:
			errs = append(errs, err.Error())
		case !r.OK:
			errs = append(errs, dir+": "+r.Error)
		default:
			say("%s: %.2f MB/s in %.1f s", dir, r.MBps, r.Seconds)
			if dir == "down" {
				run.Down = r.MBps
			} else {
				run.Up = r.MBps
			}
		}
	}
	run.Error = strings.Join(errs, "; ")
	appendJSONL(filepath.Join(s.dataDir, "speedtests.jsonl"), run)
	if run.Error != "" {
		return fmt.Errorf("%s", run.Error)
	}
	if auto {
		s.speedCheck(t.Name, run.Down, time.Now())
	}
	say("RESULT=%.2f/%.2f", run.Down, run.Up)
	return nil
}

// speedProgress says, while one direction runs (every 250 ms for the first 5 s, then once a second: 10 MB can be over in under a second), the rate the tunnel moves in that direction and
// the MB so far, as PROG=dir|MB/s|MB (the dialog draws it; the rate includes any user traffic at the time).
func (s *Server) speedProgress(name, dir string, say func(string, ...any)) (end func()) {
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		prev, ok := s.be.Stats(name)
		if !ok {
			return
		}
		pick := func(c Counters) float64 {
			if dir == "down" {
				return c.BytesIn
			}
			return c.BytesOut
		}
		start, last := pick(prev), time.Now()
		tk := time.NewTicker(250 * time.Millisecond)
		defer tk.Stop()
		for n := 0; ; n++ {
			if n == 20 {
				tk.Reset(time.Second)
			}
			select {
			case <-stop:
				return
			case <-tk.C:
			}
			c, ok := s.be.Stats(name)
			if !ok || pick(c) < pick(prev) {
				continue
			}
			now := time.Now()
			say("PROG=%s|%.2f|%.1f", dir, (pick(c)-pick(prev))/now.Sub(last).Seconds()/1048576, (pick(c)-start)/1048576)
			prev, last = c, now
		}
	}()
	return func() { close(stop); <-done } // no PROG line after the result
}

// speedMB reads {"mb": N} from a speed-test request. The dialog's field sends the number as a string ("100"):
// decoding into an int failed silently and every test ran the 10 MB default.
func speedMB(body []byte) int {
	var in struct {
		MB json.Number `json:"mb"`
	}
	json.Unmarshal(body, &in)
	mb, err := strconv.Atoi(in.MB.String())
	if err != nil || mb <= 0 || mb > 500 {
		return 10
	}
	return mb
}

func (s *Server) apiSpeedTest(c *call) {
	mb := speedMB(c.body)
	t, ok := s.tunnel(c.arg[0])
	if !ok || t.Role != "Iran" {
		c.fail(http.StatusBadRequest, "The speed test runs on the entry tunnels of this server.")
		return
	}
	id, err := s.jobs.do("speedtest", "Speed test of "+t.Name, c.sess.User, func(say func(string, ...any)) error {
		return s.runSpeedTest(t, mb, false, say)
	})
	s.jobReply(c, "speed test", t.Name, id, err)
}

func (s *Server) apiSpeedTests(c *call) {
	rows := []speedRun{}
	readJSONL(filepath.Join(s.dataDir, "speedtests.jsonl"), func(b []byte) {
		var r speedRun
		if json.Unmarshal(b, &r) == nil {
			rows = append(rows, r)
		}
	})
	if len(rows) > 200 {
		rows = rows[len(rows)-200:]
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].T > rows[j].T })
	c.ok(map[string]any{"rows": rows})
}

func (s *Server) jobReply(c *call, action, target, id string, err error) {
	s.audit(c, action, target, "job "+id+" "+errText(err))
	if err != nil {
		c.fail(http.StatusInternalServerError, err.Error())
		return
	}
	if t, _, _ := strings.Cut(target, " "); s.known(t) {
		s.jobs.tag(id, t)
	}
	c.ok(map[string]string{"job": id})
}

func (s *Server) apiRetest(c *call) {
	t, ok := s.tunnel(c.arg[0])
	if !ok || t.Role != "Iran" {
		c.fail(http.StatusBadRequest, "Carrier re-tests run on the entry tunnels made from an auto token.")
		return
	}
	var in struct {
		Test, Pick string
		Carriers   []string
	}
	if c.json(&in) != nil || !testPresets[in.Test] || !picks[in.Pick] || !carrierKeysOK(in.Carriers) {
		c.fail(http.StatusBadRequest, "bad request")
		return
	}
	a := []string{"auto-test", t.Name, "--yes"}
	if len(in.Carriers) > 0 {
		a = append(a, "--carriers", strings.Join(in.Carriers, ","))
	} else if in.Test != "" {
		a = append(a, "--test", in.Test)
	}
	if in.Pick != "" {
		a = append(a, "--pick", in.Pick)
	}
	id, err := s.jobs.run("retest", "Re-test the carriers of "+t.Name, c.sess.User, s.be.ManagerArgv(a...))
	s.jobReply(c, "carrier re-test", t.Name, id, err)
}

// apiRename renames a tunnel on this server (its Kharej side keeps its own name).
func (s *Server) apiRename(c *call) {
	var in struct{ Name string }
	if c.json(&in) != nil || !nameRe.MatchString(in.Name) {
		c.fail(http.StatusBadRequest, "Name: letters, digits, - and _, up to 32.")
		return
	}
	if _, ok := s.tunnel(c.arg[0]); !ok {
		c.fail(http.StatusNotFound, "no such tunnel")
		return
	}
	id, err := s.jobs.run("rename", "Rename "+c.arg[0]+" to "+in.Name, c.sess.User, s.be.ManagerArgv("rename", c.arg[0], in.Name))
	s.jobReply(c, "rename", c.arg[0]+" -> "+in.Name, id, err)
}

// apiTune is Auto tune: the tunnel's own carrier re-measured with each sessions/conns value, the fastest kept.
func (s *Server) apiTune(c *call) {
	t, ok := s.tunnel(c.arg[0])
	if !ok || t.Role != "Iran" {
		c.fail(http.StatusBadRequest, "Auto tune runs on the entry tunnels.")
		return
	}
	id, err := s.jobs.run("tune", "Auto tune "+t.Name, c.sess.User, s.be.ManagerArgv("tune-live", t.Name, "--yes"))
	s.jobReply(c, "auto tune", t.Name, id, err)
}

var (
	testPresets = map[string]bool{"": true, "normal": true, "fast": true, "anti": true, "reverse": true, "all": true, "extended": true, "direct": true}
	picks       = map[string]bool{"": true, "best": true, "bond": true}
	labelRe     = regexp.MustCompile(`^[A-Za-z0-9 :./_+()·-]{1,64}$`) // "l2tpv3 (shape only)", "wss · chrome+ech"
	// one row of a carrier test: carrier/kind, d direct, c through Cloudflare, r reverse (5.0.0)
	carrierKeyRe = regexp.MustCompile(`^[a-z0-9-]{1,16}/(d|c|r|d/hop)$`)
)

func carrierKeysOK(l []string) bool {
	return len(l) <= 64 && !slices.ContainsFunc(l, func(k string) bool { return !carrierKeyRe.MatchString(k) })
}

// apiUse switches an auto Iran tunnel to rows of a finished carrier test (two or more = a bond), no re-test.
func (s *Server) apiUse(c *call) {
	t, ok := s.tunnel(c.arg[0])
	var in struct{ Labels []string }
	if !ok || t.Role != "Iran" || c.json(&in) != nil || len(in.Labels) == 0 || len(in.Labels) > 8 {
		c.fail(http.StatusBadRequest, "Pick one tested carrier, or several to bond them.")
		return
	}
	for _, l := range in.Labels {
		if !labelRe.MatchString(l) {
			c.fail(http.StatusBadRequest, "bad carrier label")
			return
		}
	}
	what := strings.Join(in.Labels, " + ")
	id, err := s.jobs.run("use", "Switch "+t.Name+" to "+what, c.sess.User, s.be.ManagerArgv("auto-use", t.Name, strings.Join(in.Labels, ","), "--yes"))
	s.jobReply(c, "switch carrier "+what, t.Name, id, err)
}

// The Settings tab (4.0.1). Every change goes through the console's own checks (mgr.ApplySettings, the preset
// and diagnose commands); the panel only shows the choices.
func (s *Server) apiTunnelSettings(c *call) {
	if _, ok := s.tunnel(c.arg[0]); !ok {
		c.fail(http.StatusNotFound, "no such tunnel")
		return
	}
	c.ok(s.be.Settings(c.arg[0]))
}

func (s *Server) apiTunnelSettingsSet(c *call) {
	var in struct{ Set map[string]string }
	if _, ok := s.tunnel(c.arg[0]); !ok || c.json(&in) != nil || len(in.Set) == 0 || len(in.Set) > 32 {
		c.fail(http.StatusBadRequest, "nothing to change")
		return
	}
	if raw, ok := in.Set["src-ip"]; ok {
		norm, valid := sysutil.NormalizeSrcIP(raw)
		if !valid {
			c.fail(http.StatusBadRequest, "Source IP: enter a valid IPv4 or IPv6 address (or leave on Auto).")
			return
		}
		in.Set["src-ip"] = norm
	}
	keys := make([]string, 0, len(in.Set))
	for k, v := range in.Set {
		keys = append(keys, k+"="+v)
	}
	sort.Strings(keys)
	var (
		note string
		err  error
	)
	if sn, ok := s.be.(interface {
		ApplySettingsNote(string, map[string]string) (string, error)
	}); ok {
		note, err = sn.ApplySettingsNote(c.arg[0], in.Set)
	} else {
		err = s.be.ApplySettings(c.arg[0], in.Set)
	}
	s.audit(c, "settings "+strings.Join(keys, " "), c.arg[0], errText(err))
	if err != nil {
		c.fail(http.StatusConflict, err.Error())
		return
	}
	res := map[string]any{"ok": true}
	if note != "" {
		res["note"] = note
	}
	c.ok(res)
}

func (s *Server) apiBoot(c *call) {
	var in struct{ On bool }
	if _, ok := s.tunnel(c.arg[0]); !ok || c.json(&in) != nil {
		c.fail(http.StatusBadRequest, "bad request")
		return
	}
	err := s.be.SetBoot(c.arg[0], in.On)
	s.audit(c, map[bool]string{true: "start at boot", false: "no start at boot"}[in.On], c.arg[0], errText(err))
	if err != nil {
		c.fail(http.StatusInternalServerError, err.Error())
		return
	}
	c.ok(map[string]bool{"ok": true})
}

// apiIPv6 moves a tunnel's link to IPv6 or back to IPv4 (5.0.2).
func (s *Server) apiIPv6(c *call) {
	var in struct{ On bool }
	if _, ok := s.tunnel(c.arg[0]); !ok || c.json(&in) != nil {
		c.fail(http.StatusBadRequest, "bad request")
		return
	}
	to, title := "off", "Move "+c.arg[0]+" back to IPv4"
	if in.On {
		to, title = "on", "Move "+c.arg[0]+" to IPv6"
	}
	id, err := s.jobs.run("ipv6", title, c.sess.User, s.be.ManagerArgv("ipv6", c.arg[0], to, "--yes"))
	s.jobReply(c, "ipv6 "+to, c.arg[0], id, err)
}

func (s *Server) apiACPreset(c *call) {
	var in struct{ Preset string }
	if _, ok := s.tunnel(c.arg[0]); !ok || c.json(&in) != nil {
		c.fail(http.StatusBadRequest, "bad request")
		return
	}
	argv, err := s.be.ACPreset(c.arg[0], in.Preset)
	if err != nil || argv == nil {
		s.audit(c, "anti-censor "+in.Preset+" on exit server", c.arg[0], errText(err))
		if err != nil {
			c.fail(http.StatusConflict, err.Error())
			return
		}
		c.ok(map[string]bool{"ok": true})
		return
	}
	id, err := s.jobs.run("preset", "Anti-censorship "+in.Preset+" on "+c.arg[0], c.sess.User, s.be.ManagerArgv(argv...))
	s.jobReply(c, "anti-censor "+in.Preset, c.arg[0], id, err)
}

func (s *Server) apiACTest(c *call) {
	if _, ok := s.tunnel(c.arg[0]); !ok {
		c.fail(http.StatusNotFound, "no such tunnel")
		return
	}
	id, err := s.jobs.run("actest", "Anti-censorship test of "+c.arg[0], c.sess.User, s.be.ManagerArgv("test-anticensor", c.arg[0], "--yes"))
	s.jobReply(c, "anti-censor test", c.arg[0], id, err)
}

func (s *Server) apiDiagnose(c *call) {
	if _, ok := s.tunnel(c.arg[0]); !ok {
		c.fail(http.StatusNotFound, "no such tunnel")
		return
	}
	id, err := s.jobs.run("diagnose", "Diagnose "+c.arg[0], c.sess.User, s.be.ManagerArgv("test", c.arg[0]))
	s.jobReply(c, "diagnose", c.arg[0], id, err)
}

// apiMovePorts moves port mappings to another Iran tunnel (4.0.3).
func (s *Server) apiMovePorts(c *call) {
	var in struct {
		To    string
		Ports []string
	}
	if c.json(&in) != nil || len(in.Ports) == 0 {
		c.fail(http.StatusBadRequest, "Tick at least one port.")
		return
	}
	f, ok := s.tunnel(c.arg[0])
	t, ok2 := s.tunnel(in.To)
	if !ok || !ok2 || f.Role != "Iran" || t.Role != "Iran" {
		c.fail(http.StatusBadRequest, "Ports move between two the entry tunnels.")
		return
	}
	err := s.be.MovePorts(f.Name, t.Name, in.Ports)
	s.audit(c, "move-ports", f.Name+" -> "+t.Name+" "+strings.Join(in.Ports, ","), errText(err))
	if err != nil {
		c.fail(http.StatusBadRequest, err.Error())
		return
	}
	c.ok(map[string]any{"ok": true, "note": "Moved to " + t.Name + ". Both tunnels pick it up within a few seconds."})
}

// The manager's tuning tools as panel jobs (4.0.3): each runs unattended and applies its own best result.
var tunnelTools = map[string]struct{ title, cmd string }{
	"acmatrix":     {"Find the best anti-censorship for ", "matrix"},
	"cdntune":      {"Tune the Cloudflare path of ", "cdn-tune"},
	"bondretest":   {"Re-test the bond legs of ", "bond-retest"},
	"resettraffic": {"Reset the traffic counters of ", "reset-traffic"},
}

// revLegs: the carriers a reverse bond leg can use (engine 4.1.2 -rev legs).
var revLegs = map[string]bool{"tcp": true, "tls": true, "ws": true, "wss": true, "h2": true, "h2c": true, "grpc": true}

// bondableCarriers: single carriers that can join a bond or take a -rev leg (matches mgr.CanBond: excludes all shaped
// carriers, ptcp and spray).
var bondableCarriers = map[string]bool{
	"icmp": true, "udp": true, "tcp": true, "tls": true, "ws": true, "wss": true,
	"h2": true, "h2c": true, "grpc": true, "gre": true, "ipip": true,
}

func (s *Server) apiTunnelTool(c *call) {
	var in struct{ Op, Carrier string }
	_ = c.json(&in)
	if in.Op == "addrev" || in.Op == "delrev" { // a reverse leg: changes both servers, so a job
		t, ok := s.tunnel(c.arg[0])
		base := strings.TrimSuffix(in.Carrier, "-rev")
		if !ok || t.Role != "Iran" || !revLegs[base] {
			c.fail(http.StatusBadRequest, "A reverse leg is added on an entry tunnel and uses tcp, tls, ws, wss, h2, h2c or grpc.")
			return
		}
		if in.Op == "addrev" {
			if t.Reverse {
				c.fail(http.StatusBadRequest, t.Name+" is already a reverse tunnel.")
				return
			}
			for _, l := range strings.Split(t.Carrier, "+") {
				lb := strings.TrimSuffix(l, "-rev")
				if i := strings.LastIndexByte(lb, ':'); i > 0 {
					lb = lb[:i]
				}
				if lb != "" && !bondableCarriers[lb] {
					c.fail(http.StatusBadRequest, t.Name+" uses "+lb+", which is a direct single-carrier transport and cannot take a reverse leg.")
					return
				}
			}
		}
		cmd, title := "bond-add-rev", "Add the reverse leg "+base+"-rev to "
		if in.Op == "delrev" {
			cmd, title = "bond-del-rev", "Remove the reverse leg "+base+"-rev from "
		}
		arg := base
		if in.Op == "delrev" {
			arg = base + "-rev"
		}
		id, err := s.jobs.run("tool", title+t.Name, c.sess.User, s.be.ManagerArgv(cmd, t.Name, arg, "--yes"))
		s.jobReply(c, cmd, t.Name+" "+arg, id, err)
		return
	}
	tool, known := tunnelTools[in.Op]
	t, ok := s.tunnel(c.arg[0])
	if !known || !ok || (in.Op != "resettraffic" && t.Role != "Iran") {
		c.fail(http.StatusBadRequest, "That tool runs on an entry tunnel.")
		return
	}
	id, err := s.jobs.run("tool", tool.title+t.Name, c.sess.User, s.be.ManagerArgv(tool.cmd, t.Name, "--yes"))
	s.jobReply(c, tool.cmd, t.Name, id, err)
}

var serverTools = map[string]struct {
	title string
	argv  []string
}{
	"boost":          {"Kernel speed boost (BBR, 64 MB buffers, FQ)", []string{"boost", "--yes"}},
	"boost-undo":     {"Undo the kernel speed boost", []string{"boost", "--undo", "--yes"}},
	"optimize":       {"Re-test every auto tunnel now", []string{"auto-optimize"}},
	"fw-on":          {"Iranian addresses only on the client ports", []string{"iran-firewall", "on", "--yes"}},
	"fw-off":         {"Every address on the client ports", []string{"iran-firewall", "off", "--yes"}},
	"daemon-on":      {"Switch to single-daemon mode", []string{"daemon", "enable"}},
	"daemon-off":     {"Switch to per-unit services", []string{"daemon", "disable"}},
	"daemon-reload":  {"Reload single-daemon configs", []string{"daemon", "reload"}},
	"daemon-restart": {"Restart single-daemon engine", []string{"daemon", "restart"}},
}

func (s *Server) apiServerTool(c *call) {
	var in struct{ Op string }
	_ = c.json(&in)
	tool, known := serverTools[in.Op]
	if !known {
		c.fail(http.StatusBadRequest, "unknown tool")
		return
	}
	id, err := s.jobs.run("tool", tool.title, c.sess.User, s.be.ManagerArgv(tool.argv...))
	s.jobReply(c, in.Op, "here", id, err)
}

// apiCarriers is the tunnel's last carrier test, kept by the manager, so a switch needs no new test (4.0.2).
func (s *Server) apiCarriers(c *call) {
	t, ok := s.tunnel(c.arg[0])
	if !ok || t.Role != "Iran" {
		c.fail(http.StatusNotFound, "no such the entry tunnel")
		return
	}
	at, preset, rows, use := s.be.Carriers(t.Name)
	if rows == nil {
		rows = []string{}
	}
	c.ok(map[string]any{"at": at, "preset": preset, "rows": rows, "use": use})
}

func (s *Server) apiPaths(c *call) {
	if _, ok := s.tunnel(c.arg[0]); !ok {
		c.fail(http.StatusNotFound, "no such tunnel")
		return
	}
	mode, ps := s.be.Paths(c.arg[0])
	if ps == nil {
		ps = []Path{}
	}
	c.ok(map[string]any{"mode": mode, "paths": ps})
}

func (s *Server) apiBondMode(c *call) {
	t, ok := s.tunnel(c.arg[0])
	var in struct{ Mode string }
	if !ok || c.json(&in) != nil || !map[string]bool{"balanced": true, "active-backup": true, "replicate": true, "adaptive": true}[in.Mode] {
		c.fail(http.StatusBadRequest, "Mode is balanced, active-backup, replicate or adaptive.")
		return
	}
	if !strings.Contains(t.Carrier, "+") {
		c.fail(http.StatusBadRequest, "This tunnel has one carrier; bond modes need two or more.")
		return
	}
	id, err := s.jobs.run("bond", "Bond mode of "+t.Name+": "+in.Mode, c.sess.User, s.be.ManagerArgv("bond-mode", t.Name, in.Mode))
	s.jobReply(c, "bond mode "+in.Mode, t.Name, id, err)
}

// apiMute takes one leg of a bond out of use (or back); live, no restart.
func (s *Server) apiMute(c *call) {
	t, ok := s.tunnel(c.arg[0])
	var in struct {
		Path string
		Mute bool
	}
	if !ok || c.json(&in) != nil || !labelRe.MatchString(in.Path) {
		c.fail(http.StatusBadRequest, "bad request")
		return
	}
	verb := map[bool]string{true: "mute", false: "unmute"}[in.Mute]
	id, err := s.jobs.run("bond", strings.ToUpper(verb[:1])+verb[1:]+" "+in.Path+" on "+t.Name, c.sess.User, s.be.ManagerArgv(verb, t.Name, in.Path))
	s.jobReply(c, verb+" "+in.Path, t.Name, id, err)
}

func (s *Server) apiToken(c *call) {
	tok := s.be.Token(c.arg[0])
	s.audit(c, "show token", c.arg[0], "ok")
	if tok == "" {
		c.fail(http.StatusNotFound, "This tunnel has no saved token.")
		return
	}
	q, err := EncodeQR(tok)
	svg := ""
	if err == nil {
		svg = q.SVG()
	}
	c.ok(map[string]string{"token": tok, "svg": svg})
}

func (s *Server) apiDelete(c *call) {
	var in struct{ Confirm, Kharej string }
	c.json(&in)
	name := c.arg[0]
	if _, ok := s.tunnel(name); !ok {
		c.fail(http.StatusNotFound, "no such tunnel")
		return
	}
	if !s.guardLast(c, name, in.Confirm) {
		return
	}
	if in.Kharej != "" { // delete on Kharej too: first, while this tunnel's channel still exists
		host := s.hostOf(name)
		if host == "" { // not paired: the Kharej half the panel made under the same name
			host = s.kharejWith(in.Kharej)
		}
		if host == "" || !nameRe.MatchString(in.Kharej) {
			c.fail(http.StatusBadRequest, "This tunnel has no pairing to delete through.")
			return
		}
		if s.kharejDelete(c, host, in.Kharej, name) != nil {
			return
		}
	}
	id, err := s.jobs.run("delete", "Delete "+name, c.sess.User, s.be.ManagerArgv("delete", name, "--yes"))
	s.jobReply(c, "delete", name, id, err)
}

// ---- new tunnel ----

var kharejCarriers = map[string]bool{"auto": true, "wss": true, "grpc": true, "tcp": true, "tls": true, "ws": true,
	"h2": true, "h2c": true, "udp": true, "udp-hop": true, "icmp": true, "ptcp": true, "spray": true, "gre": true, "ipip": true,
	"gre-tcp": true, "ipip-tcp": true,
	"reverse-tcp": true, "reverse-tls": true, "reverse-wss": true, "reverse-ws": true, "reverse-grpc": true,
	"reverse-h2": true, "reverse-h2c": true, "reverse-udp": true}

func (s *Server) apiNew(c *call) {
	var in struct {
		Where, Token, Map, Name, Via, Carrier, Test, Pick, Domain string
		SrcIP                                                     string   `json:"src_ip"`
		Use                                                       []string // tested rows of the pairing test: no new test (4.5.1)
		Carriers                                                  []string // the ticked rows of a test (5.0.0)
		IPv6                                                      bool     // link the two servers over IPv6 (5.0.2)
	}
	if c.json(&in) != nil {
		c.fail(http.StatusBadRequest, "bad request")
		return
	}
	in.Map = strings.ReplaceAll(strings.TrimSpace(in.Map), " ", "")
	if in.Map == "" || strings.ContainsAny(in.Map, "\n\t") {
		c.fail(http.StatusBadRequest, "Give the ports, for example 39901:18999,8443:443 (public port here : port on the exit server).")
		return
	}
	if in.Name != "" && !nameRe.MatchString(in.Name) {
		c.fail(http.StatusBadRequest, "Name: letters, digits, - and _, up to 32.")
		return
	}
	if _, taken := s.tunnel(in.Name); taken { // the create would fail at its end, and its cleanup would delete that tunnel
		c.fail(http.StatusConflict, "This server already has a tunnel named "+in.Name+". Pick another name.")
		return
	}
	if !testPresets[in.Test] || !picks[in.Pick] || !carrierKeysOK(in.Carriers) {
		c.fail(http.StatusBadRequest, "unknown test preset or pick")
		return
	}
	if len(in.Use) > 8 || len(in.Use) > 0 && in.Carrier != "auto" {
		c.fail(http.StatusBadRequest, "Tested carriers go with an automatic tunnel, up to 8.")
		return
	}
	for _, l := range in.Use {
		if !labelRe.MatchString(l) || strings.Contains(l, ",") {
			c.fail(http.StatusBadRequest, "bad carrier label")
			return
		}
	}
	in.Domain = strings.ToLower(strings.TrimSpace(in.Domain))
	domainOK := in.Carrier == "auto" || in.Carrier == "wss" || in.Carrier == "grpc" || in.Carrier == "ws"
	if in.Domain != "" && (!domainOK || !domainRe.MatchString(in.Domain)) {
		c.fail(http.StatusBadRequest, "Cloudflare domain: a name like cdn.example.com, for an auto or direct CDN tunnel (wss, grpc, ws).")
		return
	}
	srcIP, srcOK := sysutil.NormalizeSrcIP(in.SrcIP)
	if !srcOK {
		c.fail(http.StatusBadRequest, "Source IP: enter a valid IPv4 or IPv6 address (or leave on Auto).")
		return
	}
	in.SrcIP = srcIP
	iranArgs := func(tok string) []string {
		a := []string{"iran", "--token", tok, "--map", in.Map}
		if in.Name != "" {
			a = append(a, "--name", in.Name)
		}
		if in.IPv6 {
			a = append(a, "--ipv6")
		}
		if in.SrcIP != "" {
			a = append(a, "--src-ip", in.SrcIP)
		}
		if len(in.Use) > 0 {
			return append(a, "--use", strings.Join(in.Use, ","), "--yes")
		}
		if len(in.Carriers) > 0 {
			a = append(a, "--carriers", strings.Join(in.Carriers, ","))
		} else if in.Test != "" {
			a = append(a, "--test", in.Test)
		}
		if in.Pick != "" {
			a = append(a, "--pick", in.Pick)
		}
		if in.Carrier == "udp-hop" {
			a = append(a, "--udp-hop", "12")
		}
		return append(a, "--yes")
	}
	switch in.Where {
	case "here":
		in.Token = strings.TrimSpace(in.Token)
		if !strings.HasPrefix(in.Token, "wat1:") || strings.ContainsAny(in.Token, " \n\t") {
			c.fail(http.StatusBadRequest, "Paste the token exit server printed (it starts with wat1:).")
			return
		}
		id, err := s.jobs.run("create", "New tunnel from a token", c.sess.User, s.be.ManagerArgv(iranArgs(in.Token)...))
		s.jobReply(c, "new tunnel (token)", in.Name, id, err)
	case "both":
		if !kharejCarriers[in.Carrier] {
			c.fail(http.StatusBadRequest, "Pick a carrier.")
			return
		}
		// via is a Kharej host (the page's choice since 3.6.1) or, from older pages, a paired tunnel here
		viaName := ""
		if t, ok := s.tunnel(in.Via); ok && t.Paired && t.Active {
			viaName = t.Name
		} else if v, ok := s.via(c, in.Via); ok {
			viaName = v
		} else {
			return
		}
		var kports []string
		seen := map[string]bool{}
		for _, m := range strings.Split(in.Map, ",") {
			p := strings.TrimSpace(m[strings.LastIndex(m, ":")+1:])
			k := strings.TrimSuffix(strings.ToLower(p), "/tcp")
			if p != "" && !seen[k] {
				seen[k] = true
				kports = append(kports, p)
			}
		}
		id, err := s.jobs.doID("create", "New tunnel on the exit server and here", c.sess.User, func(id string, say func(string, ...any)) error {
			kcar := in.Carrier
			if kcar == "udp-hop" {
				kcar = "udp" // udp-hop is a client-side flag on top of the udp server carrier
			}
			say("Creating the tunnel on the exit server (%s, ports %s) ...", in.Carrier, strings.Join(kports, ","))
			far, tok, err := s.be.KharejCreate(viaName, in.Name, kcar, strings.Join(kports, ","), in.Domain)
			if err != nil && strings.Contains(err.Error(), "already used on the exit server") {
				// usually the Kharej half of a tunnel deleted here only; a tunnel's own pairing does not list it
				return fmt.Errorf("%v. Pick another name, or run this on the exit server first: wattun delete %s", err, in.Name)
			}
			if err != nil {
				return err
			}
			say("The exit server made it. Writing this side and starting it ...")
			here := in.Name // left empty, the entry side picks one and prints it
			err = runInto(s.be.ManagerArgv(iranArgs(tok)...), func(f string, a ...any) {
				l := fmt.Sprintf(f, a...)
				if n, ok := strings.CutPrefix(l, "TUNNEL="); ok {
					here = n
				}
				say("%s", l)
			}, "WAT_AT_CTL="+s.jobs.path(id, "ctl"))
			if err != nil {
				// undo both halves, so the same name can be tried again (a kept half blocked it: "already used")
				say("This side failed: removing the tunnel here and %s on the exit server again ...", far)
				if _, ok := s.tunnel(here); ok {
					_ = runInto(s.be.ManagerArgv("delete", here, "--yes"), say)
				}
				if _, refused, derr := s.be.KharejCall(viaName, "tunnel.delete", map[string]any{"name": far, "confirm": far}); derr != nil || refused != "" {
					say("Could not delete %s on the exit server (%v %s): delete it there by hand.", far, derr, refused)
				}
			}
			s.refreshKharej()
			return err
		})
		s.jobReply(c, "new tunnel (both sides)", in.Name, id, err)
	default:
		c.fail(http.StatusBadRequest, "where is here or both")
	}
}

// runInto runs ARGV unattended and copies its output lines through say.
func runInto(argv []string, say func(string, ...any), env ...string) error {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = append(append(os.Environ(), "NONINTERACTIVE=1", "NO_COLOR=1", "WAT_NO_ANIM=1"), env...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return err
	}
	sc := bufio.NewScanner(out)
	for sc.Scan() {
		say("%s", sc.Text())
	}
	return cmd.Wait()
}

// ---- Kharej ----

// via is the first running paired tunnel to HOST (the panel only reaches Kharej through one).
func (s *Server) via(c *call, host string) (string, bool) {
	v, code, msg := s.viaOf(host)
	if v == "" {
		c.fail(code, msg)
	}
	return v, v != ""
}

func baseTunnelName(n string) string {
	n = strings.TrimSuffix(n, "-r")
	if i := strings.Index(n, "-e-"); i > 0 {
		n = n[:i]
	}
	return n
}

func (s *Server) viaOf(host string) (string, int, string) {
	return s.viaOfExcept(host, "", "")
}

// viaOfExcept prefers the host's pairing link or any active tunnel OTHER than the one being deleted, stopped or
// restarted, so Kharej never hits refuseSelf when a sibling channel exists (4.6.3).
func (s *Server) viaOfExcept(host, avoidLocal, avoidRemote string) (string, int, string) {
	avoidBase := baseTunnelName(avoidRemote)
	for _, k := range s.kharejSnap() {
		if k.Host != host {
			continue
		}
		fallback := ""
		for _, v := range k.Via {
			if v == k.Link && k.Online { // the pairing link is hidden from the tunnel list; it answered the last poll
				return v, 0, ""
			}
			if t, ok := s.tunnel(v); !ok || !t.Active {
				continue
			}
			skip := (avoidLocal != "" && v == avoidLocal) ||
				(avoidRemote != "" && (k.Twins[v] == avoidRemote || (k.Twins[v] != "" && baseTunnelName(k.Twins[v]) == avoidBase) || baseTunnelName(v) == avoidBase))
			if !skip {
				return v, 0, ""
			}
			if fallback == "" {
				fallback = v
			}
		}
		if fallback != "" {
			return fallback, 0, ""
		}
		return "", http.StatusConflict, "No running tunnel reaches " + host + ": start one, or use the exit server's own console."
	}
	return "", http.StatusNotFound, "no such the exit server"
}

// kharejDo runs CMD on Kharej; TARGET is "host" or "host/tunnel" (the audit's target).
func (s *Server) kharejDo(c *call, action, target, cmd string, args map[string]any) (map[string]any, bool) {
	return s.kharejDoExcept(c, action, target, cmd, args, "", "")
}

func (s *Server) kharejDoExcept(c *call, action, target, cmd string, args map[string]any, avoidLocal, avoidRemote string) (map[string]any, bool) {
	host, _, _ := strings.Cut(target, "/")
	via, code, msg := s.viaOfExcept(host, avoidLocal, avoidRemote)
	if via == "" {
		c.fail(code, msg)
		return nil, false
	}
	p, refused, err := s.be.KharejCall(via, cmd, args)
	switch {
	case err != nil:
		if action != "" {
			s.audit(c, action, target, err.Error())
		}
		c.fail(http.StatusBadGateway, "No answer from the exit server: "+err.Error())
		return nil, false
	case refused != "":
		if action != "" { // a read is not an action
			s.audit(c, action, target, refused)
		}
		c.fail(http.StatusConflict, refused)
		return nil, false
	}
	return p, true
}

func (s *Server) apiKharejUnit(c *call) {
	var in struct{ Name, Action string }
	if c.json(&in) != nil || !nameRe.MatchString(in.Name) || (in.Action != "start" && in.Action != "stop" && in.Action != "restart") {
		c.fail(http.StatusBadRequest, "name and action (start, stop, restart) are needed")
		return
	}
	avoidRemote := ""
	if in.Action == "stop" || in.Action == "restart" {
		avoidRemote = in.Name
	}
	if _, ok := s.kharejDoExcept(c, "kharej "+in.Action, c.arg[0]+"/"+in.Name, "tunnel."+in.Action, map[string]any{"name": in.Name}, "", avoidRemote); ok {
		s.audit(c, "kharej "+in.Action, c.arg[0]+"/"+in.Name, "ok")
		s.refreshKharej()
		c.ok(map[string]bool{"ok": true})
	}
}

func (s *Server) refreshKharej() {
	go s.syncKharej()
}

func (s *Server) apiKharejKeyRotate(c *call) {
	var in struct{ Name, Confirm string }
	if c.json(&in) != nil || !nameRe.MatchString(in.Name) {
		c.fail(http.StatusBadRequest, "name is needed")
		return
	}
	via, ok := s.via(c, c.arg[0])
	if !ok {
		return
	}
	if _, twin := s.tunnel(in.Name); twin && !s.guardLast(c, in.Name, in.Confirm) {
		return
	}
	local, tok, err := s.be.KharejKeyRotate(via, in.Name)
	s.audit(c, "kharej key rotate", c.arg[0]+"/"+in.Name, errText(err))
	if err != nil && tok == "" {
		c.fail(http.StatusConflict, err.Error())
		return
	}
	out := map[string]any{"ok": err == nil, "local": local, "token": tok}
	if err != nil {
		out["warning"] = err.Error()
	}
	c.ok(out)
}

func (s *Server) apiKharejUpdate(c *call) {
	p, ok := s.kharejDo(c, "kharej update", c.arg[0], "update.run", nil)
	if !ok {
		return
	}
	s.audit(c, "kharej update", c.arg[0], "accepted")
	c.ok(map[string]any{"ok": true, "run": p["run"], "to": p["to"], "already_running": p["already_running"],
		"note": "The exit server updates itself. Its tunnels restart, so this page loses it for about two minutes."})
}

func (s *Server) apiKharejDaemon(c *call) {
	var in struct{ Mode string }
	if c.json(&in) != nil || (in.Mode != "single" && in.Mode != "per-unit") {
		c.fail(http.StatusBadRequest, "mode must be single or per-unit")
		return
	}
	p, ok := s.kharejDo(c, "kharej engine mode", c.arg[0]+" -> "+in.Mode, "daemon.mode", map[string]any{"mode": in.Mode})
	if !ok {
		return
	}
	s.audit(c, "kharej engine mode", c.arg[0]+" -> "+in.Mode, "accepted")
	if already, _ := p["already"].(bool); already {
		c.ok(map[string]any{"ok": true, "already": true, "note": c.arg[0] + " is already in " + in.Mode + " mode."})
		return
	}
	go func() {
		time.Sleep(8 * time.Second)
		s.syncKharej()
	}()
	label := "single-daemon mode"
	if in.Mode == "per-unit" {
		label = "per-unit services"
	}
	c.ok(map[string]any{"ok": true, "mode": in.Mode,
		"note": "Switching " + c.arg[0] + " to " + label + ". Tunnels reconnect in a few seconds; it rolls back automatically if startup fails."})
}

func (s *Server) apiKharejBackup(c *call) {
	p, ok := s.kharejDo(c, "kharej backup", c.arg[0], "backup.export", nil)
	if !ok {
		return
	}
	raw, err := s.be.KharejBackup(p)
	s.audit(c, "kharej backup", c.arg[0], errText(err))
	if err != nil {
		c.fail(http.StatusBadGateway, err.Error())
		return
	}
	sendBackup(c, "kharej-"+c.arg[0]+"-"+time.Now().UTC().Format("20060102-1504")+".tar", "application/x-tar", raw)
}

func attach(w http.ResponseWriter, name, ctype string, b []byte) {
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", `attachment; filename="`+strings.ReplaceAll(name, `"`, "")+`"`)
	w.Write(b)
}

func (s *Server) apiKharejStatus(c *call) {
	if p, ok := s.kharejDo(c, "", c.arg[0], "update.status", nil); ok {
		c.ok(p)
	}
}

func (s *Server) apiKharejAudit(c *call) {
	if p, ok := s.kharejDo(c, "", c.arg[0], "audit.tail", map[string]any{"n": 100}); ok {
		c.ok(p)
	}
}

// ---- updates of this server ----

func (s *Server) apiUpdateHere(c *call) {
	if s.jobs.busy("update") {
		c.fail(http.StatusConflict, "An update is already running.")
		return
	}
	id, err := s.jobs.run("update", "Update this server", c.sess.User, s.be.ManagerArgv("update"))
	s.jobReply(c, "update", "here", id, err)
}

// Timing for apiUpdateAll's settle wait (vars so tests run in milliseconds).
var (
	updateWaitInitial = 12 * time.Second
	updateWaitPoll    = 5 * time.Second
	updateWaitMax     = 120 * time.Second
)

type updateWaitTarget struct {
	to  string // normalized version without leading "v"
	run string // update.run id, so an older failed/rolled_back mailbox record is never mistaken for this run
}

// apiUpdateAll updates every server that runs an older version than the newest release: the reachable Kharej
// servers first (each updates itself and rolls back on failure), waiting for them to come back on the new
// version before starting this server's update (4.6.1: restarting both ends simultaneously interrupted Kharej's
// rollback watchdog and dropped tunnels mid-swap).
func (s *Server) apiUpdateAll(c *call) {
	if s.jobs.busy("update") {
		c.fail(http.StatusConflict, "An update is already running.")
		return
	}
	id, err := s.jobs.do("update-all", "Update every server", c.sess.User, func(say func(string, ...any)) error {
		latest := strings.TrimPrefix(s.refreshLatest(time.Now()), "v") // fresh, not the 6-hourly cache
		if latest == "" {
			return fmt.Errorf("the newest version is not known: GitHub did not answer and no exit server reported one")
		}
		here := strings.TrimPrefix(s.be.Host().Version, "v")
		say("Newest release: %s.", latest)
		waiting := map[string]updateWaitTarget{}
		for _, k := range s.kharejSnap() {
			kver := strings.TrimPrefix(k.Version, "v")
			switch {
			case !k.Online:
				say("%s: unreachable, skipped. Update it from its own console.", k.Host)
				continue
			case kver != "" && !newer(latest, kver):
				say("%s: already on %s.", k.Host, kver)
				continue
			}
			via, _, msg := s.viaOf(k.Host)
			if via == "" {
				say("%s: %s", k.Host, msg)
				continue
			}
			p, refused, err := s.be.KharejCall(via, "update.run", nil)
			switch {
			case err != nil:
				say("%s: no answer (%v).", k.Host, err)
			case refused != "":
				say("%s: refused: %s", k.Host, refused)
			default:
				target := strings.TrimPrefix(fmt.Sprint(orAny(p["to"], latest)), "v")
				runID, _ := p["run"].(string)
				say("%s: updating to %s. Its tunnels restart; waiting for it to come back before updating here.", k.Host, target)
				waiting[k.Host] = updateWaitTarget{to: target, run: runID}
			}
		}
		if !newer(latest, here) {
			say("This server is already on %s.", here)
			return nil
		}
		if len(waiting) > 0 && updateWaitMax > 0 {
			s.waitKharejUpdated(waiting, say)
		}
		say("This server updates now; the page reconnects by itself.")
		_, err := s.jobs.run("update", "Update this server", c.sess.User, s.be.ManagerArgv("update"))
		return err
	})
	s.jobReply(c, "update all", "every server", id, err)
}

// waitKharejUpdated polls update.status on every exit server that accepted update.run until each reports the
// target version with a finished mailbox phase (applied or no mailbox) — or a terminal failed/rolled_back for
// this run — or updateWaitMax elapses.
func (s *Server) waitKharejUpdated(waiting map[string]updateWaitTarget, say func(string, ...any)) {
	deadline := time.Now().Add(updateWaitMax)
	if updateWaitInitial > 0 {
		time.Sleep(updateWaitInitial)
	}
	for len(waiting) > 0 {
		hosts := make([]string, 0, len(waiting))
		for h := range waiting {
			hosts = append(hosts, h)
		}
		sort.Strings(hosts)
		for _, h := range hosts {
			want := waiting[h]
			via, _, _ := s.viaOf(h)
			if via == "" {
				continue
			}
			p, refused, err := s.be.KharejCall(via, "update.status", nil)
			if err != nil || refused != "" {
				continue
			}
			ver := strings.TrimPrefix(fmt.Sprint(orAny(p["ver"], "")), "v")
			phase, detail, updRun := "", "", ""
			if upd, ok := p["update"].(map[string]any); ok {
				phase, _ = upd["phase"].(string)
				detail, _ = upd["detail"].(string)
				updRun, _ = upd["run"].(string)
			}
			sameRun := want.run == "" || updRun == "" || updRun == want.run
			if sameRun && (phase == wat.UpdatePhaseFailed || phase == wat.UpdatePhaseRolledBack) {
				if detail == "" {
					detail = "see update status"
				}
				say("%s: update %s (%s). Continuing.", h, phase, detail)
				delete(waiting, h)
				continue
			}
			if ver != "" && !newer(want.to, ver) && (phase == "" || (sameRun && phase == wat.UpdatePhaseApplied)) {
				say("%s: back on %s.", h, ver)
				delete(waiting, h)
			}
		}
		if len(waiting) == 0 || !time.Now().Before(deadline) {
			break
		}
		time.Sleep(updateWaitPoll)
	}
	if len(waiting) > 0 {
		rem := make([]string, 0, len(waiting))
		for h := range waiting {
			rem = append(rem, h)
		}
		sort.Strings(rem)
		say("Still waiting on %s after %s — proceeding with this server's update.", strings.Join(rem, ", "), updateWaitMax.Round(time.Second))
	}
	s.refreshKharej()
}

func orAny(v any, def string) any {
	if v == nil || v == "" {
		return def
	}
	return v
}

// apiUpdateCheck runs the release check now instead of waiting for the 6-hourly one.
func (s *Server) apiUpdateCheck(c *call) {
	latest := s.refreshLatest(time.Now())
	if latest == "" {
		c.fail(http.StatusBadGateway, "GitHub did not answer and no exit server reported a version. Try again in a minute.")
		return
	}
	c.ok(map[string]any{"latest": latest, "here": s.be.Host().Version})
}

func (s *Server) apiRollback(c *call) {
	if s.jobs.busy("update") {
		c.fail(http.StatusConflict, "An update is running.")
		return
	}
	id, err := s.jobs.run("update", "Roll back to the previous version", c.sess.User, s.be.ManagerArgv("rollback", "--yes"))
	s.jobReply(c, "rollback", "here", id, err)
}

func (s *Server) apiJobs(c *call) { c.ok(map[string]any{"jobs": s.jobs.list()}) }

func (s *Server) apiJob(c *call) {
	v, ok := s.jobs.get(c.arg[0])
	if !ok {
		c.fail(http.StatusNotFound, "no such job")
		return
	}
	c.ok(v)
}

// apiJobCtl: the carrier test's buttons. skip ends the probe of LABEL (the one running now); stop ends the test,
// and the manager ranks what it measured so far and goes on as if the plan ended there.
func (s *Server) apiJobCtl(c *call) {
	var in struct{ Cmd, Label string }
	if c.json(&in) != nil || (in.Cmd != "skip" && in.Cmd != "stop") || len(in.Label) > 96 || strings.ContainsAny(in.Label, "\r\n") {
		c.fail(http.StatusBadRequest, "bad request")
		return
	}
	line := in.Cmd
	if in.Cmd == "skip" {
		if in.Label == "" {
			c.fail(http.StatusBadRequest, "which carrier?")
			return
		}
		line += " " + in.Label
	}
	if err := s.jobs.ctl(c.arg[0], line); err != nil {
		c.fail(http.StatusConflict, err.Error())
		return
	}
	s.audit(c, "carrier test "+in.Cmd, in.Label, "ok")
	c.ok(map[string]bool{"ok": true})
}

// ---- backups of this server ----

func (s *Server) backupDir() string { return filepath.Join(s.dataDir, "backups") }

type backupRow struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	T    int64  `json:"t"`
	Auto bool   `json:"auto"`
}

func (s *Server) backupList() []backupRow {
	out := []backupRow{}
	m, _ := filepath.Glob(filepath.Join(s.backupDir(), "*.tar.gz"))
	for _, f := range m {
		if fi, err := os.Stat(f); err == nil {
			n := filepath.Base(f)
			out = append(out, backupRow{Name: n, Size: fi.Size(), T: fi.ModTime().Unix(), Auto: strings.HasPrefix(n, "auto-")})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].T > out[j].T })
	return out
}

func (s *Server) apiBackups(c *call) { c.ok(map[string]any{"backups": s.backupList()}) }

// backupNow runs the console's `backup FILE` as a job; auto backups prune themselves to backup-keep.
func (s *Server) backupNow(user string, auto bool) (string, error) {
	os.MkdirAll(s.backupDir(), 0o700)
	n := "manual-"
	if auto {
		n = "auto-"
	}
	f := filepath.Join(s.backupDir(), n+time.Now().UTC().Format("20060102-150405")+".tar.gz")
	id, err := s.jobs.run("backup", "Back up this server", user, s.be.ManagerArgv("backup", f))
	if auto {
		keep := s.conf().BackupKeep
		n := 0
		for _, b := range s.backupList() {
			if b.Auto {
				if n++; n > keep {
					os.Remove(filepath.Join(s.backupDir(), b.Name))
				}
			}
		}
	}
	return id, err
}

func (s *Server) apiBackupNow(c *call) {
	id, err := s.backupNow(c.sess.User, false)
	s.jobReply(c, "backup", "here", id, err)
}

func (s *Server) backupFile(c *call) (string, bool) {
	n := c.arg[0]
	if n != path.Base(n) || !strings.HasSuffix(n, ".tar.gz") || strings.HasPrefix(n, ".") {
		c.fail(http.StatusBadRequest, "bad name")
		return "", false
	}
	f := filepath.Join(s.backupDir(), n)
	if _, err := os.Stat(f); err != nil {
		c.fail(http.StatusNotFound, "no such backup")
		return "", false
	}
	return f, true
}

func (s *Server) apiBackupGet(c *call) {
	f, ok := s.backupFile(c)
	if !ok {
		return
	}
	b, err := os.ReadFile(f)
	if err != nil {
		c.fail(http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(c, "download backup", c.arg[0], "ok")
	sendBackup(c, c.arg[0], "application/gzip", b)
}

func (s *Server) apiBackupDel(c *call) {
	f, ok := s.backupFile(c)
	if !ok {
		return
	}
	err := os.Remove(f)
	s.audit(c, "delete backup", c.arg[0], errText(err))
	c.ok(map[string]bool{"ok": err == nil})
}

// apiRestore takes an uploaded backup (base64 in JSON: the body stays one small request), checks it is a tar.gz
// of one config directory with no path tricks, lists what it holds into the job log, and runs `restore FILE`.
func (s *Server) apiRestore(c *call) {
	raw, files, ok := s.backupInput(c)
	if !ok {
		return
	}
	os.MkdirAll(s.backupDir(), 0o700)
	f := filepath.Join(s.backupDir(), "restore-"+time.Now().UTC().Format("20060102-150405")+".tar.gz")
	if err := os.WriteFile(f, raw, 0o600); err != nil {
		c.fail(http.StatusInternalServerError, err.Error())
		return
	}
	argv := s.be.ManagerArgv("restore", f)
	id, err := s.jobs.do("restore", "Restore from a backup", c.sess.User, func(say func(string, ...any)) error {
		say("The backup holds %d files:", len(files))
		for _, n := range files {
			say("  %s", n)
		}
		return runInto(argv, say)
	})
	s.jobReply(c, "restore", filepath.Base(f), id, err)
}

func tarList(raw []byte) ([]string, string, error) {
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, "", fmt.Errorf("not gzip")
	}
	tr := tar.NewReader(zr)
	var out []string
	top := ""
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, "", err
		}
		n := path.Clean(h.Name)
		if strings.HasPrefix(n, "/") || n == ".." || strings.HasPrefix(n, "../") || strings.Contains(n, "/../") {
			return nil, "", fmt.Errorf("unsafe path %q", h.Name)
		}
		if h.Typeflag == tar.TypeSymlink || h.Typeflag == tar.TypeLink {
			return nil, "", fmt.Errorf("links are not allowed (%q)", h.Name)
		}
		t, _, _ := strings.Cut(n, "/")
		if top == "" {
			top = t
		} else if t != top {
			return nil, "", fmt.Errorf("more than one top folder")
		}
		if h.Typeflag == tar.TypeReg {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return nil, "", fmt.Errorf("it is empty")
	}
	return out, top, nil
}
