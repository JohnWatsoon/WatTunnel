package panel

// Phase 3: traffic history, alerts and the scheduler (speed tests, backups, ACME renewal).
//
// Traffic: the 1 s sampler adds each tunnel's moved bytes into the current hour; a finished hour is one line of
// DATA/traffic.jsonl ({t, n, d, u}); the open hour is saved to DATA/traffic.cur every minute so a restart loses at
// most a minute. Lines older than 400 days are dropped at start.

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type trafficRow struct {
	T int64   `json:"t"` // hour start, unix
	N string  `json:"n"`
	D float64 `json:"d"` // bytes users downloaded
	U float64 `json:"u"`
}

// span is what one stretch of time moved: bytes down and up, then the rates of its fastest sample, down and up. A
// stretch is drawn as its average, and the average of 15 minutes hides a burst of a few seconds. A file of a version
// before 5.0.0 has only the bytes; JSON leaves the rest 0.
type span [4]float64

// minSample is the shortest sample that may count as the fastest one: over less time one burst reads as a high rate.
const minSample = 0.5

func (v *span) fastest(down, up float64) {
	v[2], v[3] = math.Max(v[2], math.Round(down)), math.Max(v[3], math.Round(up))
}

// rates is the average over SECS and the fastest sample, down and up: [down, up, fastest down, fastest up].
func (v span) rates(secs float64) [4]float64 {
	d, u := v[0]/secs, v[1]/secs
	return [4]float64{d, u, math.Max(d, v[2]), math.Max(u, v[3])}
}

type traffic struct {
	mu    sync.Mutex
	file  string
	hour  int64
	cur   map[string][2]float64
	saved time.Time
	// min is every tunnel's bytes summed per minute (unix minute start) over the last minWindow, for the
	// dashboard's throughput chart: a minute the sampler ran in has an entry even when nothing moved, so a gap
	// means the panel was off. Saved with the open hour.
	min map[int64]span
	// per tunnel, for the chart of one tunnel: minutes of the last hour and quarter hours of the last day, so the
	// file written every minute stays small.
	fine, coarse map[string]map[int64]span
}

const (
	minWindow  = 24 * time.Hour
	fineWindow = 61 * time.Minute
	quarter    = 15 * time.Minute
)

// bump adds one sample of SECS seconds to the tunnel's bucket AT and drops the buckets older than OLDEST when a new one
// opens.
func bump(m map[string]map[int64]span, name string, at int64, down, up, secs float64, oldest int64) {
	b := m[name]
	if b == nil {
		b = map[int64]span{}
		m[name] = b
	}
	v, had := b[at]
	v[0] += down
	v[1] += up
	if secs >= minSample {
		v.fastest(down/secs, up/secs)
	}
	b[at] = v
	if !had {
		for k := range b {
			if k < oldest {
				delete(b, k)
			}
		}
	}
}

func newTraffic(dir string) *traffic {
	t := &traffic{cur: map[string][2]float64{}, min: map[int64]span{},
		fine: map[string]map[int64]span{}, coarse: map[string]map[int64]span{}}
	if dir == "" {
		return t
	}
	t.file = filepath.Join(dir, "traffic.jsonl")
	if b, err := os.ReadFile(t.file + ".cur"); err == nil {
		var c struct {
			Hour         int64
			Cur          map[string][2]float64
			Min          map[int64]span
			Fine, Coarse map[string]map[int64]span
		}
		if json.Unmarshal(b, &c) == nil && c.Cur != nil {
			t.hour, t.cur = c.Hour, c.Cur
		}
		if c.Min != nil {
			t.min = c.Min
		}
		if c.Fine != nil && c.Coarse != nil {
			t.fine, t.coarse = c.Fine, c.Coarse
		}
	}
	t.prune(time.Now().AddDate(0, 0, -400).Unix())
	return t
}

func (t *traffic) prune(before int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.file == "" {
		return
	}
	var keep []trafficRow
	n := 0
	readJSONL(t.file, func(b []byte) {
		var r trafficRow
		if json.Unmarshal(b, &r) == nil {
			n++
			if r.T >= before {
				keep = append(keep, r)
			}
		}
	})
	if len(keep) == n {
		return
	}
	var sb strings.Builder
	for _, r := range keep {
		b, _ := json.Marshal(r)
		sb.Write(b)
		sb.WriteByte('\n')
	}
	if os.WriteFile(t.file+".tmp", []byte(sb.String()), 0o600) == nil {
		atomicReplace(t.file+".tmp", t.file)
	}
}

// add counts what one tunnel moved in the last SECS seconds.
func (t *traffic) add(name string, down, up, secs float64, now time.Time) {
	h := now.Truncate(time.Hour).Unix()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.hour != h {
		t.flushLocked()
		t.hour = h
	}
	v := t.cur[name]
	v[0] += down
	v[1] += up
	t.cur[name] = v
	m := now.Truncate(time.Minute).Unix()
	w := t.min[m]
	w[0] += down
	w[1] += up
	t.min[m] = w
	bump(t.fine, name, m, down, up, secs, now.Add(-fineWindow).Unix())
	bump(t.coarse, name, now.Truncate(quarter).Unix(), down, up, secs, now.Add(-minWindow).Unix())
	t.saveLocked(now)
}

// mark records that the sampler ran this minute, so an idle minute reads 0 and not "panel off", and the rate of all
// tunnels together.
func (t *traffic) mark(now time.Time, down, up float64) {
	m := now.Truncate(time.Minute).Unix()
	t.mu.Lock()
	defer t.mu.Unlock()
	v, had := t.min[m]
	v.fastest(down, up)
	t.min[m] = v
	if !had {
		for k := range t.min {
			if k < now.Add(-minWindow).Unix() {
				delete(t.min, k)
			}
		}
	}
	t.saveLocked(now)
}

func (t *traffic) saveLocked(now time.Time) {
	if t.file != "" && now.Sub(t.saved) > time.Minute {
		t.saved = now
		b, _ := json.Marshal(map[string]any{"Hour": t.hour, "Cur": t.cur, "Min": t.min, "Fine": t.fine, "Coarse": t.coarse})
		if os.WriteFile(t.file+".cur.tmp", b, 0o600) == nil {
			os.Rename(t.file+".cur.tmp", t.file+".cur")
		}
	}
}

func (t *traffic) flushLocked() {
	if t.hour != 0 && t.file != "" {
		names := make([]string, 0, len(t.cur))
		for n := range t.cur {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			if v := t.cur[n]; v[0]+v[1] > 0 {
				appendJSONL(t.file, trafficRow{T: t.hour, N: n, D: v[0], U: v[1]})
			}
		}
	}
	t.cur = map[string][2]float64{}
}

// rows is every hour row since FROM, the open hour included.
func (t *traffic) rows(from int64) []trafficRow {
	var out []trafficRow
	readJSONL(t.file, func(b []byte) {
		var r trafficRow
		if json.Unmarshal(b, &r) == nil && r.T >= from {
			out = append(out, r)
		}
	})
	t.mu.Lock()
	for n, v := range t.cur {
		if t.hour >= from {
			out = append(out, trafficRow{T: t.hour, N: n, D: v[0], U: v[1]})
		}
	}
	t.mu.Unlock()
	return out
}

// minutes is a copy of the minutes since FROM.
func (t *traffic) minutes(from int64) map[int64]span {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[int64]span, len(t.min))
	for k, v := range t.min {
		if k >= from {
			out[k] = v
		}
	}
	return out
}

// perTunnel is every tunnel's speed since FROM as [unix, down, up, fastest down, fastest up] in bytes per second, oldest
// first: per minute for one hour, per quarter hour for longer.
func (t *traffic) perTunnel(from time.Time, now time.Time) map[string][][5]float64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	src, step := t.fine, time.Minute
	if now.Sub(from) > fineWindow {
		src, step = t.coarse, quarter
	}
	out := map[string][][5]float64{}
	for n, b := range src {
		var rows [][5]float64
		for k, v := range b {
			if k < from.Truncate(step).Unix() {
				continue
			}
			secs := min(step.Seconds(), max(1, float64(now.Unix()-k)))
			r := v.rates(secs)
			rows = append(rows, [5]float64{float64(k), r[0], r[1], r[2], r[3]})
		}
		if rows != nil {
			sort.Slice(rows, func(i, j int) bool { return rows[i][0] < rows[j][0] })
			out[n] = rows
		}
	}
	return out
}

// apiThroughput is the dashboard chart: every tunnel's download and upload over the last ?h= hours (1-24), in
// buckets of h minutes (60 points at most), as bytes per second; a bucket the panel was off for is left out.
// moved is the bytes users downloaded and uploaded in that time (field report 2026-12-04: it said "this visit").
func (s *Server) apiThroughput(c *call) {
	h := 1
	fmt.Sscan(c.r.URL.Query().Get("h"), &h)
	if h < 1 || h > 24 {
		h = 1
	}
	now := time.Now()
	step := int64(h) * 60
	from := now.Add(-time.Duration(h) * time.Hour).Truncate(time.Minute).Unix()
	type bucket struct {
		span
		n int
	}
	bs := map[int64]*bucket{}
	var md, mu, peak float64 // peak: the fastest sample's download, or the fastest minute's where no sample is known
	cur := now.Truncate(time.Minute).Unix()
	for m, v := range s.tr.minutes(from) {
		secs := 60.0
		if m >= cur {
			secs = math.Max(1, float64(now.Unix()-cur))
		}
		r := v.rates(secs)
		peak = math.Max(peak, r[2])
		k := from + (m-from)/step*step
		b := bs[k]
		if b == nil {
			b = &bucket{}
			bs[k] = b
		}
		b.span[0] += v[0]
		b.span[1] += v[1]
		b.fastest(r[2], r[3])
		b.n++
		md += v[0]
		mu += v[1]
	}
	keys := make([]int64, 0, len(bs))
	for k := range bs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	pts := make([][5]float64, 0, len(keys))
	for _, k := range keys {
		b := bs[k]
		secs := float64(b.n * 60) // the minutes the panel was on in this bucket
		if k+step > now.Unix() {  // it holds the current minute: only the part of it that has passed
			secs -= 60 - float64(now.Unix()-now.Truncate(time.Minute).Unix())
		}
		if secs < 1 {
			secs = 1
		}
		r := b.rates(secs)
		pts = append(pts, [5]float64{float64(k), r[0], r[1], r[2], r[3]})
	}
	c.ok(map[string]any{"h": h, "step": step, "points": pts, "moved_down": md, "moved_up": mu, "peak_down": peak,
		"tunnels": s.tr.perTunnel(now.Add(-time.Duration(h)*time.Hour), now)})
}

func (s *Server) apiTraffic(c *call) {
	days := 30
	fmt.Sscan(c.r.URL.Query().Get("days"), &days)
	if days < 1 || days > 400 {
		days = 30
	}
	now := time.Now()
	from := now.AddDate(0, 0, -days).Truncate(24 * time.Hour)
	rows := s.tr.rows(from.Unix())
	type dayRow struct {
		Day     string                `json:"day"`
		Tunnels map[string][2]float64 `json:"tunnels"`
	}
	byDay := map[string]*dayRow{}
	hours := map[int64][2]float64{}
	tot := map[string]map[string][2]float64{} // tunnel -> today|week|month
	today := now.Format("2006-01-02")
	weekAgo, monthAgo := now.AddDate(0, 0, -7).Unix(), now.AddDate(0, -1, 0).Unix()
	for _, r := range rows {
		d := time.Unix(r.T, 0).Format("2006-01-02")
		if byDay[d] == nil {
			byDay[d] = &dayRow{Day: d, Tunnels: map[string][2]float64{}}
		}
		v := byDay[d].Tunnels[r.N]
		byDay[d].Tunnels[r.N] = [2]float64{v[0] + r.D, v[1] + r.U}
		if r.T >= now.Add(-48*time.Hour).Unix() {
			h := hours[r.T]
			hours[r.T] = [2]float64{h[0] + r.D, h[1] + r.U}
		}
		if tot[r.N] == nil {
			tot[r.N] = map[string][2]float64{}
		}
		for k, ok := range map[string]bool{"today": d == today, "week": r.T >= weekAgo, "month": r.T >= monthAgo} {
			if ok {
				x := tot[r.N][k]
				tot[r.N][k] = [2]float64{x[0] + r.D, x[1] + r.U}
			}
		}
	}
	dl := []*dayRow{}
	for _, d := range byDay {
		dl = append(dl, d)
	}
	sort.Slice(dl, func(i, j int) bool { return dl[i].Day < dl[j].Day })
	type hourRow struct {
		T int64   `json:"t"`
		D float64 `json:"d"`
		U float64 `json:"u"`
	}
	hl := []hourRow{}
	for t, v := range hours {
		hl = append(hl, hourRow{t, v[0], v[1]})
	}
	sort.Slice(hl, func(i, j int) bool { return hl[i].T < hl[j].T })
	c.ok(map[string]any{"days": dl, "hours": hl, "totals": tot})
}

func (s *Server) apiTrafficCSV(c *call) {
	var sb strings.Builder
	sb.WriteString("hour_utc,tunnel,download_bytes,upload_bytes\n")
	for _, r := range s.tr.rows(0) {
		fmt.Fprintf(&sb, "%s,%s,%.0f,%.0f\n", time.Unix(r.T, 0).UTC().Format("2006-01-02T15:00Z"), r.N, r.D, r.U)
	}
	attach(c.w, "traffic-"+time.Now().UTC().Format("20060102")+".csv", "text/csv; charset=utf-8", []byte(sb.String()))
}

// ---- alerts (features §5) ----

type alert struct {
	Key     string `json:"key"`
	Kind    string `json:"kind"` // down | loss | kharej | disk | ram | cert | logins
	Text    string `json:"text"`
	Since   int64  `json:"since"`
	Cleared int64  `json:"cleared,omitempty"`
}

type alerts struct {
	mu      sync.Mutex
	file    string
	active  map[string]*alert
	pending map[string]time.Time // condition seen since; raised once it held long enough
}

func newAlerts(dir string) *alerts {
	a := &alerts{active: map[string]*alert{}, pending: map[string]time.Time{}}
	if dir != "" {
		a.file = filepath.Join(dir, "alerts.jsonl")
	}
	return a
}

// set records that condition KEY holds (on) or not; it becomes an alert after it held for HOLD.
func (a *alerts) set(key, kind, text string, on bool, hold time.Duration, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !on {
		delete(a.pending, key)
		if al := a.active[key]; al != nil {
			al.Cleared = now.Unix()
			if a.file != "" {
				appendJSONL(a.file, al)
			}
			delete(a.active, key)
		}
		return
	}
	since, ok := a.pending[key]
	if !ok {
		since = now
		a.pending[key] = now
	}
	if al := a.active[key]; al != nil {
		al.Text = text
		return
	}
	if now.Sub(since) >= hold {
		a.active[key] = &alert{Key: key, Kind: kind, Text: text, Since: since.Unix()}
	}
}

// keep drops conditions under PREFIX whose key is not in SEEN (a deleted tunnel's alert clears).
func (a *alerts) keep(prefix string, seen map[string]bool, now time.Time) {
	a.mu.Lock()
	var gone []string
	for k := range a.pending {
		if strings.HasPrefix(k, prefix) && !seen[k] {
			gone = append(gone, k)
		}
	}
	a.mu.Unlock()
	for _, k := range gone {
		a.set(k, "", "", false, 0, now)
	}
}

func (a *alerts) list() []alert {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []alert{}
	for _, al := range a.active {
		out = append(out, *al)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Since != out[j].Since {
			return out[i].Since > out[j].Since
		}
		return out[i].Key < out[j].Key // map order would reshuffle the page at every refresh
	})
	return out
}

// checkAlerts runs every 5 s from the sampler.
func (s *Server) checkAlerts(tun []Tunnel, rows map[string]*liveRow, now time.Time) {
	cfg := s.conf()
	seen := map[string]bool{}
	for _, t := range tun {
		r := rows[t.Name]
		want := t.Enabled || t.Active
		up := t.Active && (r == nil || !r.Metrics || r.Alive)
		k := "down:" + t.Name
		seen[k] = true
		s.al.set(k, "down", t.Name+" is down", want && !up, 30*time.Second, now)
		k = "loss:" + t.Name
		seen[k] = true
		lossy := r != nil && r.Metrics && r.Alive && r.Loss >= cfg.AlertLoss
		text := t.Name + " is losing packets"
		if r != nil {
			text = fmt.Sprintf("%s has lost %.1f%% of packets for 5 minutes", t.Name, r.Loss)
		}
		s.al.set(k, "loss", text, lossy, 5*time.Minute, now)
	}
	for _, t := range tun {
		k := "crash:" + t.Name
		seen[k] = true
		n := s.crashes(t, now)
		s.al.set(k, "crash", fmt.Sprintf("%s keeps crashing: systemd restarted it %d times in 5 minutes (the journal says why)", t.Name, n), n >= crashAlert, 0, now)
	}
	s.al.keep("down:", seen, now)
	s.al.keep("loss:", seen, now)
	s.al.keep("crash:", seen, now)
	kseen := map[string]bool{}
	for _, k := range s.kharejSnap() {
		key := "kharej:" + k.Host
		kseen[key] = true
		s.al.set(key, "kharej", k.Host+" cannot be reached", !k.Online, 2*time.Minute, now) // a channel reset is normal for ~2 min
	}
	s.al.keep("kharej:", kseen, now)
	h := s.hostCached(now)
	s.al.set("disk", "disk", fmt.Sprintf("Disk is %.0f%% full", h.DiskPct), h.DiskPct >= cfg.AlertDisk, 0, now)
	s.al.set("ram", "ram", fmt.Sprintf("RAM is %.0f%% used", h.MemPct), h.MemPct >= cfg.AlertRAM, 2*time.Minute, now)
	exp, life := s.certs.expires(), s.certs.lifetime()
	when := "expires on "
	if exp.Before(now) {
		when = "expired on "
	}
	s.al.set("cert", "cert", "The panel certificate "+when+exp.Format("2006-01-02"),
		!exp.IsZero() && exp.Sub(now) < min(14*24*time.Hour, life/6), 0, now)
	n := s.g.recentFails(now, 10*time.Minute)
	s.al.set("logins", "logins", fmt.Sprintf("%d failed sign-ins in 10 minutes", n), n >= 10, 0, now)
}

type crashMark struct {
	at time.Time
	n  int
}

const (
	crashWindow = 5 * time.Minute
	crashAlert  = 3
)

// crashes is how many times systemd restarted T over the last crashWindow (checkAlerts' goroutine only). A start
// by hand zeroes NRestarts: the window then begins again.
func (s *Server) crashes(t Tunnel, now time.Time) int {
	w := append(s.crash[t.Name], crashMark{now, t.Restarts})
	if w[0].n > t.Restarts {
		w = w[len(w)-1:]
	}
	for len(w) > 1 && now.Sub(w[0].at) > crashWindow {
		w = w[1:]
	}
	s.crash[t.Name] = w
	return t.Restarts - w[0].n
}

func (s *Server) hostCached(now time.Time) Host {
	s.hostMu.Lock()
	defer s.hostMu.Unlock()
	if now.Sub(s.hostAt) > time.Minute {
		s.host, s.hostAt = s.be.Host(), now
	}
	return s.host
}

func (s *Server) apiAlerts(c *call) {
	hist := []alert{}
	readJSONL(s.al.file, func(b []byte) {
		var a alert
		if json.Unmarshal(b, &a) == nil {
			hist = append(hist, a)
		}
	})
	if len(hist) > 200 {
		hist = hist[len(hist)-200:]
	}
	for i, j := 0, len(hist)-1; i < j; i, j = i+1, j-1 {
		hist[i], hist[j] = hist[j], hist[i]
	}
	c.ok(map[string]any{"active": s.al.list(), "history": hist})
}

// ---- scheduler: scheduled speed tests and backups, ACME renewal ----

type schedState struct {
	Speed  int64 `json:"speed"`
	Backup int64 `json:"backup"`
	ACME   int64 `json:"acme"`
	Clean  int64 `json:"clean"`
}

// apiSchedule is what runs by itself next, in unix seconds (0 = off).
func (s *Server) apiSchedule(c *call) {
	var st schedState
	if b, err := os.ReadFile(filepath.Join(s.dataDir, "schedule.json")); err == nil {
		json.Unmarshal(b, &st)
	}
	cfg, now := s.conf(), time.Now().Unix()
	next := func(last int64, every int) int64 {
		if every <= 0 {
			return 0
		}
		return max(now, last+int64(every)*3600)
	}
	var cert int64
	if cfg.CertKind == "acme" && cfg.ACMEName != "" {
		cert = max(now, s.certs.expires().Add(-s.certs.lifetime()/3).Unix())
	}
	c.ok(map[string]any{"speed": next(st.Speed, cfg.SpeedEvery), "speed_every": cfg.SpeedEvery,
		"backup": next(st.Backup, cfg.BackupEvery), "backup_every": cfg.BackupEvery, "cert": cert})
}

// housekeep enforces retention caps across every append-only panel store so a long-running panel never fills the disk.
func (s *Server) housekeep(now time.Time) {
	if s.tr != nil {
		s.tr.prune(now.AddDate(0, 0, -400).Unix())
	}
	if s.wd != nil {
		s.wd.prune(now)
	}
	if s.jobs != nil {
		s.jobs.prune()
	}
	if s.dataDir != "" {
		trimJSONL(filepath.Join(s.dataDir, "speedtests.jsonl"), jsonlKeepLines)
		trimJSONL(filepath.Join(s.dataDir, "alerts.jsonl"), jsonlKeepLines)
	}
}

func (s *Server) schedule(ctx context.Context) {
	f := filepath.Join(s.dataDir, "schedule.json")
	var st schedState
	if b, err := os.ReadFile(f); err == nil {
		json.Unmarshal(b, &st)
	}
	save := func() {
		b, _ := json.Marshal(st)
		os.WriteFile(f, b, 0o600)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
		cfg, now := s.conf(), time.Now()
		s.slowChecks(now)
		if now.Sub(time.Unix(st.Clean, 0)) >= 24*time.Hour {
			st.Clean = now.Unix()
			save()
			s.housekeep(now)
		}
		if cfg.SpeedEvery > 0 && now.Sub(time.Unix(st.Speed, 0)) >= time.Duration(cfg.SpeedEvery)*time.Hour {
			st.Speed = now.Unix()
			save()
			var list []Tunnel
			for _, t := range s.be.Tunnels() {
				if t.Role == "Iran" && t.Active {
					list = append(list, t)
				}
			}
			if len(list) > 0 {
				s.jobs.do("speedtest", "Scheduled speed test", "schedule", func(say func(string, ...any)) error {
					var errs []string
					for _, t := range list {
						if err := s.runSpeedTest(t, 10, true, say); err != nil {
							errs = append(errs, t.Name+": "+err.Error())
						}
					}
					if len(errs) > 0 {
						return fmt.Errorf("%s", strings.Join(errs, "; "))
					}
					return nil
				})
			}
		}
		if cfg.BackupEvery > 0 && now.Sub(time.Unix(st.Backup, 0)) >= time.Duration(cfg.BackupEvery)*time.Hour {
			st.Backup = now.Unix()
			save()
			s.backupNow("schedule", true)
		}
		if cfg.CertKind == "acme" && cfg.ACMEName != "" && s.certs.renewDue(now) &&
			now.Sub(time.Unix(st.ACME, 0)) >= 6*time.Hour {
			st.ACME = now.Unix()
			save()
			s.startACME("schedule", cfg.ACMEName)
		}
		// A fresh panel serves a self-signed certificate, which browsers flag as Not secure (field report
		// 2026-12-05). It asks Let's Encrypt for a certificate for this server's public IP by itself, first a
		// minute after start and then every 6 hours until one is issued; the renewal above keeps it. Choosing
		// the self-signed certificate in Settings turns this off (acme-auto: off).
		if cfg.CertKind == "self" && cfg.ACMEAuto && now.Sub(time.Unix(st.ACME, 0)) >= 6*time.Hour {
			if cfg.ACMEName != "" { // the domain picked at `panel on` whose certificate did not come through yet
				st.ACME = now.Unix()
				save()
				s.startACME("auto", cfg.ACMEName)
			} else if ip := net.ParseIP(s.be.Host().IP); ip != nil && ip.IsGlobalUnicast() && !ip.IsPrivate() {
				st.ACME = now.Unix()
				save()
				s.startACME("auto", ip.String())
			}
		}
	}
}

func (s *Server) apiSettingsAlerts(c *call) {
	var in struct {
		Loss, Disk, RAM               float64
		SpeedEvery, BackupEvery, Keep int
	}
	if c.json(&in) != nil || in.Loss <= 0 || in.Loss > 100 || in.Disk <= 0 || in.Disk > 100 || in.RAM <= 0 || in.RAM > 100 ||
		in.SpeedEvery < 0 || in.SpeedEvery > 24*30 || in.BackupEvery < 0 || in.BackupEvery > 24*30 || in.Keep < 1 || in.Keep > 100 {
		c.fail(http.StatusBadRequest, "Check the numbers: percents 1-100, hours 0-720 (0 = off), keep 1-100.")
		return
	}
	s.cfgMu.Lock()
	s.cfg.AlertLoss, s.cfg.AlertDisk, s.cfg.AlertRAM = in.Loss, in.Disk, in.RAM
	s.cfg.SpeedEvery, s.cfg.BackupEvery, s.cfg.BackupKeep = in.SpeedEvery, in.BackupEvery, in.Keep
	err := s.cfg.Save()
	s.cfgMu.Unlock()
	s.audit(c, "alert and schedule settings", "", errText(err))
	if err != nil {
		c.fail(http.StatusInternalServerError, err.Error())
		return
	}
	c.ok(map[string]bool{"ok": true})
}
