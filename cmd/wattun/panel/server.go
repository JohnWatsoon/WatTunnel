package panel

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

//go:embed web
var webEmbed embed.FS

var webFS fs.FS = webEmbed

// SetDevWebDir serves web/ from DIR on disk instead of the binary (the local dev harness edits it live).
func SetDevWebDir(dir string) { webFS = os.DirFS(dir) }

const csp = "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; " +
	"font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

// cliName is the console command the page names in its help text (sent only after sign-in).
var cliName = "wattun"

// product and repo name the software in the sidebar; like cliName they are sent only after sign-in, so the login
// page does not say what this server runs
const product, productRepo = "WatTunnel", "https://github.com/JohnWatsoon/WatTunnel"

// Server is one running panel.
type Server struct {
	cfgMu   sync.Mutex
	cfg     *Config
	be      Backend
	g       *guard
	base    string // "/<secret>/"
	dataDir string

	liveMu  sync.Mutex
	live    map[string]*liveRow
	last    map[string]lastStats
	lastAt  time.Time
	lossW   map[string][]lossMark  // per tunnel, the last lossWindow of packet totals
	crash   map[string][]crashMark // per tunnel, systemd restart counts over the last crashWindow
	khMu    sync.Mutex
	kh      []Kharej
	khAt    time.Time
	khWake  chan struct{}
	geoWake chan struct{}
	ovSeq   atomic.Int64
	wd      *watchdog

	pendingMu   sync.Mutex
	pendingTOTP string // secret shown on the enrolment screen, not active until a code confirms it

	hub *hub

	jobs   *jobs
	certs  *certStore
	tr     *traffic
	hh     *hostHist
	al     *alerts
	hostMu sync.Mutex
	host   Host
	hostAt time.Time
	tick   int
	ver    versionCache
	geo    geoCache
}

type liveRow struct {
	Name    string  `json:"name"`
	Alive   bool    `json:"alive"`
	Down    float64 `json:"down"`
	Up      float64 `json:"up"`
	RTT     float64 `json:"rtt"`
	Loss    float64 `json:"loss"`
	Streams int64   `json:"streams"`
	Conns   int64   `json:"conns"`
	Metrics bool    `json:"metrics"`

	KernFwd    string `json:"kf,omitempty"`
	KernFwdWhy string `json:"kf_why,omitempty"`
}

// New builds a server over cfg and be; dataDir holds the watchdog record.
func New(cfg *Config, be Backend, dataDir string) *Server {
	s := &Server{cfg: cfg, be: be, g: newGuard(), base: "/" + cfg.Path + "/", dataDir: dataDir,
		live: map[string]*liveRow{}, last: map[string]lastStats{}, lossW: map[string][]lossMark{}, crash: map[string][]crashMark{}, hub: newHub(),
		khWake: make(chan struct{}, 1), geoWake: make(chan struct{}, 1)}
	s.wd = newWatchdog(filepath.Join(dataDir, "outages.jsonl"))
	s.jobs, s.certs, s.tr, s.al = newJobs(""), &certStore{}, newTraffic(dataDir), newAlerts(dataDir)
	s.hh = newHostHist(dataDir)
	s.geoLoad()
	if dataDir != "" {
		s.g.loadSessions(filepath.Join(dataDir, "sessions"))
		s.jobs = newJobs(filepath.Join(dataDir, "jobs"))
		trimJSONL(filepath.Join(dataDir, "speedtests.jsonl"), jsonlKeepLines)
		trimJSONL(filepath.Join(dataDir, "alerts.jsonl"), jsonlKeepLines)
	}
	return s
}

// Run loads FILE, makes the certificate if needed and serves until the process ends.
func Run(file string, be Backend) error {
	return RunContext(context.Background(), file, be)
}

// RunContext is Run bound to ctx: when ctx is cancelled (e.g. SIGTERM from systemd), it drains
// active requests for up to 2 seconds and closes the listener so restarts never wait for TimeoutStopSec.
func RunContext(ctx context.Context, file string, be Backend) error {
	cfg, err := LoadConfig(file)
	if err != nil {
		return err
	}
	dataDir := envOr("WAT_PANEL_DATA", "/var/lib/wattun/panel")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	if err := EnsureCert(cfg.CertFile, cfg.KeyFile, localIPs()); err != nil {
		return fmt.Errorf("certificate: %w", err)
	}
	s := New(cfg, be, dataDir)
	if err := s.certs.load(cfg.CertFile, cfg.KeyFile); err != nil {
		if cfg.CertKind == "self" {
			return fmt.Errorf("certificate: %w", err)
		}
		log.Printf("panel: certificate %s does not load (%v); back to the self-signed one", cfg.CertFile, err)
		if err := useSelfSigned(cfg); err != nil {
			return fmt.Errorf("certificate: %w", err)
		}
		if err := s.certs.load(cfg.CertFile, cfg.KeyFile); err != nil {
			return fmt.Errorf("certificate: %w", err)
		}
		cfg.Save()
	}
	s.StartPollers()
	srv := &http.Server{
		Addr:              fmt.Sprintf(":%d", cfg.Port),
		Handler:           s,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: s.certs.get},
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          log.New(discard{}, "", 0), // TLS handshake noise from scanners
	}
	if ctx != nil && ctx.Done() != nil {
		go func() {
			<-ctx.Done()
			shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if err := srv.Shutdown(shutCtx); err != nil {
				_ = srv.Close()
			}
		}()
	}
	log.Printf("panel: listening on :%d (TLS)", cfg.Port)
	err = srv.ListenAndServeTLS("", "")
	if err == http.ErrServerClosed && ctx != nil && ctx.Err() != nil {
		return nil
	}
	return err
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

// localIPs is every global unicast address of this host (the certificate's SANs).
func localIPs() []net.IP {
	var out []net.IP
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.IsGlobalUnicast() {
			out = append(out, n.IP)
		}
	}
	return out
}

func (s *Server) conf() *Config {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	return s.cfg
}

// StartPollers starts the live sampler, Kharej poller, Geo poller, and initial release check (they run until the process ends).
func (s *Server) StartPollers() {
	ctx := context.Background()
	_ = s.be.Host() // kick off background public-IP resolution immediately so pollGeo has it right away
	go s.pollLive(ctx)
	go s.pollKharej(ctx)
	go s.pollGeo(ctx)
	s.checkVersionAsync(0)
	if s.dataDir != "" {
		go s.schedule(ctx)
	}
}

func (s *Server) wakeKharej() {
	if s.khWake == nil {
		return
	}
	select {
	case s.khWake <- struct{}{}:
	default:
	}
}

func (s *Server) wakeGeo() {
	if s.geoWake == nil {
		return
	}
	select {
	case s.geoWake <- struct{}{}:
	default:
	}
}

// notifyOverview bumps the overview change sequence and pushes an immediate SSE refresh hint so open
// browser tabs re-fetch /api/overview without needing a manual page refresh (4.5.7).
func (s *Server) notifyOverview() {
	seq := s.ovSeq.Add(1)
	if s.hub == nil || s.hub.count() == 0 {
		return
	}
	b, _ := json.Marshal(map[string]any{"refresh": true, "ov_seq": seq})
	s.hub.publish(b)
}

// ServeHTTP: the secret prefix or the nginx 404, nothing in between.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	cfg := s.conf()
	base := "/" + cfg.Path + "/"
	if !allowed(cfg.Allow, ip) {
		notFound(w, r)
		return
	}
	if r.URL.Path == strings.TrimSuffix(base, "/") && !s.g.banned(ip) {
		http.Redirect(w, r, base, http.StatusFound)
		return
	}
	if !strings.HasPrefix(r.URL.Path, base) || s.g.banned(ip) {
		notFound(w, r)
		return
	}
	h := w.Header()
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	rest := strings.TrimPrefix(r.URL.Path, base)
	if strings.HasPrefix(rest, "api/") {
		s.api(w, r, strings.TrimPrefix(rest, "api/"), ip)
		return
	}
	s.static(w, r, rest)
}

func (s *Server) static(w http.ResponseWriter, r *http.Request, rest string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		notFound(w, r)
		return
	}
	if rest == "" {
		rest = "index.html"
	}
	rest = path.Clean(rest)
	b, err := fs.ReadFile(webFS, "web/"+rest)
	if err != nil || strings.Contains(rest, "..") {
		notFound(w, r)
		return
	}
	if rest == "index.html" {
		b = []byte(strings.ReplaceAll(string(b), "{{TITLE}}", htmlEscape(s.conf().Title)))
	}
	// the files are ~180 KB of text that every visit fetched again over a slow link: answer a repeat visit with
	// 304 (ETag, revalidated each time so an update is never served stale) and the first one gzipped
	tag := `"` + etagOf(b) + `"`
	w.Header().Set("Cache-Control", "private, no-cache")
	w.Header().Set("ETag", tag)
	w.Header().Set("Vary", "Accept-Encoding")
	if r.Header.Get("If-None-Match") == tag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	switch path.Ext(rest) {
	case ".html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	case ".css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	case ".js":
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	case ".svg":
		w.Header().Set("Content-Type", "image/svg+xml")
	case ".woff2":
		w.Header().Set("Content-Type", "font/woff2")
	}
	if path.Ext(rest) != ".woff2" && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		w.Header().Set("Content-Encoding", "gzip")
		w.Write(gzipped(tag, b))
		return
	}
	w.Write(b)
}

var (
	gzMu    sync.Mutex
	gzCache = map[string][]byte{} // by ETag: the files are embedded, so the set is small and fixed per binary
)

func etagOf(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:8]) }

func gzipped(tag string, b []byte) []byte {
	gzMu.Lock()
	defer gzMu.Unlock()
	if z, ok := gzCache[tag]; ok {
		return z
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	zw.Write(b)
	zw.Close()
	if len(gzCache) > 64 { // a dev web dir or a changing title: never grow without bound
		clear(gzCache)
	}
	gzCache[tag] = buf.Bytes()
	return gzCache[tag]
}

func htmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func readJSON(r *http.Request, v any) error {
	r.Body = http.MaxBytesReader(nil, r.Body, 64<<10)
	return json.NewDecoder(r.Body).Decode(v)
}

// api routes. Unauthenticated: login, 2fa. Everything else needs a session; every non-GET also needs the
// X-Requested-With header (a cross-site form cannot set it).
func (s *Server) api(w http.ResponseWriter, r *http.Request, route, ip string) {
	if r.Method != http.MethodGet && r.Header.Get("X-Requested-With") != "panel" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "missing request header"})
		return
	}
	switch route {
	case "login":
		s.apiLogin(w, r, ip)
		return
	case "2fa":
		s.api2FA(w, r, ip)
		return
	}
	sess := s.g.session(r)
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "sign in"})
		return
	}
	s.dispatch(w, r, route, ip, sess)
}

func (s *Server) apiLogin(w http.ResponseWriter, r *http.Request, ip string) {
	var in struct{ User, Pass string }
	if r.Method != http.MethodPost || readJSON(r, &in) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	c := s.conf()
	if !checkPassword(c, in.User, in.Pass) {
		s.g.fail(ip)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Wrong username or password."})
		return
	}
	if c.TOTP != "" {
		writeJSON(w, http.StatusOK, map[string]any{"need2fa": true, "ticket": s.g.newTicket(ip)})
		return
	}
	s.g.clear(ip)
	setCookie(w, s.cookiePath(), s.g.newSession(c.User, r), 0)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) api2FA(w http.ResponseWriter, r *http.Request, ip string) {
	var in struct{ Ticket, Code string }
	if r.Method != http.MethodPost || readJSON(r, &in) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	if !s.g.takeTicket(in.Ticket, ip) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "Sign in again.", "restart": true})
		return
	}
	s.cfgMu.Lock()
	c := s.cfg
	ok := false
	if step, good := VerifyTOTP(c.TOTP, in.Code, time.Now(), c.TOTPLast); good {
		c.TOTPLast, ok = step, true
	} else if useRecovery(c, in.Code) {
		ok = true
	}
	var saveErr error
	if ok {
		saveErr = c.Save()
	}
	s.cfgMu.Unlock()
	if !ok {
		s.g.fail(ip)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "Wrong code.", "restart": true,
			"server_time": time.Now().UTC().Format("15:04:05 UTC")})
		return
	}
	if saveErr != nil {
		log.Printf("panel: saving the 2FA replay guard: %v", saveErr)
	}
	s.g.clear(ip)
	setCookie(w, s.cookiePath(), s.g.newSession(c.User, r), 0)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) api2FASetup(w http.ResponseWriter) {
	sec := NewTOTPSecret()
	s.pendingMu.Lock()
	s.pendingTOTP = sec
	s.pendingMu.Unlock()
	c := s.conf()
	uri := TOTPURI(c.Title, c.User, sec)
	q, err := EncodeQR(uri)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"secret": groupBy4(sec), "svg": q.SVG(), "uri": uri})
}

func groupBy4(s string) string {
	var parts []string
	for i := 0; i < len(s); i += 4 {
		parts = append(parts, s[i:min(i+4, len(s))])
	}
	return strings.Join(parts, " ")
}

func (s *Server) api2FAEnable(w http.ResponseWriter, r *http.Request) {
	var in struct{ Code string }
	if readJSON(r, &in) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	s.pendingMu.Lock()
	sec := s.pendingTOTP
	s.pendingMu.Unlock()
	step, ok := VerifyTOTP(sec, in.Code, time.Now(), 0)
	if sec == "" || !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "That code does not match. Check the phone's time and try the next code."})
		return
	}
	plain, hashed := NewRecoveryCodes()
	s.cfgMu.Lock()
	s.cfg.TOTP, s.cfg.TOTPLast, s.cfg.Recovery = sec, step, hashed
	err := s.cfg.Save()
	s.cfgMu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save: " + err.Error()})
		return
	}
	s.pendingMu.Lock()
	s.pendingTOTP = ""
	s.pendingMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "recovery": plain})
}

func (s *Server) api2FADisable(w http.ResponseWriter, r *http.Request) {
	var in struct{ Pass, Code string }
	if readJSON(r, &in) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	c := s.cfg
	_, codeOK := VerifyTOTP(c.TOTP, in.Code, time.Now(), c.TOTPLast)
	if !checkPassword(c, c.User, in.Pass) || !codeOK {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Password or code is wrong."})
		return
	}
	c.TOTP, c.TOTPLast, c.Recovery = "", 0, nil
	if err := c.Save(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) apiPassword(w http.ResponseWriter, r *http.Request) {
	var in struct{ Old, New string }
	if readJSON(r, &in) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	if len(in.New) < 12 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Use at least 12 characters."})
		return
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if !checkPassword(s.cfg, s.cfg.User, in.Old) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "The current password is wrong."})
		return
	}
	h, err := HashPassword(in.New)
	if err == nil {
		s.cfg.PassHash = h
		err = s.cfg.Save()
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// apiUsername changes the sign-in name (field report 2026-12-04: it could only be set at "panel on"). The
// password confirms it; sessions stay signed in, they hold the name only for the audit log.
func (s *Server) apiUsername(w http.ResponseWriter, r *http.Request) {
	var in struct{ User, Pass string }
	if readJSON(r, &in) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	if !validUsername(in.User) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Use 1 to 32 letters, digits, dots, dashes or underscores."})
		return
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if !checkPassword(s.cfg, s.cfg.User, in.Pass) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "The password is wrong."})
		return
	}
	s.cfg.User = in.User
	if err := s.cfg.Save(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": in.User})
}

func validUsername(u string) bool {
	if len(u) < 1 || len(u) > 32 {
		return false
	}
	for _, c := range u {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func (s *Server) apiOverview(w http.ResponseWriter) {
	s.khMu.Lock()
	kh := s.kh
	s.khMu.Unlock()
	if kh == nil {
		kh = []Kharej{}
	}
	tun := s.be.Tunnels()
	if tun == nil {
		tun = []Tunnel{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"host": s.be.Host(), "tunnels": tun, "kharej": kh, "twofa": s.conf().TOTP != "",
		"watchdog": s.wd.summary(tunnelNames(tun), time.Now()), "alerts": s.al.list(), "latest": s.latestVersion(), "geo": s.geoAll(),
		"seq": s.ovSeq.Load(),
	})
}

func tunnelNames(t []Tunnel) []string {
	out := make([]string, len(t))
	for i, x := range t {
		out[i] = x.Name
	}
	return out
}

func (s *Server) known(name string) bool {
	for _, t := range s.be.Tunnels() {
		if t.Name == name {
			return true
		}
	}
	return false
}

func (s *Server) apiHistory(c *call) {
	if !s.known(c.arg[0]) {
		c.fail(http.StatusNotFound, "no such tunnel")
		return
	}
	b := s.be.History(c.arg[0])
	if b == nil {
		b = []byte("[]")
	}
	c.w.Header().Set("Content-Type", "application/json")
	c.w.Write(b)
}

func (s *Server) apiLogs(c *call) {
	if !s.known(c.arg[0]) {
		c.fail(http.StatusNotFound, "no such tunnel")
		return
	}
	n, _ := strconv.Atoi(c.r.URL.Query().Get("n"))
	if n <= 0 || n > 2000 {
		n = 200
	}
	lines := s.be.Logs(c.arg[0], n)
	if lines == nil {
		lines = []string{}
	}
	c.ok(map[string]any{"lines": lines})
}

// ---- live data ----

// pollLive samples every tunnel's /stats once a second while a page is open, turns byte totals into rates (down
// = what users receive: bytes in on Iran, bytes out on Kharej — the dashboard's rule, mgr/home.go sampleTunnel)
// and pushes one SSE frame to every open page. With no page open it samples every 5 s: enough for the watchdog
// and the traffic totals, which work on deltas.
func (s *Server) pollLive(ctx context.Context) {
	for {
		s.sample(time.Now())
		every := time.Second
		if s.hub.count() == 0 {
			every = 5 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		case <-s.hub.joined:
		}
	}
}

func (s *Server) sample(now time.Time) {
	tun := s.be.Tunnels()
	// A browser that joins right after a sample gets that sample again: over so short a time a new one has no rate, so
	// it would report 0 MB/s and drop the bytes in between from the traffic history.
	s.liveMu.Lock()
	if d := now.Sub(s.lastAt); d >= 0 && d <= 200*time.Millisecond && len(s.live) > 0 {
		rows := make([]*liveRow, 0, len(tun))
		for _, t := range tun {
			if r := s.live[t.Name]; r != nil {
				rows = append(rows, r)
			}
		}
		at := s.lastAt
		s.liveMu.Unlock()
		s.publishLive(at, rows)
		return
	}
	s.liveMu.Unlock()
	// Fetch stats before taking liveMu so a slow loopback metrics call never stalls /api/overview or /api/live.
	type statRes struct {
		lastStats
		ok bool
	}
	fetched, began := make([]statRes, len(tun)), time.Now()
	for i, t := range tun {
		fetched[i].Counters, fetched[i].ok = s.be.Stats(t.Name)
		fetched[i].at = now.Add(time.Since(began))
	}
	rows := make([]*liveRow, 0, len(tun))
	s.liveMu.Lock()
	seen := map[string]bool{}
	var allDown, allUp float64
	for i, t := range tun {
		seen[t.Name] = true
		row := &liveRow{Name: t.Name}
		c, ok := fetched[i].lastStats, fetched[i].ok
		row.Metrics = ok
		if ok {
			row.Alive, row.RTT, row.Streams, row.Conns = c.Alive, c.RTTms, c.Streams, c.Conns
			row.KernFwd, row.KernFwdWhy = c.KernFwd, c.KernFwdWhy
			p, had := s.last[t.Name]
			if p.From != c.From { // the sum of other processes: the difference is not traffic
				had = false
				delete(s.lossW, t.Name)
			}
			row.Loss = s.windowLoss(t.Name, c.Counters, now)
			in, out := c.BytesIn, c.BytesOut
			if t.Role == "Kharej" {
				in, out = out, in
			}
			// the time since this tunnel's own last answer: after one it did not give, or one that was slow, the time since
			// the last round would turn the bytes of many seconds into one false peak
			dt := c.at.Sub(p.at).Seconds()
			if had && dt > 0.2 {
				pin, pout := p.BytesIn, p.BytesOut
				if t.Role == "Kharej" {
					pin, pout = pout, pin
				}
				if in >= pin && out >= pout {
					row.Down, row.Up = (in-pin)/dt, (out-pout)/dt
					s.tr.add(t.Name, in-pin, out-pout, dt, now)
					if dt >= minSample {
						allDown, allUp = allDown+row.Down, allUp+row.Up
					}
				}
			}
			if prev := s.live[t.Name]; had && dt <= 0.2 && prev != nil {
				row.Down, row.Up = prev.Down, prev.Up // too soon for a rate: the bytes count with the next answer
			} else {
				s.last[t.Name] = c
			}
		}
		up := t.Active && (!ok || c.Alive)
		s.wd.observe(t.Name, t.Enabled || t.Active, up, now)
		rows = append(rows, row)
	}
	for n := range s.last {
		if !seen[n] {
			delete(s.last, n)
			delete(s.lossW, n)
			delete(s.crash, n)
		}
	}
	s.tr.mark(now, allDown, allUp)
	s.lastAt = now
	s.live = map[string]*liveRow{}
	for _, r := range rows {
		s.live[r.Name] = r
	}
	live := s.live
	s.liveMu.Unlock()
	if s.tick++; s.tick%5 == 0 {
		s.checkAlerts(tun, live, now)
	}
	s.publishLive(now, rows)
}

func (s *Server) publishLive(at time.Time, rows []*liveRow) {
	if s.hub.count() > 0 {
		b, _ := json.Marshal(map[string]any{"t": at.Unix(), "ov_seq": s.ovSeq.Load(), "tunnels": rows})
		s.hub.publish(b)
	}
}

// lastStats is a tunnel's last answer and when it came.
type lastStats struct {
	Counters
	at time.Time
}

// lossMark is one sample of a tunnel's packet totals.
type lossMark struct {
	at            time.Time
	pkts, retrans float64
}

const lossWindow = 30 * time.Second

// windowLoss is the share of packets sent again over the last lossWindow, in percent. The engine's loss_pct is one
// congestion-control interval, so a quiet interval with two retransmits out of three packets read as 63 % "Lossy"
// on a tunnel that lost 0.5 % (iran2, 2026-11-27). Below 200 packets in the window there is too little to judge: 0.
// A binary without the totals (pkts_out = 0) keeps loss_pct. liveMu held.
func (s *Server) windowLoss(name string, c Counters, now time.Time) float64 {
	if c.PktsOut == 0 {
		return c.LossPct
	}
	w := append(s.lossW[name], lossMark{now, c.PktsOut, c.Retrans})
	if w[0].pkts > c.PktsOut { // the tunnel restarted: its totals began again
		w = w[len(w)-1:]
	}
	i := 0
	for i < len(w)-1 && now.Sub(w[i+1].at) >= lossWindow {
		i++
	}
	if i > 0 {
		n := copy(w, w[i:])
		w = w[:n]
	}
	s.lossW[name] = w
	dp, dr := c.PktsOut-w[0].pkts, c.Retrans-w[0].retrans
	if dp < 200 || dr <= 0 {
		return 0
	}
	return min(100, dr/dp*100)
}

func (s *Server) syncKharej() {
	kh := s.be.Kharej()
	now := time.Now()
	s.hh.add("here", s.be.Host(), now)
	for _, k := range kh {
		if k.Online && k.Res != nil {
			s.hh.add(k.Host, *k.Res, now)
		}
	}
	prevB, _ := json.Marshal(s.kharejSnap())
	nextB, _ := json.Marshal(kh)
	s.khMu.Lock()
	s.kh = kh
	s.khAt = time.Now()
	s.khMu.Unlock()
	needGeo := false
	s.geo.mu.Lock()
	for _, k := range kh {
		if publicAddr(k.Host) {
			if _, ok := s.geo.m[k.Host]; !ok {
				needGeo = true
			}
		}
	}
	s.geo.mu.Unlock()
	if needGeo {
		s.wakeGeo()
	}
	verChanged := false
	for _, k := range kh {
		if s.noteLatest(k.Version) {
			verChanged = true
		}
	}
	if verChanged {
		s.syncUpdateAlerts(time.Now())
	}
	if !bytes.Equal(prevB, nextB) || verChanged {
		s.notifyOverview()
	}
}

func (s *Server) pollKharej(ctx context.Context) {
	for {
		s.syncKharej()
		every := 10 * time.Second
		if s.hub.count() == 0 {
			every = 30 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-s.khWake:
		case <-time.After(every):
		}
	}
}

// apiLive is the SSE stream: one "data:" frame per second.
func (s *Server) apiLive(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "streaming unsupported"})
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	ch := s.hub.sub()
	defer s.hub.unsub(ch)
	s.khMu.Lock()
	stale := s.khAt.IsZero() || time.Since(s.khAt) > 2*time.Second
	s.khMu.Unlock()
	if stale {
		s.wakeKharej()
	}
	bw := bufio.NewWriter(w)
	for {
		select {
		case <-r.Context().Done():
			return
		case b := <-ch:
			bw.WriteString("data: ")
			bw.Write(b)
			bw.WriteString("\n\n")
			if bw.Flush() != nil {
				return
			}
			fl.Flush()
		}
	}
}

type hub struct {
	mu     sync.Mutex
	subs   map[chan []byte]bool
	joined chan struct{} // a page opened: the sampler leaves its idle pace at once
}

func newHub() *hub { return &hub{subs: map[chan []byte]bool{}, joined: make(chan struct{}, 1)} }

func (h *hub) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}

func (h *hub) sub() chan []byte {
	ch := make(chan []byte, 4)
	h.mu.Lock()
	h.subs[ch] = true
	h.mu.Unlock()
	select {
	case h.joined <- struct{}{}:
	default:
	}
	return ch
}

func (h *hub) unsub(ch chan []byte) {
	h.mu.Lock()
	delete(h.subs, ch)
	h.mu.Unlock()
}

func (h *hub) publish(b []byte) {
	h.mu.Lock()
	for ch := range h.subs {
		select {
		case ch <- b:
		default: // a slow page skips a frame instead of stalling the sampler
		}
	}
	h.mu.Unlock()
}

// cookiePath is the secret prefix the session cookie is scoped to.
func (s *Server) cookiePath() string { return "/" + s.conf().Path + "/" }
