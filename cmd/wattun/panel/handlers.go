package panel

// Phase-1 handlers adapted to the route table, and the panel audit log.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// body puts the already-read request body back for the handlers that read r.Body themselves.
func (c *call) body2r() *http.Request {
	c.r.Body = io.NopCloser(bytes.NewReader(c.body))
	return c.r
}

func (s *Server) apiMe(c *call) {
	// Called once per panel visit / sign-in: wake exit-server & geo pollers right away and check for a new
	// WatTunnel release in the background (60 s cooldown), pushing any update over SSE without a page refresh.
	s.wakeKharej()
	s.wakeGeo()
	s.checkVersionAsync(60 * time.Second)
	cfg := s.conf()
	c.ok(map[string]any{"user": cfg.User, "twofa": cfg.TOTP != "", "recovery_left": len(cfg.Recovery), "title": cfg.Title, "cli": cliName,
		"product": product, "repo": productRepo})
}

func (s *Server) apiOverviewR(c *call) { s.apiOverview(c.w) }
func (s *Server) apiLiveR(c *call)     { s.apiLive(c.w, c.r) }

func (s *Server) apiLocalIPs(c *call) {
	ips := s.be.LocalIPs()
	if ips == nil {
		ips = []LocalIP{}
	}
	c.ok(map[string]any{"ips": ips})
}

func (s *Server) apiLogout(c *call) {
	s.g.drop(c.r)
	setCookie(c.w, s.cookiePath(), "", -1)
	c.ok(map[string]bool{"ok": true})
}

func (s *Server) apiLogoutAll(c *call) {
	s.g.dropAll()
	setCookie(c.w, s.cookiePath(), "", -1)
	s.audit(c, "sign out everywhere", "", "ok")
	c.ok(map[string]bool{"ok": true})
}

func (s *Server) api2FASetupR(c *call) { s.api2FASetup(c.w) }
func (s *Server) api2FAEnableR(c *call) {
	s.api2FAEnable(c.w, c.body2r())
	s.audit(c, "2fa on", "", "")
}
func (s *Server) api2FADisableR(c *call) {
	s.api2FADisable(c.w, c.body2r())
	s.audit(c, "2fa off", "", "")
}
func (s *Server) apiPasswordR(c *call) {
	s.apiPassword(c.w, c.body2r())
	s.audit(c, "password", "", "")
}

func (s *Server) apiUsernameR(c *call) {
	s.apiUsername(c.w, c.body2r())
	s.audit(c, "username", "", "")
}

func (s *Server) apiSessions(c *call) { c.ok(map[string]any{"sessions": s.g.list(c.r)}) }

func (s *Server) apiSessionDrop(c *call) {
	if !s.g.dropID(c.arg[0]) {
		c.fail(http.StatusNotFound, "no such session")
		return
	}
	s.audit(c, "sign out a session", c.arg[0], "ok")
	c.ok(map[string]bool{"ok": true})
}

// ---- audit: every change, who, from where, what came of it (features §2) ----

type auditRow struct {
	T      int64  `json:"t"`
	User   string `json:"user"`
	IP     string `json:"ip"`
	Action string `json:"action"`
	Target string `json:"target,omitempty"`
	Result string `json:"result,omitempty"`
}

var (
	auditMu sync.Mutex
	jsonlMu sync.Mutex
)

const (
	auditRotateBytes = 2 << 20 // 2 MB live + 1 rotated generation (.1) = 4 MB max
	jsonlMaxBytes    = 1 << 20 // 1 MB trigger before trimming append-only JSONL history
	jsonlKeepLines   = 500     // kept lines on trim (API surfaces newest 200)
)

func atomicReplace(tmp, dst string) error {
	if err := os.Rename(tmp, dst); err != nil {
		// Windows rejects Rename onto an existing file; remove + retry once.
		os.Remove(dst)
		return os.Rename(tmp, dst)
	}
	return nil
}

func (s *Server) audit(c *call, action, target, result string) {
	if s.dataDir == "" {
		return
	}
	row := auditRow{T: time.Now().Unix(), IP: c.ip, Action: action, Target: target, Result: result}
	if c.sess != nil {
		row.User = c.sess.User
	}
	b, _ := json.Marshal(row)
	auditMu.Lock()
	defer auditMu.Unlock()
	f := filepath.Join(s.dataDir, "audit.jsonl")
	if fi, err := os.Stat(f); err == nil && fi.Size() >= auditRotateBytes {
		atomicReplace(f, f+".1")
	}
	if fh, err := os.OpenFile(f, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		fh.Write(append(b, '\n'))
		fh.Close()
	}
}

func (s *Server) apiAudit(c *call) {
	rows := []auditRow{}
	readJSONL(filepath.Join(s.dataDir, "audit.jsonl"), func(b []byte) {
		var r auditRow
		if json.Unmarshal(b, &r) == nil && r.Action != "" { // versions before 5.0.0 wrote a failed read as a row without an action
			rows = append(rows, r)
		}
	})
	if len(rows) > 300 {
		rows = rows[len(rows)-300:]
	}
	for i, j := 0, len(rows)-1; i < j; i, j = i+1, j-1 {
		rows[i], rows[j] = rows[j], rows[i]
	}
	c.ok(map[string]any{"rows": rows})
}

func readJSONL(file string, fn func([]byte)) {
	f, err := os.Open(file)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		fn(sc.Bytes())
	}
}

func appendJSONL(file string, v any) {
	appendJSONLBounded(file, v, jsonlMaxBytes, jsonlKeepLines)
}

func appendJSONLBounded(file string, v any, maxBytes int64, keep int) {
	if file == "" {
		return
	}
	b, _ := json.Marshal(v)
	jsonlMu.Lock()
	defer jsonlMu.Unlock()
	if fh, err := os.OpenFile(file, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		fh.Write(append(b, '\n'))
		fh.Close()
	}
	if maxBytes > 0 && keep > 0 {
		if fi, err := os.Stat(file); err == nil && fi.Size() > maxBytes {
			trimJSONLLocked(file, keep)
		}
	}
}

// trimJSONL keeps only the newest KEEP non-empty lines of FILE, rewriting atomically when trimmed.
func trimJSONL(file string, keep int) {
	if file == "" || keep <= 0 {
		return
	}
	jsonlMu.Lock()
	defer jsonlMu.Unlock()
	trimJSONLLocked(file, keep)
}

func trimJSONLLocked(file string, keep int) {
	var lines []string
	readJSONL(file, func(b []byte) {
		if len(b) > 0 {
			lines = append(lines, string(b))
		}
	})
	if len(lines) <= keep {
		return
	}
	lines = lines[len(lines)-keep:]
	var sb strings.Builder
	for _, l := range lines {
		sb.WriteString(l)
		sb.WriteByte('\n')
	}
	tmp := file + ".tmp"
	if os.WriteFile(tmp, []byte(sb.String()), 0o600) == nil {
		atomicReplace(tmp, file)
	}
}
