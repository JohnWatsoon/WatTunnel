package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	rdebug "runtime/debug"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/JohnWatsoon/WatTunnel/internal/daemonctl"
	"github.com/JohnWatsoon/WatTunnel/wat"
)

var activeSup atomic.Pointer[Supervisor]

func activeSupervisor() *Supervisor {
	return activeSup.Load()
}

type tunnelMeta struct {
	Carrier     string
	Mode        string
	MetricsAddr string
}

type tunnelRunOpts struct {
	daemonMode bool
	logf       func(string, ...any)
	logRing    *logRing
	onReady    func(tunnelMeta)
}

type managedTunnel struct {
	name       string
	cfgPath    string
	state      string // active, starting, failed, inactive, stopping
	enabled    bool
	restarts   int
	lastError  string
	carrier    string
	mode       string
	metrics    string
	startedAt  time.Time
	desiredUp  bool
	cancel     context.CancelFunc
	done       chan struct{}
	logs       *logRing
	backoffIdx int
}

// Supervisor manages multiple tunnels inside one wattund process.
// Each tunnel runs in its own cancellable goroutine with isolated panic recovery,
// per-tunnel registry/limiter/log ring, and exponential backoff restarts.
type Supervisor struct {
	confDir   string
	runDir    string
	sockPath  string
	startedAt time.Time

	mu      sync.Mutex
	tunnels map[string]*managedTunnel
	closed  bool

	srv *http.Server
	ln  net.Listener
}

var restartBackoffs = []time.Duration{
	2 * time.Second,
	5 * time.Second,
	15 * time.Second,
	30 * time.Second,
}

func newSupervisor(confDir, runDir, sockPath string) *Supervisor {
	return &Supervisor{
		confDir:   confDir,
		runDir:    runDir,
		sockPath:  sockPath,
		startedAt: time.Now(),
		tunnels:   map[string]*managedTunnel{},
	}
}

func (s *Supervisor) configureProcessMemory() {
	hp := wat.HostProfile()
	if hp.TotalRAMMB <= 0 {
		return
	}
	memLim, memBud := memDefaults(hp.TotalRAMMB, 1)
	wat.SetMemBudget(memBud)
	if os.Getenv("GOMEMLIMIT") == "" {
		rdebug.SetMemoryLimit(memLim)
	}
	if os.Getenv("GOGC") == "" {
		if hp.Tier == wat.TierLean || hp.TotalRAMMB <= 2560 {
			rdebug.SetGCPercent(50)
		} else {
			rdebug.SetGCPercent(60)
		}
	}
}

func (s *Supervisor) scanConfigsLocked() error {
	ents, err := os.ReadDir(s.confDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	enabledList, err := daemonctl.LoadEnabled(s.confDir)
	if err != nil {
		log.Printf("daemon: reading .daemon-enabled: %v", err)
	}
	enabledSet := map[string]bool{}
	for _, n := range enabledList {
		enabledSet[n] = true
	}

	present := map[string]bool{}
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yml") {
			continue
		}
		name := strings.TrimSuffix(e.Name(), ".yml")
		if !daemonctl.ValidTunnelName(name) {
			continue
		}
		present[name] = true
		cfgPath := filepath.Join(s.confDir, e.Name())
		mt, ok := s.tunnels[name]
		if !ok {
			mt = &managedTunnel{
				name:    name,
				cfgPath: cfgPath,
				state:   "inactive",
				logs:    &logRing{},
			}
			s.tunnels[name] = mt
		}
		mt.cfgPath = cfgPath
		mt.enabled = enabledSet[name]
		if mt.carrier == "" || mt.mode == "" || mt.metrics == "" {
			if b, rerr := os.ReadFile(cfgPath); rerr == nil {
				if cfg, perr := parseConfig(string(b), nil); perr == nil {
					if v, _ := cfg.get("carrier"); v != "" && mt.carrier == "" {
						mt.carrier = v
					}
					if v, _ := cfg.get("mode"); v != "" && mt.mode == "" {
						mt.mode = v
					}
					if v, _ := cfg.get("metrics"); v != "" && mt.metrics == "" {
						mt.metrics = v
					}
				}
			}
		}
	}
	for name, mt := range s.tunnels {
		if !present[name] && !mt.desiredUp {
			delete(s.tunnels, name)
		}
	}
	return nil
}

func (s *Supervisor) StartAllEnabled() error {
	s.mu.Lock()
	if err := s.scanConfigsLocked(); err != nil {
		s.mu.Unlock()
		return err
	}
	var toStart []string
	for name, mt := range s.tunnels {
		if mt.enabled && !mt.desiredUp {
			toStart = append(toStart, name)
		}
	}
	s.mu.Unlock()
	sort.Strings(toStart)
	for _, name := range toStart {
		if err := s.Start(name); err != nil {
			log.Printf("daemon: failed to start %s: %v", name, err)
		}
	}
	return nil
}

func (s *Supervisor) Health() daemonctl.HealthInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	running := 0
	for _, mt := range s.tunnels {
		if mt.state == "active" || mt.state == "starting" {
			running++
		}
	}
	return daemonctl.HealthInfo{
		Version:   wat.Version,
		PID:       os.Getpid(),
		UptimeSec: int64(time.Since(s.startedAt).Seconds()),
		Tunnels:   len(s.tunnels),
		Running:   running,
		ConfDir:   s.confDir,
		RunDir:    s.runDir,
	}
}

func fmtDaemonUptime(sec int64) string {
	if sec < 0 {
		return ""
	}
	switch {
	case sec >= 86400:
		return fmt.Sprintf("%dd %dh", sec/86400, (sec%86400)/3600)
	case sec >= 3600:
		return fmt.Sprintf("%dh %dm", sec/3600, (sec%3600)/60)
	default:
		return fmt.Sprintf("%dm", sec/60)
	}
}

func (s *Supervisor) Tunnels() map[string]daemonctl.TunnelStatus {
	s.mu.Lock()
	_ = s.scanConfigsLocked()
	out := make(map[string]daemonctl.TunnelStatus, len(s.tunnels))
	now := time.Now()
	for name, mt := range s.tunnels {
		st := daemonctl.TunnelStatus{
			Name:        name,
			State:       mt.state,
			Enabled:     mt.enabled,
			Restarts:    mt.restarts,
			LastError:   mt.lastError,
			ConfigPath:  mt.cfgPath,
			MetricsAddr: mt.metrics,
			Carrier:     mt.carrier,
			Mode:        mt.mode,
		}
		if (mt.state == "active" || mt.state == "starting") && !mt.startedAt.IsZero() {
			sec := int64(now.Sub(mt.startedAt).Seconds())
			st.UptimeSec = sec
			st.Uptime = fmtDaemonUptime(sec)
			st.StartedAtUnix = mt.startedAt.Unix()
		}
		out[name] = st
	}
	s.mu.Unlock()
	return out
}

func (s *Supervisor) Start(name string) error {
	if !daemonctl.ValidTunnelName(name) {
		return fmt.Errorf("invalid tunnel name %q", name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("daemon is shutting down")
	}
	cfgPath := filepath.Join(s.confDir, name+".yml")
	if _, err := os.Stat(cfgPath); err != nil {
		return fmt.Errorf("config not found: %s", cfgPath)
	}
	mt, ok := s.tunnels[name]
	if !ok {
		mt = &managedTunnel{
			name:    name,
			cfgPath: cfgPath,
			state:   "inactive",
			logs:    &logRing{},
		}
		s.tunnels[name] = mt
	}
	mt.cfgPath = cfgPath
	if mt.desiredUp && mt.cancel != nil {
		return nil
	}
	s.launchLocked(mt)
	return nil
}

func (s *Supervisor) launchLocked(mt *managedTunnel) {
	ctx, cancel := context.WithCancel(context.Background())
	prev, done := mt.done, make(chan struct{})
	mt.desiredUp = true
	mt.cancel = cancel
	mt.done = done
	mt.state = "starting"
	mt.lastError = ""
	mt.startedAt = time.Now()
	go func() {
		if prev != nil {
			<-prev // a slow stop (Stop gives up after 10 s) still holds the ports and writes this tunnel's state
		}
		s.supervise(ctx, mt, done)
	}()
}

func (s *Supervisor) supervise(ctx context.Context, mt *managedTunnel, done chan struct{}) {
	defer close(done)
	logf := func(format string, a ...any) {
		msg := fmt.Sprintf("[%s] %s", mt.name, fmt.Sprintf(format, a...))
		_, _ = mt.logs.Write([]byte(time.Now().Format(time.RFC3339) + " " + msg + "\n"))
		log.Print(msg)
	}
	for {
		if ctx.Err() != nil {
			s.mu.Lock()
			mt.state = "inactive"
			mt.startedAt = time.Time{}
			s.mu.Unlock()
			return
		}
		s.mu.Lock()
		mt.state = "starting"
		mt.startedAt = time.Now()
		cfgPath := mt.cfgPath
		s.mu.Unlock()

		var runErr error
		runStart := time.Now()
		func() {
			defer func() {
				if r := recover(); r != nil {
					runErr = fmt.Errorf("panic: %v", r)
					logf("recovered panic: %v", r)
				}
			}()
			opts := tunnelRunOpts{
				daemonMode: true,
				logf:       logf,
				logRing:    mt.logs,
				onReady: func(meta tunnelMeta) {
					s.mu.Lock()
					if meta.Carrier != "" {
						mt.carrier = meta.Carrier
					}
					if meta.Mode != "" {
						mt.mode = meta.Mode
					}
					if meta.MetricsAddr != "" {
						mt.metrics = meta.MetricsAddr
					}
					if mt.desiredUp && ctx.Err() == nil {
						mt.state = "active"
						mt.lastError = ""
					}
					s.mu.Unlock()
				},
			}
			runErr = runTunnel(ctx, []string{"-config", cfgPath}, opts)
		}()

		if ctx.Err() != nil {
			s.mu.Lock()
			mt.state = "inactive"
			mt.startedAt = time.Time{}
			s.mu.Unlock()
			return
		}
		if runErr == nil {
			s.mu.Lock()
			mt.state = "inactive"
			mt.desiredUp = false
			mt.cancel = nil
			mt.startedAt = time.Time{}
			s.mu.Unlock()
			return
		}

		// Reset backoff if the tunnel ran stably for at least 60s.
		if time.Since(runStart) >= 60*time.Second {
			s.mu.Lock()
			mt.backoffIdx = 0
			s.mu.Unlock()
		}
		s.mu.Lock()
		idx := mt.backoffIdx
		if idx >= len(restartBackoffs) {
			idx = len(restartBackoffs) - 1
		} else {
			mt.backoffIdx++
		}
		wait := restartBackoffs[idx]
		mt.state = "failed"
		mt.lastError = runErr.Error()
		mt.restarts++
		s.mu.Unlock()
		logf("tunnel exited (%v); restarting in %s", runErr, wait)

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			s.mu.Lock()
			mt.state = "inactive"
			mt.startedAt = time.Time{}
			s.mu.Unlock()
			return
		case <-timer.C:
		}
	}
}

func (s *Supervisor) Stop(name string) error {
	s.mu.Lock()
	mt, ok := s.tunnels[name]
	if !ok {
		s.mu.Unlock()
		return nil
	}
	cancel := mt.cancel
	done := mt.done
	mt.desiredUp = false
	mt.cancel = nil // done stays: the next start waits for it
	if cancel != nil {
		mt.state = "stopping"
	} else {
		mt.state = "inactive"
	}
	s.mu.Unlock()

	if cancel != nil {
		cancel()
		if done != nil {
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				return fmt.Errorf("timeout stopping tunnel %s", name)
			}
		}
	}
	s.mu.Lock()
	if cur, ok := s.tunnels[name]; ok && !cur.desiredUp {
		cur.state = "inactive"
		cur.startedAt = time.Time{}
	}
	s.mu.Unlock()
	return nil
}

func (s *Supervisor) Restart(name string) error {
	if err := s.Stop(name); err != nil {
		return err
	}
	return s.Start(name)
}

func (s *Supervisor) Enable(name string, now bool) error {
	if !daemonctl.ValidTunnelName(name) {
		return fmt.Errorf("invalid tunnel name %q", name)
	}
	if err := daemonctl.SetEnabled(s.confDir, name, true); err != nil {
		return err
	}
	s.mu.Lock()
	if mt, ok := s.tunnels[name]; ok {
		mt.enabled = true
	}
	s.mu.Unlock()
	if now {
		return s.Start(name)
	}
	return nil
}

func (s *Supervisor) Disable(name string, now bool) error {
	if !daemonctl.ValidTunnelName(name) {
		return fmt.Errorf("invalid tunnel name %q", name)
	}
	if err := daemonctl.SetEnabled(s.confDir, name, false); err != nil {
		return err
	}
	s.mu.Lock()
	if mt, ok := s.tunnels[name]; ok {
		mt.enabled = false
	}
	s.mu.Unlock()
	if now {
		return s.Stop(name)
	}
	return nil
}

func (s *Supervisor) Reload() error {
	s.mu.Lock()
	if err := s.scanConfigsLocked(); err != nil {
		s.mu.Unlock()
		return err
	}
	var startList, stopList []string
	for name, mt := range s.tunnels {
		_, err := os.Stat(mt.cfgPath)
		exists := err == nil
		if mt.enabled && exists && !mt.desiredUp {
			startList = append(startList, name)
		} else if (!mt.enabled || !exists) && mt.desiredUp {
			stopList = append(stopList, name)
		}
	}
	s.mu.Unlock()
	for _, name := range stopList {
		if err := s.Stop(name); err != nil {
			log.Printf("daemon reload: stop %s: %v", name, err)
		}
	}
	for _, name := range startList {
		if err := s.Start(name); err != nil {
			log.Printf("daemon reload: start %s: %v", name, err)
		}
	}
	return nil
}

func (s *Supervisor) Logs(name string, n int) ([]string, error) {
	s.mu.Lock()
	mt, ok := s.tunnels[name]
	s.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("unknown tunnel %q", name)
	}
	if n <= 0 {
		n = 50
	}
	return mt.logs.tail(n), nil
}

func (s *Supervisor) ServeUnix() error {
	if err := os.MkdirAll(filepath.Dir(s.sockPath), 0o755); err != nil {
		return err
	}
	_ = os.Remove(s.sockPath)
	ln, err := net.Listen("unix", s.sockPath)
	if err != nil {
		return err
	}
	if err := os.Chmod(s.sockPath, 0o600); err != nil && runtime.GOOS != "windows" {
		_ = ln.Close()
		return err
	}
	srv := &http.Server{Handler: daemonctl.NewHandler(s)}
	s.mu.Lock()
	s.ln = ln
	s.srv = srv
	s.mu.Unlock()
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("daemon control socket: %v", err)
		}
	}()
	return nil
}

func (s *Supervisor) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	srv := s.srv
	ln := s.ln
	names := make([]string, 0, len(s.tunnels))
	for name := range s.tunnels {
		names = append(names, name)
	}
	s.mu.Unlock()

	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
	}
	if ln != nil {
		_ = ln.Close()
	}
	if s.sockPath != "" {
		_ = os.Remove(s.sockPath)
	}

	var wg sync.WaitGroup
	for _, name := range names {
		wg.Add(1)
		go func(n string) {
			defer wg.Done()
			_ = s.Stop(n)
		}(name)
	}
	wg.Wait()
}

func runDaemon(args []string) error {
	fs := flag.NewFlagSet("wattund-daemon", flag.ContinueOnError)
	_ = fs.Bool("daemon", false, "run as multi-tunnel supervisor daemon")
	prefix := os.Getenv("WAT_PREFIX")
	if prefix == "" {
		prefix = "wattun"
	}
	defConf := os.Getenv("WAT_CONF")
	if defConf == "" {
		defConf = "/etc/" + prefix
	}
	defRun := os.Getenv("WAT_RUN")
	if defRun == "" {
		defRun = "/run/" + prefix
	}
	defSock := os.Getenv("WAT_DAEMON_SOCK")
	if defSock == "" {
		defSock = filepath.Join(defRun, "daemon.sock")
	}
	confDir := fs.String("conf-dir", defConf, "directory holding tunnel *.yml configs and .daemon-enabled")
	runDir := fs.String("run-dir", defRun, "runtime directory for locks and daemon.sock")
	sockPath := fs.String("sock", defSock, "Unix domain socket path for daemon control API")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := os.MkdirAll(*confDir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(*runDir, 0o755); err != nil {
		return err
	}

	sup := newSupervisor(*confDir, *runDir, *sockPath)
	sup.configureProcessMemory()
	activeSup.Store(sup)
	defer activeSup.Store(nil)

	if err := sup.ServeUnix(); err != nil {
		return fmt.Errorf("listen %s: %w", *sockPath, err)
	}
	if err := sup.StartAllEnabled(); err != nil {
		sup.Close()
		return err
	}
	log.Printf("wattun %s daemon ready (conf=%s sock=%s pid=%d)", wat.Version, *confDir, *sockPath, os.Getpid())

	scvStop := make(chan struct{})
	defer close(scvStop)
	go func() {
		tk := time.NewTicker(60 * time.Second)
		defer tk.Stop()
		var lastGCCycles uint64
		for {
			select {
			case <-scvStop:
				return
			case <-tk.C:
				lastGCCycles = maybeScavengeMem(false, lastGCCycles)
			}
		}
	}()

	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sig)
	for {
		got := <-sig
		if got == syscall.SIGHUP {
			log.Printf("daemon: SIGHUP received, reloading")
			if err := sup.Reload(); err != nil {
				log.Printf("daemon: reload error: %v", err)
			}
			continue
		}
		log.Printf("daemon: %v received, shutting down", got)
		sup.Close()
		return nil
	}
}
