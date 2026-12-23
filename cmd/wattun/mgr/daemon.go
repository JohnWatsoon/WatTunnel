package mgr

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/JohnWatsoon/WatTunnel/internal/daemonctl"
)

func daemonUnitPath() string {
	return filepath.Join("/etc/systemd/system", P.DaemonUnit)
}

func daemonUnitContent() string {
	return fmt.Sprintf(`[Unit]
Description=WatTun Single-Daemon Multi-Tunnel Supervisor (%s)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=%s -daemon -conf-dir %s -run-dir %s -sock %s
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=2
LimitNOFILE=1048576
LimitMEMLOCK=infinity
AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_PACKET AF_NETLINK AF_UNIX
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RuntimeDirectory=%s
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
ReadWritePaths=%s %s
ExecStartPre=+-/usr/bin/touch /run/xtables.lock
ReadWritePaths=-/run/xtables.lock

[Install]
WantedBy=multi-user.target
`, P.Prefix, engineBin(), P.Conf, P.Run, P.DaemonSock, P.Prefix, P.Conf, P.Run)
}

func ensureDaemonUnit() error {
	body := daemonUnitContent()
	p := daemonUnitPath()
	if cur, err := os.ReadFile(p); err == nil && string(cur) == body {
		return nil
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		return err
	}
	return Systemctl("daemon-reload")
}

// DaemonInfo summarizes the local single-daemon state for CLI, TUI, and Web Panel.
type DaemonInfo struct {
	Active  bool
	Stale   bool
	PID     int
	Version string
	Uptime  int64
	Running int
	Tunnels int
}

// DaemonStatusInfo queries the running single-daemon supervisor (TTY-free).
func DaemonStatusInfo() DaemonInfo {
	cl := daemonClient()
	if cl == nil {
		return DaemonInfo{}
	}
	h, err := cl.Health()
	if err != nil {
		return DaemonInfo{}
	}
	return DaemonInfo{
		Active:  true,
		Stale:   isStale(P.DaemonUnit),
		PID:     h.PID,
		Version: h.Version,
		Uptime:  h.UptimeSec,
		Running: h.Running,
		Tunnels: h.Tunnels,
	}
}

func daemonCmd(args []string) int {
	sub := "status"
	if len(args) > 0 && args[0] != "" {
		sub = args[0]
	}
	switch sub {
	case "status":
		return daemonStatus()
	case "enable", "migrate":
		return daemonEnable()
	case "disable":
		return daemonDisable()
	case "reload":
		return daemonReload()
	case "restart":
		return daemonRestart()
	default:
		Err("usage: " + P.Self + " daemon [status|enable|disable|reload|restart|migrate]")
		return 1
	}
}

func daemonStatus() int {
	cl := daemonClient()
	if cl == nil {
		Warn("Single-daemon mode is not active (no socket configured).")
		return 1
	}
	h, err := cl.Health()
	if err != nil {
		Warn("Single-daemon (" + P.DaemonUnit + ") is not running: " + err.Error())
		Hint("Run '" + P.Self + " daemon enable' to switch from per-unit services to single-daemon mode.")
		return 1
	}
	Say(fmt.Sprintf("  %s%s%s  active (pid %d, v%s, up %s, %d/%d tunnels running)",
		BOLD, P.DaemonUnit, RST, h.PID, h.Version, FmtUptime(int(h.UptimeSec)), h.Running, h.Tunnels))
	Say("  Socket: " + P.DaemonSock)
	ts, err := cl.Tunnels()
	if err != nil {
		Err(err.Error())
		return 1
	}
	var names []string
	for n := range ts {
		names = append(names, n)
	}
	sort.Strings(names)
	if len(names) == 0 {
		Hint("No tunnels registered in " + h.ConfDir + ".")
		return 0
	}
	fmt.Fprintln(Stdout)
	for _, n := range names {
		st := ts[n]
		en := "disabled"
		if st.Enabled {
			en = "enabled"
		}
		extra := ""
		if st.Uptime != "" {
			extra = " up " + st.Uptime
		}
		if st.LastError != "" {
			extra += " (" + st.LastError + ")"
		}
		Say(fmt.Sprintf("  %-20s %-10s %-9s restarts=%d%s", n, st.State, en, st.Restarts, extra))
	}
	return 0
}

// orphanUnitScanner returns template unit instance names currently enabled or loaded
// under systemd for `<prefix>@*.service`. Tests may override it.
var orphanUnitScanner = func() []string {
	seen := map[string]bool{}
	var out []string
	add := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" || seen[name] || !daemonctl.ValidTunnelName(name) {
			return
		}
		seen[name] = true
		out = append(out, name)
	}
	pfx := P.Prefix + "@"
	wantsGlob := filepath.Join("/etc/systemd/system/multi-user.target.wants", pfx+"*.service")
	if matches, err := filepath.Glob(wantsGlob); err == nil {
		for _, m := range matches {
			base := filepath.Base(m)
			if name, ok := tunnelNameFromUnit(base); ok {
				add(name)
			}
		}
	}
	if raw, err := exec.Command("systemctl", "list-units", "--all", "--plain", "--no-legend", pfx+"*.service").Output(); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			if name, ok := tunnelNameFromUnit(fields[0]); ok {
				add(name)
			}
		}
	}
	sort.Strings(out)
	return out
}

// cleanOrphanUnits disables and resets any `<prefix>@<name>.service` unit whose
// `<conf>/<name>.yml` no longer exists (prevents crash-looping restart storms).
func cleanOrphanUnits() []string {
	if orphanUnitScanner == nil {
		return nil
	}
	var cleaned []string
	for _, name := range orphanUnitScanner() {
		if fileExists(filepath.Join(P.Conf, name+".yml")) {
			continue
		}
		u := Unit(name)
		_ = sysdRun("disable", "--now", u)
		_ = sysdRun("reset-failed", u)
		cleaned = append(cleaned, name)
	}
	return cleaned
}

func daemonEnable() int {
	if err := ensureDaemonUnit(); err != nil {
		Err("Could not write " + daemonUnitPath() + ": " + err.Error())
		return 1
	}
	if cleaned := cleanOrphanUnits(); len(cleaned) > 0 {
		Ok("Cleaned orphan unit(s) without config: " + strings.Join(cleaned, ", "))
	}
	var enabled []string
	seen := map[string]bool{}
	if existing, err := daemonctl.LoadEnabled(P.Conf); err == nil {
		for _, n := range existing {
			if fileExists(filepath.Join(P.Conf, n+".yml")) && !seen[n] {
				seen[n] = true
				enabled = append(enabled, n)
			}
		}
	}
	for _, n := range TunnelsAll() {
		u := Unit(n)
		if !seen[n] && (sysdRun("is-enabled", "-q", u) == nil || sysdRun("is-active", "-q", u) == nil) {
			seen[n] = true
			enabled = append(enabled, n)
		}
	}
	sort.Strings(enabled)
	if err := daemonctl.SaveEnabled(P.Conf, enabled); err != nil {
		Err("Could not write " + daemonctl.EnabledFilePath(P.Conf) + ": " + err.Error())
		return 1
	}
	rollbackPerUnit := func() {
		_ = Systemctl("disable", "--now", P.DaemonUnit)
		for _, n := range enabled {
			if fileExists(filepath.Join(P.Conf, n+".yml")) {
				_ = sysdRun("enable", "--now", Unit(n))
			}
		}
	}
	// Stop & disable legacy per-unit services in batch before starting the daemon so ports are free
	// and systemd only reloads once even with 50+ tunnels.
	if len(enabled) > 0 {
		units := make([]string, 0, len(enabled))
		for _, n := range enabled {
			units = append(units, Unit(n))
		}
		_ = sysdRun(append([]string{"stop"}, units...)...)
		_ = sysdRun(append([]string{"disable"}, units...)...)
	}
	if err := Systemctl("enable", "--now", P.DaemonUnit); err != nil {
		Err("Could not start " + P.DaemonUnit + ": " + err.Error() + " — restoring per-unit services.")
		rollbackPerUnit()
		return 1
	}
	cl := daemonClient()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if cl != nil {
			if _, err := cl.Health(); err == nil {
				Ok(fmt.Sprintf("Single-daemon mode enabled (%d tunnel(s) migrated to %s).", len(enabled), P.DaemonUnit))
				return 0
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	Err(P.DaemonUnit + " did not answer on " + P.DaemonSock + " within 8s — rolling back to per-unit services.")
	rollbackPerUnit()
	return 1
}

func daemonDisable() int {
	enabled, err := daemonctl.LoadEnabled(P.Conf)
	if err != nil {
		Err("Could not read " + daemonctl.EnabledFilePath(P.Conf) + ": " + err.Error())
		return 1
	}
	_ = Systemctl("disable", "--now", P.DaemonUnit)
	var units []string
	for _, n := range enabled {
		if fileExists(filepath.Join(P.Conf, n+".yml")) {
			units = append(units, Unit(n))
		}
	}
	started := 0
	if len(units) > 0 {
		if sysdRun(append([]string{"enable", "--now"}, units...)...) == nil {
			started = len(units)
		} else {
			for _, u := range units {
				if sysdRun("enable", "--now", u) == nil {
					started++
				}
			}
		}
	}
	Ok(fmt.Sprintf("Switched back to per-unit services (%d/%d tunnel(s) re-enabled).", started, len(enabled)))
	return 0
}

func daemonRestart() int {
	if !DaemonActive() {
		Err(P.DaemonUnit + " is not active.")
		return 1
	}
	if err := Systemctl("restart", P.DaemonUnit); err != nil {
		Err("Could not restart " + P.DaemonUnit + ": " + err.Error())
		return 1
	}
	cl := daemonClient()
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if cl != nil {
			if _, err := cl.Health(); err == nil {
				Ok(P.DaemonUnit + " restarted (" + BinVersion() + ").")
				return 0
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	Warn(P.DaemonUnit + " restarted, but " + P.DaemonSock + " did not answer yet.")
	return 1
}

func daemonReload() int {
	cl := daemonClient()
	if cl == nil {
		Err("Single-daemon socket not configured.")
		return 1
	}
	if err := cl.Reload(); err != nil {
		Err("Reload failed: " + err.Error())
		return 1
	}
	Ok("Single-daemon configuration reloaded.")
	return 0
}
