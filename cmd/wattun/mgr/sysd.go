package mgr

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/JohnWatsoon/WatTunnel/internal/daemonctl"
)

// daemonClientFn lets tests point the manager at an httptest daemon control server.
var daemonClientFn = func() *daemonctl.Client {
	if P.DaemonSock == "" {
		return nil
	}
	return daemonctl.NewClient(P.DaemonSock)
}

func daemonClient() *daemonctl.Client {
	if daemonClientFn == nil {
		return nil
	}
	return daemonClientFn()
}

// DaemonActive reports whether single-daemon wattund is reachable over daemon.sock.
func DaemonActive() bool {
	if os.Getenv("WAT_DAEMON") == "0" {
		return false
	}
	cl := daemonClient()
	if cl == nil {
		return false
	}
	_, err := cl.Health()
	return err == nil
}

// tunnelNameFromUnit extracts NAME from "<prefix>@NAME" or "<prefix>@NAME.service".
func tunnelNameFromUnit(unit string) (string, bool) {
	pfx := P.Prefix + "@"
	if !strings.HasPrefix(unit, pfx) {
		return "", false
	}
	name := strings.TrimPrefix(unit, pfx)
	name = strings.TrimSuffix(name, ".service")
	if name == "" || strings.Contains(name, "*") || !daemonctl.ValidTunnelName(name) {
		return "", false
	}
	return name, true
}

func daemonSystemctl(args []string) (bool, error) {
	if !DaemonActive() {
		return false, nil
	}
	var filtered []string
	for _, a := range args {
		if a == "--quiet" || a == "-q" {
			continue
		}
		filtered = append(filtered, a)
	}
	if len(filtered) == 0 {
		return false, nil
	}
	cl := daemonClient()
	switch filtered[0] {
	case "start", "stop", "restart":
		if len(filtered) != 2 {
			return false, nil
		}
		name, ok := tunnelNameFromUnit(filtered[1])
		if !ok {
			return false, nil
		}
		switch filtered[0] {
		case "start":
			return true, cl.Start(name)
		case "stop":
			return true, cl.Stop(name)
		case "restart":
			return true, cl.Restart(name)
		}
	case "enable", "disable":
		now := false
		var units []string
		for _, a := range filtered[1:] {
			if a == "--now" {
				now = true
				continue
			}
			units = append(units, a)
		}
		if len(units) != 1 {
			return false, nil
		}
		name, ok := tunnelNameFromUnit(units[0])
		if !ok {
			return false, nil
		}
		if filtered[0] == "enable" {
			return true, cl.Enable(name, now)
		}
		return true, cl.Disable(name, now)
	case "is-active":
		if len(filtered) != 2 {
			return false, nil
		}
		name, ok := tunnelNameFromUnit(filtered[1])
		if !ok {
			return false, nil
		}
		ts, err := cl.Tunnels()
		if err != nil {
			return true, err
		}
		// a restart answers while the tunnel is still "starting"; waitLink took that for a stopped tunnel and gave up
		if st, exists := ts[name]; exists && (st.State == "active" || st.State == "starting") {
			return true, nil
		}
		return true, fmt.Errorf("inactive")
	case "is-enabled":
		if len(filtered) != 2 {
			return false, nil
		}
		name, ok := tunnelNameFromUnit(filtered[1])
		if !ok {
			return false, nil
		}
		ts, err := cl.Tunnels()
		if err != nil {
			return true, err
		}
		if st, exists := ts[name]; exists && st.Enabled {
			return true, nil
		}
		return true, fmt.Errorf("disabled")
	}
	return false, nil
}

// Unit mirrors "${WAT_PREFIX}@$1": the systemd template instance of a tunnel.
func Unit(name string) string { return P.Prefix + "@" + name }

// Systemctl runs systemctl (or routes tunnel units through daemon.sock when wattund daemon is active).
func Systemctl(args ...string) error {
	if handled, err := daemonSystemctl(args); handled {
		return err
	}
	if len(args) > 0 && (args[0] == "enable" || args[0] == "disable") {
		args = append([]string{"--quiet"}, args...) // no "Created symlink ..." lines in the middle of a wizard
	}
	cmd := exec.Command("systemctl", args...)
	cmd.Stdout = Stdout
	cmd.Stderr = Stderr
	return cmd.Run()
}

// sysdRun executes a quiet systemctl command; replaceable in tests where systemd is absent.
var sysdRun = func(args ...string) error {
	return exec.Command("systemctl", args...).Run()
}

// systemctlOK runs systemctl quietly (or daemon RPC for tunnel units) and reports whether it succeeded.
func systemctlOK(args ...string) bool {
	if handled, err := daemonSystemctl(args); handled {
		return err == nil
	}
	return sysdRun(args...) == nil
}

// systemctlQ is Systemctl with its output dropped.
func systemctlQ(args ...string) error {
	if handled, err := daemonSystemctl(args); handled {
		return err
	}
	return sysdRun(args...)
}

// IsActive mirrors `systemctl is-active -q unit` (or daemon state when active).
func IsActive(unit string) bool { return systemctlOK("is-active", "-q", unit) }

// IsEnabled mirrors `systemctl is-enabled -q unit` (or daemon enabled set when active).
func IsEnabled(unit string) bool { return systemctlOK("is-enabled", "-q", unit) }

// Start/Stop/Restart/Enable/Disable route tunnel units through daemon.sock when wattund daemon is active.
func Start(unit string) error   { return systemctlErr("start", unit) }
func Stop(unit string) error    { return systemctlErr("stop", unit) }
func Restart(unit string) error { return systemctlErr("restart", unit) }

// Enable and Disable take no write lock: the daemon takes it itself to save its list, and waited for ours until it gave up.
func Enable(unit string) error  { return systemctlErr("enable", unit) }
func Disable(unit string) error { return systemctlErr("disable", unit) }

func systemctlErr(args ...string) error {
	if handled, err := daemonSystemctl(args); handled {
		return err
	}
	if err := sysdRun(args...); err != nil {
		return fmt.Errorf("systemctl %v: %w", args, err)
	}
	return nil
}

// EnableNow mirrors `systemctl enable --now unit` (used by tunnel start).
func EnableNow(unit string) error { return Systemctl("enable", "--now", unit) }

// ShowProp mirrors `systemctl show unit -p PROP --value`; routes tunnel properties through daemon.sock when active.
func ShowProp(unit, prop string) string {
	if DaemonActive() {
		if name, ok := tunnelNameFromUnit(unit); ok {
			switch prop {
			case "MainPID":
				return ShowProp(P.DaemonUnit, "MainPID")
			case "ActiveState":
				if ts, err := daemonClient().Tunnels(); err == nil {
					if st, exists := ts[name]; exists {
						return st.State
					}
					return "inactive"
				}
			case "ActiveEnterTimestamp":
				if ts, err := daemonClient().Tunnels(); err == nil {
					if st, exists := ts[name]; exists && st.StartedAtUnix > 0 {
						return time.Unix(st.StartedAtUnix, 0).UTC().Format("Mon 2006-01-02 15:04:05 MST")
					}
					return ""
				}
			}
		}
	}
	out, err := exec.Command("systemctl", "show", unit, "-p", prop, "--value").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// Journal mirrors `journalctl -u unit -n N --no-pager -o cat`, reading the daemon log ring when active.
func Journal(unit string, n int) {
	if DaemonActive() {
		if name, ok := tunnelNameFromUnit(unit); ok {
			if lines, err := daemonClient().Logs(name, n); err == nil {
				for _, l := range lines {
					fmt.Fprintln(Stdout, l)
				}
				return
			}
		}
	}
	cmd := exec.Command("journalctl", "-u", unit, "-n", fmt.Sprint(n), "--no-pager", "-o", "cat")
	cmd.Stdout = Stdout
	cmd.Stderr = Stderr
	_ = cmd.Run()
}

// JournalFollow mirrors the `logs` command: `journalctl -u unit -f -o short-iso`.
// In single-daemon mode it shows recent lines from the tunnel's daemon log ring and
// streams matching `[name]` entries from `wattund.service`.
func JournalFollow(unit string) error {
	if DaemonActive() {
		if name, ok := tunnelNameFromUnit(unit); ok {
			if lines, err := daemonClient().Logs(name, 30); err == nil {
				for _, l := range lines {
					fmt.Fprintln(Stdout, l)
				}
			}
			tag := "[" + name + "]"
			cmd := exec.Command("journalctl", "-u", P.DaemonUnit, "-f", "-n", "0", "-o", "short-iso")
			pipe, err := cmd.StdoutPipe()
			if err != nil {
				return err
			}
			cmd.Stderr = Stderr
			if err := cmd.Start(); err != nil {
				return err
			}
			sc := bufio.NewScanner(pipe)
			sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
			for sc.Scan() {
				line := sc.Text()
				if strings.Contains(line, tag) {
					fmt.Fprintln(Stdout, line)
				}
			}
			_ = cmd.Wait()
			return nil
		}
	}
	cmd := exec.Command("journalctl", "-u", unit, "-f", "-o", "short-iso")
	cmd.Stdout = Stdout
	cmd.Stderr = Stderr
	return cmd.Run()
}

// portUser mirrors port_user(): the process holding a local port ("name
// (PID n)" or "name"), "" when nothing listens.
func portUser(port int, proto string) string {
	flag := "-Hltnp"
	if proto == "udp" {
		flag = "-Hlunp"
	}
	filter := fmt.Sprintf("( sport = :%d )", port)
	out, err := exec.Command("ss", flag, filter).Output()
	if err != nil {
		return ""
	}
	line := ""
	for _, l := range strings.Split(string(out), "\n") {
		if m := regexp.MustCompile(`users:\(("[^"]*",pid=[0-9]*)`).FindStringSubmatch(l); m != nil {
			line = m[1]
			break
		}
	}
	if line != "" {
		u := strings.Trim(regexp.MustCompile(`^"[^"]*`).FindString(line), `"`)
		pid := regexp.MustCompile(`pid=[0-9]*`).FindString(line)
		if pid != "" && u != "" {
			pidN := strings.TrimPrefix(pid, "pid=")
			return fmt.Sprintf("%s (PID %s)", u, pidN)
		}
		if u != "" {
			return u
		}
	}
	// no pid captured: fall back to the bare process name
	out2, _ := exec.Command("ss", flag, filter).Output()
	for _, l := range strings.Split(string(out2), "\n") {
		if m := regexp.MustCompile(`users:\(\("([^"]*)"`).FindStringSubmatch(l); m != nil {
			return strings.Trim(m[1], `"`)
		}
	}
	return ""
}

// EnvPortBusy mirrors the port editor's "already in use on this server" check:
// something other than this manager listens on the port.
func EnvPortBusy(port int, proto string) bool { return portUser(port, proto) != "" }

// UptimeOf mirrors uptime_of(): "3d 4h" / "2h 14m" / "5m", "" when unknown.
// systemd timestamps are locale-dependent; parse the common formats and fall
// back to "" (the bash's date -d does the same job and also fails silently).
func UptimeOf(name string) string {
	if DaemonActive() {
		if ts, err := daemonClient().Tunnels(); err == nil {
			if st, exists := ts[name]; exists {
				if st.Uptime != "" {
					return st.Uptime
				}
				if st.State == "active" && st.UptimeSec >= 0 {
					return FmtUptime(int(st.UptimeSec))
				}
				return ""
			}
		}
	}
	if runtime.GOOS != "linux" {
		return ""
	}
	raw := ShowProp(Unit(name), "ActiveEnterTimestamp")
	raw = trimEOL(raw)
	if raw == "" {
		return ""
	}
	layouts := []string{
		"Mon 2006-01-02 15:04:05 MST",
		"Mon 2006-01-02 15:04:05 -0700",
		"2006-01-02 15:04:05 MST",
		time.ANSIC,
	}
	for _, lay := range layouts {
		if t, err := time.Parse(lay, raw); err == nil {
			return FmtUptime(int(time.Since(t).Seconds()))
		}
	}
	return ""
}

// FmtUptime renders seconds as uptime_of does: "3d 4h" / "2h 14m" / "5m", "" for a negative value.
func FmtUptime(s int) string {
	switch {
	case s < 0:
		return ""
	case s >= 86400:
		return fmt.Sprintf("%dd %dh", s/86400, s%86400/3600)
	case s >= 3600:
		return fmt.Sprintf("%dh %dm", s/3600, s%3600/60)
	default:
		return fmt.Sprintf("%dm", s/60)
	}
}

// UnitState is one unit's systemd state as UnitStates reads it.
type UnitState struct {
	Active, Enabled bool
	State           string // raw ActiveState ("active", "inactive", "failed", ...)
	Uptime          string // FmtUptime of the time since it went active, "" when down or unknown
	Restarts        int    // NRestarts: automatic restarts since the last start by hand (a crash loop climbs)
}

// UnitStates asks systemd about every unit in ONE `systemctl show`. The web panel samples once a second: three
// systemctl processes per tunnel per second (is-active, is-enabled, show) kept PID 1 and the panel near 50 % CPU
// each on a 1-core server.
func UnitStates(units []string) map[string]UnitState {
	out := make(map[string]UnitState, len(units))
	if len(units) == 0 {
		return out
	}
	var sysdUnits []string
	if DaemonActive() {
		ts, err := daemonClient().Tunnels()
		if err == nil {
			for _, u := range units {
				if name, ok := tunnelNameFromUnit(u); ok {
					var st UnitState
					if ds, exists := ts[name]; exists {
						st.State = ds.State
						st.Active = ds.State == "active" || ds.State == "starting"
						st.Enabled = ds.Enabled
						st.Restarts = ds.Restarts
						if ds.Uptime != "" {
							st.Uptime = ds.Uptime
						} else if st.Active {
							st.Uptime = FmtUptime(int(ds.UptimeSec))
						}
					} else {
						st.State = "inactive"
					}
					out[u] = st
				} else {
					sysdUnits = append(sysdUnits, u)
				}
			}
			if len(sysdUnits) == 0 || runtime.GOOS != "linux" {
				return out
			}
		} else {
			sysdUnits = units
		}
	} else {
		sysdUnits = units
	}
	if runtime.GOOS != "linux" {
		return out
	}
	b, err := exec.Command("systemctl", append([]string{"show", "--no-pager",
		"-p", "ActiveState,UnitFileState,ActiveEnterTimestampMonotonic,NRestarts"}, sysdUnits...)...).Output()
	if err != nil {
		return out
	}
	for k, v := range parseUnitStates(string(b), sysdUnits, uptimeSec()) {
		out[k] = v
	}
	return out
}

// parseUnitStates reads `systemctl show` output: one blank-line separated block per unit, in argument order.
// boot is the current monotonic time in seconds (/proc/uptime), which ActiveEnterTimestampMonotonic counts in µs.
func parseUnitStates(s string, units []string, boot float64) map[string]UnitState {
	out := make(map[string]UnitState, len(units))
	blocks := strings.Split(strings.TrimSpace(strings.ReplaceAll(s, "\r", "")), "\n\n")
	for i, blk := range blocks {
		if i >= len(units) {
			break
		}
		kv := map[string]string{}
		for _, l := range strings.Split(blk, "\n") {
			if k, v, ok := strings.Cut(l, "="); ok {
				kv[k] = v
			}
		}
		var st UnitState
		st.State = kv["ActiveState"]
		switch kv["ActiveState"] {
		case "active", "reloading":
			st.Active = true
		}
		switch kv["UnitFileState"] {
		case "enabled", "enabled-runtime", "static", "alias", "indirect", "generated", "transient":
			st.Enabled = true
		}
		st.Restarts, _ = strconv.Atoi(kv["NRestarts"])
		if us, err := strconv.ParseFloat(kv["ActiveEnterTimestampMonotonic"], 64); st.Active && err == nil && us > 0 && boot > 0 {
			st.Uptime = FmtUptime(int(boot - us/1e6))
		}
		out[units[i]] = st
	}
	return out
}

func uptimeSec() float64 {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	f, _ := strconv.ParseFloat(strings.Fields(string(b) + " 0")[0], 64)
	return f
}

func trimEOL(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}

// BinVersion mirrors `$BIN -version | awk '{print $2}'`.
func BinVersion() string {
	out, err := exec.Command(engineBin(), "-version").Output()
	if err != nil {
		return ""
	}
	fs := fields(string(out))
	if len(fs) >= 2 {
		return fs[1]
	}
	return ""
}

// BinVerOK mirrors bin_ver_ok "X.Y.Z": 1 when the installed binary is new enough
// ("" binary = not installed = not ok).
func BinVerOK(want string) bool {
	return verCompare(BinVersion(), want) >= 0
}

// verCompare compares dotted numeric versions; a = 0, a > b = 1, else -1.
// An empty version sorts below everything.
func verCompare(a, b string) int {
	if a == "" {
		if b == "" {
			return 0
		}
		return -1
	}
	as, bs := verFields(a), verFields(b)
	for i := 0; i < len(as) || i < len(bs); i++ {
		av, bv := 0, 0
		if i < len(as) {
			av = as[i]
		}
		if i < len(bs) {
			bv = bs[i]
		}
		if av != bv {
			if av > bv {
				return 1
			}
			return -1
		}
	}
	return 0
}

func verFields(v string) []int {
	var out []int
	for _, f := range strings.FieldsFunc(strings.ReplaceAll(v, "-", "."), func(r rune) bool { return r == '.' || r == ' ' }) {
		n := 0
		for _, c := range f {
			if c < '0' || c > '9' {
				break
			}
			n = n*10 + int(c-'0')
		}
		out = append(out, n)
	}
	return out
}

func fields(s string) []string {
	var out []string
	cur := ""
	for _, c := range trimEOL(s) + " " {
		if c == ' ' || c == '\t' || c == '\n' {
			if cur != "" {
				out = append(out, cur)
				cur = ""
			}
			continue
		}
		cur += string(c)
	}
	return out
}
