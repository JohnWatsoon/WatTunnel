package mgr

// The tunnel options as data (4.0.1): the Advanced page's rows with ready presets, for the web panel. The console
// keeps its own prompts (advanced.go); this model only says which settings a tunnel has, their values, the presets
// worth offering and the range a custom value may take, and applies a batch of changes TTY-free. Visibility follows
// the Advanced page: role, carrier, direction and engine version decide which rows exist.

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/JohnWatsoon/WatTunnel/internal/sysutil"
)

// OptChoice is one preset of an option; Value "" is the engine's default (the key is removed).
type OptChoice struct {
	Value string `json:"value"`
	Label string `json:"label"`
	Hint  string `json:"hint,omitempty"`
}

// OptRange is the custom value an option also takes: a number in [Min, Max], or an address (IP).
type OptRange struct {
	Min   float64 `json:"min,omitempty"`
	Max   float64 `json:"max,omitempty"`
	Float bool    `json:"float,omitempty"`
	IP    bool    `json:"ip,omitempty"`
	Unit  string  `json:"unit,omitempty"`
}

// Option is one setting of a tunnel.
type Option struct {
	Key     string      `json:"key"`
	Label   string      `json:"label"`
	Group   string      `json:"group"`
	Help    string      `json:"help"`
	Value   string      `json:"value"` // as in the config; "" = the default
	Choices []OptChoice `json:"choices"`
	Custom  *OptRange   `json:"custom,omitempty"`
	// BothEnds: Kharej must run the same value, or the link drops; the panel changes Kharej first.
	BothEnds bool `json:"both_ends,omitempty"`
}

func optNums(unit string, def string, vals ...string) []OptChoice {
	out := []OptChoice{{Value: "", Label: def}}
	for _, v := range vals {
		out = append(out, OptChoice{Value: v, Label: strings.TrimSpace(v + " " + unit)})
	}
	return out
}

var optOnOff = []OptChoice{{Value: "", Label: "off"}, {Value: "true", Label: "on"}}

func srcIPChoices() []OptChoice {
	out := []OptChoice{{Value: "", Label: "Auto (route picks)"}}
	for _, x := range sysutil.LocalNICIPs() {
		fam := "IPv4"
		if x.Family == "ipv6" {
			fam = "IPv6"
		}
		lbl := x.IP + " (" + fam + ")"
		if x.Iface != "" {
			lbl = x.IP + " · " + x.Iface + " (" + fam + ")"
		}
		out = append(out, OptChoice{Value: x.IP, Label: lbl})
	}
	return out
}

// TunnelOptions lists tunnel N's settings in the Advanced page's groups and order.
func TunnelOptions(n string) []Option {
	r, cr, rev := Role(n), Cfg(n, "carrier"), IsReverse(n)
	k33, k338, k339 := binVerOK("3.3.0"), binVerOK("3.3.8"), binVerOK("3.3.9")
	var out []Option
	add := func(on bool, o Option) {
		if on {
			o.Value = Cfg(n, o.Key)
			out = append(out, o)
		}
	}
	g := "Performance"
	add(true, Option{Key: "max-mbps", Label: "Speed limit", Group: g, Help: "A ceiling per direction and session (synced to the exit server when paired; applies live within ~3 s on 4.6.3+).",
		Choices: optNums("MB/s", "no limit", "5", "10", "25", "50", "100"), Custom: &OptRange{Min: 0.1, Max: 9999, Float: true, Unit: "MB/s"}})
	single := strings.Contains(" udp tcp tls ws wss h2 h2c grpc gre-tcp ipip-tcp ", " "+cr+" ")
	add(r == "Iran" && !rev && single, Option{Key: "sessions", Label: "Sessions", Group: g,
		Help:    "Parallel encrypted sessions. More can pass a route that slows each flow; one is enough on a clean path.",
		Choices: optNums("", "auto", "1", "2", "4", "8"), Custom: &OptRange{Min: 1, Max: engMaxSessions}})
	add(true, Option{Key: "conns", Label: "Connections", Group: g, Help: "Connections per pool on tcp, tls, ws, h2 and grpc carriers. More spread the load over flows a filter throttles one by one.",
		Choices: optNums("", "auto", "2", "4", "8", "16", "32"), Custom: &OptRange{Min: 1, Max: engMaxConns}})
	hi := mtuMaxFor(cr)
	mtus := optNums("B", "auto", "1200", "1400")
	for len(mtus) > 1 && atoi(mtus[len(mtus)-1].Value) > hi { // icmp and a few carriers stop below 1400
		mtus = mtus[:len(mtus)-1]
	}
	add(true, Option{Key: "mtu", Label: "Packet size (MTU)", Group: g, Help: "Lower it when big packets vanish on the way (a speed test stalls, small pages load).",
		Choices: mtus, Custom: &OptRange{Min: engMTUMin, Max: float64(hi), Unit: "B"}})
	add(binVerOK("3.0.3"), Option{Key: "win-max", Label: "Window", Group: g, Help: "How much one stream may have in flight. Larger helps a single big download over a long route; it costs memory.",
		Choices: optNums("MB", "auto", "8", "16", "32", "64"), Custom: &OptRange{Min: 4, Max: 64, Unit: "MB"}})
	batchShow, batchDef := batchOption(cr)
	add(batchShow, Option{Key: "batch", Label: "Batching", Group: g, Help: "Sends and reads many packets per system call: less CPU at high rates.",
		Choices: []OptChoice{{Value: "", Label: "default (" + batchDef + ")"}, {Value: "on", Label: "on"}, {Value: "off", Label: "off"}}})
	add(k339 && r == "Iran" && !rev && strings.Contains("+"+cr+"+", "+udp+"), Option{Key: "udp-hop", Label: "UDP hop", Group: g,
		Help:    "A new source port every N packets: passes a filter that cuts each UDP flow after about 30 packets. 12 is the field setting.",
		Choices: []OptChoice{{Value: "", Label: "off"}, {Value: "12", Label: "12", Hint: "field setting"}, {Value: "24", Label: "24"}, {Value: "50", Label: "50"}},
		Custom:  &OptRange{Min: 2, Max: 1000, Unit: "packets"}})
	kf := Option{Key: "kernel-forward", Label: "Linux forwarding", Group: g, Choices: optOnOff,
		Help: "Linux carries your users' TCP itself: less CPU on both servers, no extra speed. A filter sees IPsec, so leave it off where the disguise matters."}
	if r == "Kharej" {
		kf.Help = "Lets entry servers have Linux carry their users' TCP, for less CPU on both servers."
		kf.Choices = []OptChoice{{Value: "", Label: "allowed"}, {Value: "false", Label: "refused"}}
	}
	add(binVerOK("5.0.0") && !rev, kf)
	add(binVerOK("3.0.0"), Option{Key: "loss-ceiling", Label: "Slow down on loss", Group: g,
		Help: "Also lowers the rate on sudden loss. Off by default: on these routes loss is rarely congestion.", Choices: optOnOff})

	g = "Disguise"
	add(true, Option{Key: "fec", Label: "Error correction", Group: g, Help: "Sends parity when loss rises, so a lost packet is rebuilt instead of sent again. Costs some bandwidth.",
		Choices: []OptChoice{{Value: "", Label: "off"}, {Value: "auto", Label: "auto"}}})
	add(k33, Option{Key: "shape-data", Label: "Padding", Group: g, Help: "Pads packets so their sizes say less about what they carry. Spends bandwidth.",
		Choices: []OptChoice{{Value: "", Label: "off"}, {Value: "5", Label: "5 %"}, {Value: "10", Label: "10 %"}, {Value: "25", Label: "25 %"}},
		Custom:  &OptRange{Min: 0.1, Max: 25, Float: true, Unit: "%"}})
	nz := Option{Key: "noise", Label: "Idle traffic", Group: g, Help: "Keeps a little traffic flowing while the tunnel is idle, so silence does not stand out.",
		Choices: []OptChoice{{Value: "", Label: "off"}, {Value: "low", Label: "low", Hint: "about 11 MB a day"}, {Value: "med", Label: "medium", Hint: "about 88 MB a day"}}}
	if Cfg(n, "noise") == "custom" {
		nz.Choices = append(nz.Choices, OptChoice{Value: "custom", Label: "custom", Hint: Cfg(n, "noise-bps") + " B/s, set in the manager"})
	}
	add(k33, nz)
	// both-ends keys only on Iran: it changes Kharej first; from Kharej the Iran end would stay behind
	add(k338 && r == "Iran" && hasHTTPCarrier(cr), Option{Key: "probe-guard", Label: "Probe guard", Group: g, BothEnds: true,
		Help: "Answers only requests that carry the key's token; a scanner gets the decoy pages. The exit server changes first.", Choices: optOnOff})
	add(r == "Iran" && cr == "icmp", Option{Key: "icmp-type", Label: "ICMP type", Group: g, BothEnds: true, Help: "The ICMP message the tunnel rides in. The exit server changes first.",
		Choices: []OptChoice{{Value: "", Label: "echo"}, {Value: "timestamp", Label: "timestamp"}}})

	g = "Access"
	add(r == "Iran", Option{Key: "bind", Label: "Listen on", Group: g, Help: "Which of this server's addresses the forwarded ports accept users on.",
		Choices: []OptChoice{{Value: "", Label: "every address", Hint: "IPv4 and IPv6"}, {Value: "127.0.0.1", Label: "this server only"}},
		Custom:  &OptRange{IP: true}})
	dialer := (r == "Iran" && !rev) || (r == "Kharej" && rev) || Cfg(n, "src-ip") != ""
	add(dialer, Option{Key: "src-ip", Label: "Source IP", Group: g,
		Help:    "Which of this server's local IP addresses the outbound carrier leaves from.",
		Choices: srcIPChoices(),
		Custom:  &OptRange{IP: true}})
	adaptive := strings.Contains(cr, "+") && Cfg(n, "bond-mode") == "adaptive" && binVerOK("4.1.2")
	add(adaptive, Option{Key: "bond-switch-after", Label: "Switch after", Group: "Bonding",
		Help:    "How long another leg must stay clearly better before this side moves its traffic there. A dead leg fails over at once.",
		Choices: []OptChoice{{Value: "", Label: "5 min"}, {Value: "1m", Label: "1 min"}, {Value: "15m", Label: "15 min"}, {Value: "1h", Label: "1 h"}}})
	add(adaptive, Option{Key: "bond-cooldown", Label: "Calm time", Group: "Bonding",
		Help:    "The shortest time between two switches, so the tunnel never flaps between legs.",
		Choices: []OptChoice{{Value: "", Label: "30 min"}, {Value: "5m", Label: "5 min"}, {Value: "2h", Label: "2 h"}, {Value: "6h", Label: "6 h"}}})
	add(k33, Option{Key: "state-save", Label: "Save counters every", Group: g, Help: "How often traffic totals and quotas are written to disk. They are always written at shutdown.",
		Choices: []OptChoice{{Value: "", Label: "30 s"}, {Value: "10", Label: "10 s"}, {Value: "60", Label: "1 min"}, {Value: "300", Label: "5 min"}, {Value: "0", Label: "shutdown only"}}})
	return out
}

// CheckOption says why VALUE is not a valid value of option O ("" = fine): one of its presets, or a custom value
// inside its range.
func CheckOption(o Option, value string) error {
	if o.Key == "src-ip" {
		if _, ok := sysutil.NormalizeSrcIP(value); !ok {
			return fmt.Errorf("%s: enter an IPv4 or IPv6 address (or leave on Auto)", o.Label)
		}
		return nil
	}
	for _, c := range o.Choices {
		if c.Value == value {
			return nil
		}
	}
	cu := o.Custom
	if cu == nil {
		return fmt.Errorf("%s: pick one of the listed values", o.Label)
	}
	if cu.IP {
		h := strings.TrimSuffix(strings.TrimPrefix(value, "["), "]")
		if net.ParseIP(h) == nil {
			return fmt.Errorf("%s: enter an IPv4 or IPv6 address such as 10.0.0.5", o.Label)
		}
		return nil
	}
	f, err := strconv.ParseFloat(value, 64)
	if err != nil || (!cu.Float && f != float64(int64(f))) || f < cu.Min || f > cu.Max {
		kind := "a whole number"
		if cu.Float {
			kind = "a number"
		}
		return fmt.Errorf("%s: enter %s from %g to %g%s", o.Label, kind, cu.Min, cu.Max, strings.TrimSuffix(" "+cu.Unit, " "))
	}
	return nil
}

// SetTunnelOptions validates every change against TunnelOptions(N) and writes them all, or none. "" removes a
// key (the engine's default). The caller restarts the tunnel; both-ends keys must already be on Kharej.
func SetTunnelOptions(n string, set map[string]string) error {
	opts := map[string]Option{}
	for _, o := range TunnelOptions(n) {
		opts[o.Key] = o
	}
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		o, ok := opts[k]
		if !ok {
			return fmt.Errorf("%s is not a setting of %s", k, n)
		}
		if err := CheckOption(o, set[k]); err != nil {
			return err
		}
		if k == "sessions" && set[k] != "" && set[k] != "1" && IsReverse(n) {
			return fmt.Errorf("Sessions: more than one does not work with reverse (the exit server dials one pool)")
		}
	}
	helperSync := false
	for _, k := range keys {
		v := set[k]
		if k == "src-ip" {
			v, _ = sysutil.NormalizeSrcIP(v)
		}
		if v == "" {
			UnsetValue(n, k)
		} else {
			SetValue(n, k, v)
		}
		if k == "noise" && set[k] != "custom" {
			UnsetValue(n, "noise-bps")
		}
		if isHelperKey(k) {
			helperSync = true
		}
	}
	if helperSync && IsAutoKharej(n) {
		autoSyncHelperSettings(n, "")
	}
	return nil
}

// SetBoot turns tunnel N's start at boot on or off (for trimmed auto Kharej tunnels, acts only on kept units).
func SetBoot(n string, on bool) error {
	if IsAutoKharej(n) {
		act := "disable"
		if on {
			act = "enable"
		}
		if !autoForEachUnit(n, act) {
			return fmt.Errorf("could not %s %s", act, n)
		}
		return nil
	}
	if on {
		return systemctlErr("enable", Unit(n))
	}
	return systemctlErr("disable", Unit(n))
}

// TunnelSettings is what the panel's Settings tab shows: the options, start at boot, and where anti-censorship
// runs (Where: "here" = this end dials, "kharej" = a reverse tunnel's Kharej dials, "" = not on this carrier).
type TunnelSettings struct {
	Options []Option    `json:"options"`
	Boot    bool        `json:"boot"`
	ACWhere string      `json:"ac_where"`
	ACNow   string      `json:"ac_now,omitempty"` // the preset the keys here match ("" when Kharej holds them)
	Presets []OptChoice `json:"presets,omitempty"`
	IPv6    *IPv6State  `json:"ipv6,omitempty"` // entry tunnels (5.0.2)
}

// acPresets are the anti-censorship presets, by the console's names; Kharej's catalog names two differently.
var acPresets = []OptChoice{
	{Value: "off", Label: "Off", Hint: "plain dialing"},
	{Value: "cloudflare", Label: "Cloudflare", Hint: "fake hello and RST, no churn; field-tested"},
	{Value: "rst-fast", Label: "Fast", Hint: "RST, more sessions, 30 min rotation"},
	{Value: "mci", Label: "MCI whitelist", Hint: "Hamrah Aval: RST, ECH ladder, governor"},
	{Value: "irancell", Label: "Irancell whitelist", Hint: "Irancell and TCI: seq, ECH ladder, governor"},
	{Value: "conservative", Label: "Low churn", Hint: "seq, 4 h rotation, for mild filtering"},
	{Value: "blackout", Label: "Blackout", Hint: "emergency: 90 s rotation; costs speed"},
}

var acKharejName = map[string]string{"cloudflare": "cf", "conservative": "low-churn"}

// Settings is tunnel N's Settings tab.
func Settings(n string) TunnelSettings {
	st := TunnelSettings{Options: TunnelOptions(n), Boot: FamilyEnabled(n), IPv6: IPv6Of(n)}
	cr := Cfg(n, "carrier")
	if cr != "icmp" && !IsPoolList(cr) {
		return st
	}
	switch {
	case AcDialer(n):
		st.ACWhere, st.ACNow = "here", StripANSI(DetectPreset(n))
	case Role(n) == "Iran" && IsReverse(n) && IsPaired(n):
		st.ACWhere = "kharej"
	default:
		return st
	}
	st.Presets = acPresets
	return st
}

// runningVer returns the version reported by tunnel N's running process on /stats, or "" if stopped/unreachable.
func runningVer(n string) string {
	return jsonString(StatsRaw(n), "version")
}

// canHotReloadMaxMB reports whether every active unit of tunnel N (including active auto helpers) runs a binary
// that hot-reloads max-mbps without restarting (>= 4.6.3) and is not running an unlinked pre-update binary in RAM.
func canHotReloadMaxMB(n string) bool {
	units := []string{n}
	if IsAutoKharej(n) {
		units = append(units, autoHelpers(n)...)
	}
	anyActive := false
	for _, u := range units {
		if !IsActive(Unit(u)) {
			continue
		}
		anyActive = true
		if isStale(u) || verCompare(runningVer(u), "4.6.3") < 0 {
			return false
		}
	}
	return anyActive
}

// ApplySettings checks SET against tunnel N's options, changes the both-ends keys (and max-mbps when paired)
// on Kharej first, then writes locally and restarts only when a key requires a restart.
// Nothing changes here when Kharej refuses a BothEnds key.
func ApplySettings(n string, set map[string]string) error {
	_, err := ApplySettingsNote(n, set)
	return err
}

// ApplySettingsNote is ApplySettings plus a human-readable summary of whether it hot-reloaded or restarted.
func ApplySettingsNote(n string, set map[string]string) (string, error) {
	opts := map[string]Option{}
	for _, o := range TunnelOptions(n) {
		opts[o.Key] = o
	}
	remote, rdrop := map[string]string{}, []string{}
	needPair := false
	onlyMaxMB := len(set) > 0
	for k, v := range set {
		o, ok := opts[k]
		if !ok {
			return "", fmt.Errorf("%s is not a setting of %s", k, n)
		}
		if err := CheckOption(o, v); err != nil {
			return "", err
		}
		if k != "max-mbps" {
			onlyMaxMB = false
		}
		if Role(n) != "Iran" || v == o.Value {
			continue
		}
		if o.BothEnds {
			needPair = true
		} else if k != "max-mbps" || !IsPaired(n) {
			// max-mbps syncs to Kharej when paired so download speed is capped too, but never blocks
			// unpaired tunnels from saving their own local ceiling.
			continue
		}
		if v == "" {
			rdrop = append(rdrop, k)
		} else {
			remote[k] = v
		}
	}
	remoteWarn := ""
	remoteSynced := false
	if len(remote)+len(rdrop) > 0 {
		if !IsPaired(n) {
			if needPair {
				return "", fmt.Errorf("this setting must match on the exit server, and %s is not paired: change it on the exit server's console first, then here", n)
			}
		} else {
			_, refused, err := KharejCall(n, "tunnel.edit", map[string]any{"name": KharejTwin(n, nil), "set": remote, "drop": rdrop})
			if err != nil {
				if needPair {
					return "", fmt.Errorf("The exit server did not answer, nothing changed: %v", err)
				}
				remoteWarn = fmt.Sprintf(" (warning: exit server did not sync: %v; set max-mbps on the exit server too for download limit)", err)
			} else if refused != "" {
				if needPair {
					return "", fmt.Errorf("The exit server refused, nothing changed: %s", refused)
				}
				if onlyMaxMB && strings.Contains(strings.ToLower(refused), "own") {
					remoteWarn = " (warning: exit server runs an older binary on its pairing tunnel; set max-mbps on the exit server too for download limit)"
				} else {
					remoteWarn = fmt.Sprintf(" (warning: exit server refused sync: %s; set max-mbps on the exit server too for download limit)", refused)
				}
			} else {
				remoteSynced = true
			}
		}
	}
	if err := SetTunnelOptions(n, set); err != nil {
		return "", err
	}
	if onlyMaxMB && canHotReloadMaxMB(n) {
		if remoteSynced {
			return "Speed limit saved on both servers. Applies within a few seconds, no restart.", nil
		}
		return "Speed limit saved. Applies within a few seconds, no restart." + remoteWarn, nil
	}
	if err := RestartFamily(n); err != nil {
		return "", fmt.Errorf("saved, but %s did not restart: %v", n, err)
	}
	return "Settings applied. " + n + " restarted." + remoteWarn, nil
}

// ACPreset applies anti-censorship preset P to tunnel N. When this end dials, it returns the console command to
// run as a job (it restarts the tunnel and prints what it set); a reverse tunnel's preset goes to Kharej here.
func ACPreset(n, p string) (argv []string, err error) {
	ok := false
	for _, c := range acPresets {
		ok = ok || c.Value == p
	}
	if !ok {
		return nil, fmt.Errorf("unknown preset %q", p)
	}
	switch Settings(n).ACWhere {
	case "here":
		return []string{"preset", n, p, "--yes"}, nil
	case "kharej":
		kp := p
		if v, ok := acKharejName[p]; ok {
			kp = v
		}
		_, refused, err := KharejCall(n, "preset.apply", map[string]any{"name": KharejTwin(n, nil), "preset": kp})
		if err == nil && refused != "" {
			err = fmt.Errorf("Exit server refused: %s", refused)
		}
		return nil, err
	}
	return nil, fmt.Errorf("%s's carrier has no anti-censorship settings", n)
}

// batchOption tells whether the engine's batch key does anything for carrier cr, and its default: on for every datagram
// carrier since 5.0.0, before that only icmp and udp had it, on for icmp.
func batchOption(cr string) (show bool, def string) {
	switch now := binVerOK("5.0.0"); {
	case cr == "icmp" || now && cr == "udp":
		return true, "on"
	case cr == "udp":
		return true, "off"
	case cr == "gre" || cr == "ipip" || cr == "ptcp" || cr == "spray" || IsShapedCarrier(cr):
		return now, "on"
	}
	return false, ""
}
