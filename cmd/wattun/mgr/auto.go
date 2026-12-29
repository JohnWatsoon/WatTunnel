// auto.go — port of wattun-manager's auto mode (P4 of the manager port).
// Source of truth: wattun-manager functions wizard_kharej_auto, auto_pick_ports,
// auto_pick_rplan, auto_ext_*, companion_create, auto_sync_companion,
// auto_set_carriers, auto_needs_reopen, auto_reopen, auto_migrate_all,
// auto_variants, at_* test runner, auto_apply, auto_test_cmd, auto_retest,
// auto_menu, carrier_ok_here. Screen-for-screen, key-for-key, text-for-text.
//
// Build tag mgrp4: remove at integration. This file consumes the P1 core
// (conf/sysd/token/theme, untagged) and the P3 shared AV layer (variant/result/
// avKey/avAnti/atRank/atTable/atLbl/atProbeMB, mgrp3), so it compiles together
// with them: go vet -tags "mgrp2 mgrp3 mgrp4" ./cmd/wattun/mgr/

package mgr

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/JohnWatsoon/WatTunnel/wat"
)

// =====================================================================================
// P4 env adapters — system interactions no other part owns (P2 has its own p2* set).
// Defaults are inert/dev-safe; integration swaps them for live probes.
// =====================================================================================

var (
	envRandOpenPort = func(proto string, excl []string) (int, error) { return 0, fmt.Errorf("no free port") } // bash rand_open_port
	envPickCFPort   = func(c string, excl []string) (int, bool, error) {
		p, err := envRandOpenPort("tcp", excl)
		return p, true, err
	} // bash pick_cf_cdn_port
	envFreeMetricsPort = func() int { return 19750 } // bash free_metrics_port
	envPublicIP        = func() string { return "" } // bash public_ip
	envFWOpen          = func(specs ...string) {}    // bash fw_open
	envFWClose         = func(specs ...string) {}    // bash fw_close
	envSystemdRun      = func(unit string, maxSec int, args ...string) error { return fmt.Errorf("systemd-run") }
	envLogger          = func(tag, msg string) {} // bash logger -t
	envSpawnClient     = func(args []string, logFile string) (clientProc, error) {
		return nil, fmt.Errorf("client spawn")
	}
)

type clientProc interface{ Kill() error }

// engineVer mirrors bin_ver(): $BIN -version (BinVersion in sysd.go); a var so
// tests can pin the version.
var engineVer = func() string { return BinVersion() }

// bin_ver_ok + carrier_ok_here: version gating the plan builders and auto_apply use (B2).

// NL: the newline string spelled via const to avoid quoting hazards in generated calls).
const NL = "\n"

// The tuning grids of at_tune (bash AUTO_TUNE_*, wattun-manager 4982-4987):
// "key:value,value ..." in test order. The old placeholder values here were
// version strings, which made atTune's knob split panic — caught by the
// wizardIran auto-token test (2026-11-20).
const autoTuneUDP = "sessions:1,2,4"
const autoTuneBondDGRAM = "conns:4,8,32,64"
const autoTuneBondPool = "conns:4,8,32,64"
const autoTuneReverse = "conns:4,8,32" // -sessions is refused in reverse mode
const autoTunePool = "sessions:1,2,4,8,16 conns:4,8,32,64"

const autoVarDirect = "icmp udp tcp tls wss h2 grpc ws h2c gre ipip" // bash AUTO_VAR_DIRECT (3.3.9-4.0.2 lost wss h2 grpc)
const autoVarCDN = "wss grpc"
const autoVarReverse = "icmp udp tcp tls ws wss h2 h2c grpc" // 4.5.7: includes udp reverse
const autoVarAnti = "tcp tls wss"                            // 4.5.7: 3 distinct wire shapes (raw TCP mimic, plain TLS, HTTPS/WS); drops cleartext ws/h2c and TLS-hello duplicates h2/grpc
const acAllModes = "rst synrst paws seq seqsum sum ttl split hlen0 fakeip ff all auto"
const acSNIs = "mci.ir,irancell.ir,tci.ir,divar.ir"

// The anti-censor fast preset's cut of the grid (4.5.7): rst/synrst on tcp, tls, wss x 3 SNIs = 18 rows
// (without re-testing all plain Normal rows first).
const acFastModes = "rst synrst"
const acFastSNIs = "mci.ir irancell.ir cloudflare.com"

// at_preset time estimates shown in the Test mode menu (one table so they can be tuned without touching the
// box rows). From 5 s a row when all work to 8 s a blocked direct row and 36 s a blocked reverse row (atWaitFor);
// the panel's carriers.js shows the same numbers.
const (
	atEstAll     = "~3-11 min"
	atEstNormal  = "~2-9 min"
	atEstFast    = "~1-3 min"
	atEstAnti    = "~6-12 min"
	atEstReverse = "~1-7 min"
	atEstDirect  = "~1-3 min"
)

const atScreenMBStart = 8
const atScreenCapMB = 16
const atFinalMBMax = 40
const atTuneProbesMax = 8
const atTuneProbeMB = 20

func isShapedCarrierName(c string) bool {
	switch c {
	case "sit", "6to4", "xfrm-ipsec", "etherip", "l2tpv3",
		"fou-gre", "gue-ipip", "vxlan", "geneve", "dnscrypt-udp", "ntp-direct", "openvpn-dco", "srtp-direct":
		return true
	}
	return false
}

// isExtCarrier: a plan entry Kharej runs as a hidden single-carrier helper (NAME-e-<c>), never a bond leg:
// the 13 shapes, ptcp/spray (4.0.2) and gre-tcp/ipip-tcp (5.0.0), which the engine refuses to bond.
func isExtCarrier(c string) bool {
	return IsShapedCarrier(c) || noBondHop[c]
}

func binVerOK(min string) bool { return verGE(engineVer(), min) }

func carrierOkHere(c string) bool { return binVerOK(carrierMinVer(c)) }

// carrier_min_ver: which engine version first accepts this carrier.
func carrierMinVer(c string) string {
	switch {
	case strings.Contains(c, "-rev"):
		return "4.1.2"
	case strings.HasSuffix(c, ":up") || strings.HasSuffix(c, ":down"):
		return "3.3.9"
	case isKernTun(c):
		return "5.0.0"
	case c == "ptcp" || c == "spray":
		return "3.4.3"
	case c == "gre" || c == "ipip":
		return "3.2.0"
	case isShapedRaw(c) || isShapedUDP(c):
		return "3.3.0"
	default:
		return "2.1.0"
	}
}

// bash rproto(): transport of the carrier port — shaped-UDP tier rides UDP.
// (status.go's rproto covers the dashboard's plain carriers; this one is the
// bash-exact form the plan builders and firewall rules need.)
func rprotoOf(c string) string {
	if c == "udp" || isShapedUDP(c) {
		return "udp"
	}
	return "tcp"
}

// bash is_rpool(): a carrier that dials a listen port in reverse mode.
func isRpool(c string) bool { return IsPool(c) || c == "udp" }

// bash is_shaped_list(): any leg of the list is a shaped carrier. P1's conf.go isShapedList is
// the owner after integration; this thin wrapper keeps P4 call sites stable.
func isShapedListAuto(list string) bool { return isShapedListP1(list) }

// isShapedListP1 is conf.go's is_shaped_list port (P1 owns the shaped tables).
func isShapedListP1(list string) bool {
	for _, c := range strings.Split(list, "+") {
		if isShapedCarrierName(c) {
			return true
		}
	}
	return false
}

// bash is_cdn_carrier(): carriers that can ride Cloudflare.
func isCDNCarrier(c string) bool {
	switch c {
	case "ws", "wss", "h2", "h2c", "grpc":
		return true
	}
	return false
}

// bash is_rev_capable(): carriers with a reverse mode.
func isRevCapable(c string) bool { return c == "icmp" || isRpool(c) }

// bash cf_port_ok(): Cloudflare-proxyable port for this carrier.
func cfPortOK(carrier, port string) bool {
	switch port {
	case "443", "2053", "2083", "2087", "2096", "8443", "80", "8080", "8880", "2052", "2082", "2086", "2095":
		return true
	}
	return false
}

func runDir() string { return P.Run }

// mustRead reads a file, "" when missing (the bash `cat ... 2>/dev/null`).
func mustRead(p string) string { b, _ := os.ReadFile(p); return string(b) }

// writeFile0600 — tmp + rename, like every manager-written state file.
func writeFile0600(p, s string) error {
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(s), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path2(p))
}

func path2(p string) string { return p } // keep rename target explicit

// readTokFile — NAME.token -> Token (error when missing/unreadable, like the bash).
// readAutoTok reads NAME.auto, the auto plan token an auto Iran tunnel keeps.
func readAutoTok(name string) (Token, error) {
	t, err := ReadToken(strings.TrimSpace(mustRead(filepath.Join(P.Conf, name+".auto"))))
	return ip6Tok(name, t), err
}

func readTokFile(name string) (Token, error) {
	return ReadToken(strings.TrimSpace(mustRead(filepath.Join(P.Conf, name+".token"))))
}

// =====================================================================================
// Plan parsing (pure)
// =====================================================================================

// plan_part — plan "d=...;r=..." -> the d or r part.
func planPart(plan, side string) string {
	for _, x := range strings.Split(plan, ";") {
		if strings.SplitN(x, "=", 2)[0] == side {
			return strings.SplitN(x, "=", 2)[1]
		}
	}
	return ""
}

// plan_has — 0 when the plan has that carrier (bare `gre` or `vxlan:4789`).
func planHas(list, carrier string) bool {
	for _, x := range strings.Split(list, ",") {
		if strings.SplitN(x, ":", 2)[0] == carrier {
			return true
		}
	}
	return false
}

// plan_entry_port — one plan entry's port, "" for a port-less raw entry (B1).
func planEntryPort(e string) string {
	if i := strings.LastIndex(e, ":"); i >= 0 {
		return e[i+1:]
	}
	return ""
}

// plan_port — list carrier -> port ("" for a bare raw entry).
func planPort(list, carrier string) string {
	for _, x := range strings.Split(list, ",") {
		if strings.SplitN(x, ":", 2)[0] == carrier {
			return planEntryPort(x)
		}
	}
	return ""
}

// autoPlanString builds the token plan: the shaped carriers are direct listeners, so they join d= (bash
// plan="d=$AUTO_D${AUTO_EXT_D:+,$AUTO_EXT_D};r=$rplan"). 3.3.9-3.6.0 appended them to r=, which put them into the
// reverse companion's '+' bond; the engine refuses a shaped leg there and every reverse variant failed.
func autoPlanString(d, extD, r string) string {
	if extD != "" {
		d += "," + extD
	}
	return "d=" + d + ";r=" + r
}

// planSplitShaped moves shaped entries that a 3.3.9-3.6.0 token put in r= back to d= (they are direct
// listeners on Kharej; no reverse side exists for them).
func planSplitShaped(d, r string) (string, string) {
	var keep []string
	for _, c := range strings.Split(r, ",") {
		n := strings.SplitN(c, ":", 2)[0]
		if c != "" && (isShapedRaw(n) || isShapedUDP(n)) {
			if !strings.Contains(","+d+",", ","+c+",") {
				d = joinNonEmpty(d, ",", c)
			}
			continue
		}
		if c != "" {
			keep = append(keep, c)
		}
	}
	return d, strings.Join(keep, ",")
}

// auto_plan_standard — its non-shaped carrier names in plan order.
func autoPlanStandard(d string) string {
	var out []string
	for _, c := range strings.Split(d, ",") {
		n := strings.SplitN(c, ":", 2)[0]
		if isExtCarrier(n) {
			continue
		}
		out = append(out, n)
	}
	return strings.Join(out, " ")
}

// auto_plan_extnames — its shaped carrier names in plan order ("" for a normal token).
func autoPlanExtNames(d string) string {
	var out []string
	for _, c := range strings.Split(d, ",") {
		n := strings.SplitN(c, ":", 2)[0]
		if isExtCarrier(n) {
			out = append(out, n)
		}
	}
	return strings.Join(out, " ")
}

// auto_plan_intro — human lines for the test screen (A6).
func autoPlanIntro(d string) string {
	std, ext := autoPlanStandard(d), autoPlanExtNames(d)
	s := fmt.Sprintf("standard carriers: %s\n", orNone(std))
	if ext != "" {
		s += fmt.Sprintf("extended carriers: %s (both ends must run 3.3.0; shaped transports, not the real protocols)\n", ext)
	}
	return s
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func orOld(v string) string {
	if v == "" {
		return "an old version"
	}
	return v
}

func joinNonEmpty(a, sep string, items ...string) string {
	var out []string
	for _, s := range append([]string{a}, items...) {
		if s != "" {
			out = append(out, s)
		}
	}
	return strings.Join(out, sep)
}

func appendUnique(a []string, v string) []string {
	for _, x := range a {
		if x == v {
			return a
		}
	}
	return append(a, v)
}

// =====================================================================================
// Kharej side: plan builders
// =====================================================================================

// auto_rplan_build [base] — sequential from base; base 0 = caller uses autoPickRplan.
func autoRplanBuild(base int) string {
	var out []string
	p := base
	for _, c := range strings.Fields(autoVarReverse) {
		if c == "icmp" {
			continue
		}
		if p > 0 {
			out = append(out, fmt.Sprintf("%s:%d", c, p))
			p++
		}
	}
	return strings.Join(out, ",")
}

// auto_pick_rplan — unique random open ports across AUTO_VAR_REVERSE, avoiding ports
// already claimed by other tokens' reverse plans.
func autoPickRplan(excl []string) (string, error) {
	used := map[string]bool{}
	for _, p := range excl {
		used[p] = true
	}
	if ents, err := filepath.Glob(filepath.Join(P.Conf, "*.token")); err == nil {
		for _, tf := range ents {
			tok, err := ReadToken(strings.TrimSpace(mustRead(tf)))
			if err != nil || tok.Auto == "" {
				continue
			}
			for _, c := range strings.Split(planPart(tok.Auto, "r"), ",") {
				if p := planEntryPort(c); p != "" {
					used[p] = true
				}
			}
		}
	}
	var out []string
	for _, c := range strings.Fields(autoVarReverse) {
		if c == "icmp" {
			continue
		}
		p, err := envRandOpenPort(rprotoOf(c), keys(used))
		if err != nil {
			return "", err
		}
		used[strconv.Itoa(p)] = true
		out = append(out, fmt.Sprintf("%s:%d", c, p))
	}
	return strings.Join(out, ","), nil
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func intKeys(m map[int]bool) []string {
	var out []string
	for k := range m {
		out = append(out, strconv.Itoa(k))
	}
	return out
}

// auto_pick_ports result — AUTO_D / AUTO_USED_PORTS / AUTO_NOTE / AUTO_FAIL.
type autoPickPortsResult struct {
	D    string // "udp:P1,tcp:P2,...,gre,ipip"
	Used []int
	Note string
	Skip string
	FAIL string // the carrier (proto) that found no port
}

// bash auto_pick_ports [cdn_mode] — the standard direct plan, order = test order. Direct
// mode always picks random open ports; raw carriers (gre/ipip) get a bare entry; CDN
// mode picks non-443/80 Cloudflare-proxyable ports for CDN carriers.
func autoPickPorts(cdnMode bool) autoPickPortsResult {
	var r autoPickPortsResult
	var list []string
	used := map[int]bool{}
	for _, c := range strings.Fields(autoVarDirect) {
		if c == "icmp" {
			continue
		}
		if !carrierOkHere(c) {
			r.Skip = joinNonEmpty(r.Skip, ", ", c)
			r.Note += fmt.Sprintf("  %s needs wattun %s; this server runs %s - skipped.\n", c, carrierMinVer(c), orOld(engineVer()))
			continue
		}
		if IsRawCarrier(c) { // B1: raw carrier, no port/listen line
			list = append(list, c)
			continue
		}
		var pick int
		var err error
		if cdnMode && isCDNCarrier(c) { // a Cloudflare-proxyable port, so Iran can test the domain (bash 4453)
			var fallback bool
			if pick, fallback, err = envPickCFPort(c, intKeys(used)); err == nil && fallback {
				r.Note += fmt.Sprintf("  %s: the non-443/80 Cloudflare ports are busy, using random port %d (needs a Cloudflare Origin Rule).\n", c, pick)
			}
		} else {
			pick, err = envRandOpenPort(rprotoOf(c), intKeys(used))
		}
		if err != nil {
			r.FAIL = fmt.Sprintf("%s (%s)", c, rprotoOf(c))
			return r
		}
		used[pick] = true
		list = append(list, fmt.Sprintf("%s:%d", c, pick))
	}
	r.D = strings.Join(list, ",")
	for p := range used {
		r.Used = append(r.Used, p)
	}
	sort.Ints(r.Used)
	return r
}

// =====================================================================================
// Hidden extended units (B3): NAME-e-<shape>
// =====================================================================================

func isAutoExt(name string) bool {
	_, err := os.Stat(filepath.Join(P.Conf, name+".autoext"))
	return err == nil
}

// autoExtParent is the parent a shaped helper's .autoext names ("" none). The file ends in a newline; bash
// compared $(cat ...), which drops it, so the Go port must trim too (it did not before 4.0.12).
func autoExtParent(u string) string {
	return strings.TrimSpace(mustRead(filepath.Join(P.Conf, u+".autoext")))
}

// auto_ext_names — units whose .autoext names this parent (M1: NAME-e-* owned by a user
// tunnel is not a child).
func autoExtNames(parent string) []string {
	var out []string
	ents, _ := filepath.Glob(filepath.Join(P.Conf, parent+"-e-*.yml"))
	for _, f := range ents {
		b := strings.TrimSuffix(filepath.Base(f), ".yml")
		if autoExtParent(b) == parent {
			out = append(out, b)
		}
	}
	return out
}

// auto_ext_space_taken — is any NAME-e-* config present (namespace stays reserved).
func autoExtSpaceTaken(name string) bool {
	ents, _ := filepath.Glob(filepath.Join(P.Conf, name+"-e-*.yml"))
	return len(ents) > 0
}

func autoExtChild(name, shape string) string { return name + "-e-" + shape }

// auto_ext_plan_entries — "vxlan:P1,...,sit,..." for every shaped carrier (random open
// UDP ports for the UDP tier, bare entries for the raw tier).
func autoExtPlanEntries(excl []string) (entries, note string) {
	used := append([]string{}, excl...)
	var out []string
	for _, c := range strings.Fields(shapedUDPList) {
		q, err := envRandOpenPort("udp", used)
		if err != nil {
			note += fmt.Sprintf("  %s: no free UDP port, skipped.\n", c)
			continue
		}
		used = append(used, strconv.Itoa(q))
		out = append(out, fmt.Sprintf("%s:%d", c, q))
	}
	out = append(out, strings.Fields(shapedRawList)...)
	// ptcp and spray (4.0.2): single-carrier like the shapes, so Kharej runs them as helpers too. ptcp takes a
	// TCP port; spray a UDP base port and the 999 above it, which must not cover a port in use.
	if carrierOkHere("ptcp") {
		if q, err := envRandOpenPort("tcp", used); err == nil {
			used = append(used, strconv.Itoa(q))
			out = append(out, fmt.Sprintf("ptcp:%d", q))
		} else {
			note += "  ptcp: no free TCP port, skipped.\n"
		}
		if q := sprayBase(used); q > 0 {
			out = append(out, fmt.Sprintf("spray:%d", q))
		} else {
			note += "  spray: no free range of 1000 UDP ports, skipped.\n"
		}
	}
	for _, c := range []string{"gre-tcp", "ipip-tcp"} {
		if carrierOkHere(c) {
			out = append(out, c)
		}
	}
	return strings.Join(out, ","), note
}

// sprayBase picks a UDP base port whose range of 1000 (the spray carrier's) holds no port in USED (0 = none).
func sprayBase(used []string) int {
	for try := 0; try < 20; try++ {
		q, err := envRandOpenPort("udp", used)
		if err != nil || q > 65535-999 {
			continue
		}
		clash := false
		for _, u := range used {
			if n := atoi(u); n >= q && n <= q+999 {
				clash = true
			}
		}
		if !clash {
			return q
		}
	}
	return 0
}

// helperKeysYml — the shared server settings block auto_ext_write_units and
// auto_sync_helper_settings copy from the parent (H2). Mirrors the awk filters.
func helperKeysYml(name string) []string {
	var out []string
	on := false
	for _, l := range strings.Split(mustRead(filepath.Join(P.Conf, name+".yml")), "\n") {
		k := yamlKey(l)
		if k != "" && isHelperKey(k) {
			on = true
		} else if on && k != "" && !strings.HasPrefix(l, " ") {
			on = false
		}
		if on {
			out = append(out, l)
		}
	}
	return out
}

func yamlKey(line string) string {
	if strings.HasPrefix(line, "#") || strings.HasPrefix(line, " ") {
		return ""
	}
	if i := strings.Index(line, ":"); i > 0 {
		return line[:i]
	}
	return ""
}

func isHelperKey(k string) bool {
	switch k {
	case "limits", "max-mbps", "fec", "fec-on-loss", "fec-off-loss", "win-max", "loss-ceiling",
		"shape-data", "noise", "noise-bps", "noise-window", "state-dir", "state-save",
		"allow-clients", "allow-clients-file", "kernel-forward":
		return true
	}
	return false
}

// auto_ext_write_units — write the hidden per-shape server configs + sidecars and open
// their UDP ports. M1: never overwrite a .yml that is not already a child of this parent.
func autoExtWriteUnits(name, entries string, mapsBlock []string) error {
	for _, e := range strings.Split(entries, ",") {
		u := autoExtChild(name, strings.SplitN(e, ":", 2)[0])
		p := filepath.Join(P.Conf, u+".yml")
		if _, err := os.Stat(p); err != nil {
			continue
		}
		if autoExtParent(u) != name {
			return fmt.Errorf("Refusing to overwrite %s: it is not an extended listener of '%s'.", p, name)
		}
	}
	keyf := filepath.Join(P.Conf, name+".key")
	var fw []string
	for _, e := range strings.Split(entries, ",") {
		c := strings.SplitN(e, ":", 2)[0]
		p := planEntryPort(e)
		u := autoExtChild(name, c)
		m := portOf(Cfg(u, "metrics"))
		if m == "" {
			m = strconv.Itoa(envFreeMetricsPort())
		}
		var b strings.Builder
		fmt.Fprintf(&b, "# WatTunnel - the exit server extended test listener for auto tunnel '%s' (%s). Hidden; created by wattun-manager.\n", name, c)
		b.WriteString("mode: server\n")
		b.WriteString("key-file: " + keyf + "\n")
		b.WriteString("carrier: " + c + "\n")
		if p != "" {
			b.WriteString("listen: \":" + p + "\"\n")
		}
		if m != "" && m != "0" { // F25: write no invalid metrics: line when the range is exhausted
			b.WriteString("metrics: 127.0.0.1:" + m + "\n")
		}
		for _, l := range mapsBlock { // H2: without the parent's allowlist the engine falls back to 1-65535
			b.WriteString(l + "\n")
		}
		for _, l := range helperKeysYml(name) { // H2: inherit limits, allowlist, shared tunables
			b.WriteString(l + "\n")
		}
		if err := writeFile0600(filepath.Join(P.Conf, u+".yml"), b.String()); err != nil {
			return err
		}
		os.WriteFile(filepath.Join(P.Conf, u+".autoext"), []byte(name+"\n"), 0o600)
		if f := extFWSpec(c, p); f != "" {
			fw = append(fw, f)
		}
	}
	if len(fw) > 0 {
		envFWOpen(fw...)
	}
	return nil
}

// auto_ext_start — (re)enable+restart every extended listener.
func autoExtStart(parent string) {
	for _, n := range autoExtNames(parent) {
		_ = Enable(Unit(n))
	}
	for _, n := range autoExtNames(parent) {
		_ = Restart(Unit(n))
	}
}

type statsLiveInfo struct {
	Alive    bool `json:"alive"`
	Sessions int  `json:"sessions"`
	Clients  []struct {
		IP      string `json:"ip"`
		Carrier string `json:"carrier"`
	} `json:"clients"`
	Carriers []struct {
		Name  string `json:"name"`
		Alive bool   `json:"alive"`
	} `json:"carriers"`
	Edges []struct {
		Addr string `json:"addr"`
		Up   bool   `json:"up"`
	} `json:"edges"`
}

func parseStatsLive(s string) (statsLiveInfo, bool) {
	var info statsLiveInfo
	if strings.TrimSpace(s) == "" {
		return info, false
	}
	if err := json.Unmarshal([]byte(s), &info); err != nil {
		return info, false
	}
	return info, true
}

// auto_ext_live — child units with a live client; status 1 when a running child's
// /stats cannot be read (unknown keeps every shape instead of guessing; H1), 2 when
// the parent has no children at all.
func autoExtLive(parent string) (live []string, status int) {
	any, bad := false, false
	for _, n := range autoExtNames(parent) {
		any = true
		if !IsActive(Unit(n)) {
			continue
		}
		s := StatsRaw(n)
		if info, ok := parseStatsLive(s); ok {
			isLive := info.Alive
			if !isLive {
				for _, cl := range info.Clients {
					if cl.IP != "" {
						isLive = true
						break
					}
				}
			}
			if isLive {
				live = append(live, n)
			}
			continue
		}
		if s != "" && (strings.Contains(s, `"clients"`) || strings.Contains(s, `"alive"`)) {
			arr := jsonFieldArray(s, "clients")
			if strings.Contains(arr, `"ip"`) || strings.Contains(arr, `"age_ms"`) || strings.Contains(s, `"alive": true`) {
				live = append(live, n)
			}
		} else {
			bad = true
		}
	}
	if !any {
		return nil, 2
	}
	if bad {
		return live, 1
	}
	return live, 0
}

// auto_ext_sig — the live hidden pick ("e:vxlan"), "" when no child is provably in use.
func autoExtSig(parent string) string {
	live, st := autoExtLive(parent)
	if st != 0 {
		return ""
	}
	var out []string
	for _, n := range live {
		out = append(out, "e:"+strings.TrimPrefix(n, parent+"-e-"))
	}
	return strings.Join(out, ",")
}

func jsonFieldArray(s, field string) string {
	i := strings.Index(s, `"`+field+`"`)
	if i < 0 {
		return ""
	}
	j := strings.Index(s[i:], "[")
	k := strings.Index(s[i:], "]")
	if j < 0 || k < 0 || k < j {
		return ""
	}
	return s[i+j : i+k+1]
}

func jsonString(s, key string) string {
	pat := `"` + key + `"`
	i := strings.Index(s, pat)
	if i < 0 {
		return ""
	}
	rest := strings.TrimSpace(s[i+len(pat):])
	if !strings.HasPrefix(rest, ":") {
		return ""
	}
	rest = strings.TrimSpace(rest[1:])
	if !strings.HasPrefix(rest, `"`) {
		return ""
	}
	rest = rest[1:]
	if j := strings.Index(rest, `"`); j >= 0 {
		return rest[:j]
	}
	return ""
}

func portOf(hostport string) string {
	if i := strings.LastIndex(hostport, ":"); i >= 0 {
		return hostport[i+1:]
	}
	return ""
}

func isIPv4(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return false
		}
	}
	return true
}

// =====================================================================================
// auto helpers enumeration
// =====================================================================================

// AutoHelpers returns parent's hidden internal helper units ($parent-r and $parent-e-*).
func AutoHelpers(parent string) []string { return autoHelpers(parent) }

// auto_helpers — parent's hidden internal helper units ($parent-r and $parent-e-*).
func autoHelpers(parent string) []string {
	var out []string
	r := parent + "-r"
	if fileExists(filepath.Join(P.Conf, r+".yml")) && CompanionOf(r) == parent {
		out = append(out, r)
	}
	return append(out, autoExtNames(parent)...)
}

// state_files — every state file the engine can leave for a tunnel.

func randPath() string { return randPathLive() } // bash rand_path

// =====================================================================================
// Kharej wizard: wizard_kharej_auto — the plan builders and unit creation
// =====================================================================================

// wizard_kharej_auto options (NI_* in the bash).
type autoWizardOpts struct {
	Name     string // NI_NAME
	CDN      string // NI_CDN (--cdn-domain)
	Addr     string // NI_ADDR
	Ports    string // NI_PORTS
	Extended bool   // NI_EXTENDED
	Link     bool   // the pairing link (link.go): no shaped listeners, pair=full in the token, the token as key file
}

type autoWizardResult struct {
	Name  string
	Plan  string
	Token string
	Units []string // parent + hidden helpers, in creation order
	Error error
}

// buildAutoPlan — the pure plan builder: which carriers Kharej opens, in order.
// Returns the plan "d=...;r=..." and the direct list.
func buildAutoPlan(ver string, randPorts func(proto string, excl []string) (int, error)) (plan, dpart string, err error) {
	saved, savedVer := envRandOpenPort, engineVer
	envRandOpenPort, engineVer = randPorts, func() string { return ver }
	defer func() { envRandOpenPort, engineVer = saved, savedVer }()
	res := autoPickPorts(false)
	if res.FAIL != "" {
		return "", res.D, fmt.Errorf("Could not find a free port for %s on this server.", res.FAIL)
	}
	excl := make([]string, 0, len(res.Used))
	for _, p := range res.Used {
		excl = append(excl, strconv.Itoa(p))
	}
	rplan, err := autoPickRplan(excl)
	if err != nil {
		return "", res.D, fmt.Errorf("Could not find free reverse ports on this server.")
	}
	return "d=" + res.D + ";r=" + rplan, res.D, nil
}

// wizard_kharej_auto — called from wizard_kharej when the carrier is "auto".
func wizardKharejAuto(suggested string, o autoWizardOpts) autoWizardResult {
	var res autoWizardResult
	name := suggested
	if !verGE(engineVer(), "2.1.0") {
		res.Error = fmt.Errorf("Auto needs wattun 2.1.0 or newer on this server (found %s).", orOld(engineVer()))
		return res
	}
	taken := func() bool {
		return fileExists(filepath.Join(P.Conf, name+".yml")) ||
			fileExists(filepath.Join(P.Conf, name+"-r.yml")) || autoExtSpaceTaken(name)
	}
	if o.Name != "" {
		name = o.Name
		if taken() {
			res.Error = fmt.Errorf("A tunnel named '%s', '%s-r' or '%s-e-*' already exists.", name, name, name)
			return res
		}
	} else {
		for n := 1; taken() && n < 99; n++ {
			name = fmt.Sprintf("kharej-%d", n)
		}
	}
	cdn := o.CDN
	cdnMode := cdn != ""
	pick := autoPickPorts(cdnMode)
	if pick.FAIL != "" {
		res.Error = fmt.Errorf("Could not find a free port for %s on this server.", pick.FAIL)
		return res
	}
	var maps []string
	if o.Ports != "" {
		seen := map[string]bool{}
		for _, raw := range strings.Split(o.Ports, ",") {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			if norm, err := NormSpec(raw); err == nil {
				for _, m := range norm {
					entry := SpecT(m)
					if SpecP(m) == "udp" {
						entry += "/udp"
					}
					if !seen[entry] {
						seen[entry] = true
						maps = append(maps, entry)
					}
				}
			} else if !seen[raw] {
				seen[raw] = true
				maps = append(maps, raw)
			}
		}
	}
	allow := MapsAllowStr(maps)
	addr := o.Addr
	if addr == "" {
		addr = envPublicIP()
	}
	if addr == "" {
		res.Error = fmt.Errorf("Could not detect this server's public IP.")
		return res
	}
	// owner decision 2026-11-24: every auto Kharej that can run the shaped carriers plans and runs them always
	// (~10 MB per idle listener, ~130-200 MB for all); Iran picks them with the Extended test preset, not a prompt.
	// --extended stays as the explicit form that fails loudly on an old engine.
	extended := !o.Link && (o.Extended || carrierOkHere("vxlan"))
	if o.Extended && !carrierOkHere("vxlan") {
		res.Error = fmt.Errorf("--extended needs wattun 3.3.0 on this server (found %s); both ends must run 3.3.0. Run: wattun-manager update", orOld(engineVer()))
		return res
	}
	excl := make([]string, 0, len(pick.Used))
	for _, p := range pick.Used {
		excl = append(excl, strconv.Itoa(p))
	}
	rplan, err := autoPickRplan(excl)
	if err != nil {
		res.Error = fmt.Errorf("Could not find free reverse ports on this server.")
		return res
	}
	extD, extNote := "", ""
	if extended {
		extD, extNote = autoExtPlanEntries(excl)
		if extD == "" { // "No extended carrier could be planned; continuing with the standard set."
			extended = false
		}
	}
	plan := autoPlanString(pick.D, extD, rplan)
	if extended {
		plan += ";e=1"
	}
	_ = extNote

	key := p2NewKey()
	m := envFreeMetricsPort()
	apath := randPath()
	cars := ""
	for _, c := range strings.Split(pick.D, ",") {
		cars += "+" + strings.SplitN(c, ":", 2)[0]
	}
	tok := MakeToken("auto", addr, key, apath, cdn, "", allow, "", plan)
	keyText, latch := key, ""
	if o.Link {
		// the engine derives the pairing only from a key file that IS the token (cmd/wattun/pairing.go
		// parseTokenKey), so the link's key file holds the whole token; its helpers read the same file
		tok = MakeToken("auto", addr, key, apath, cdn, "", allow, "", plan, "pair=full")
		keyText = tok
		latch = pickLatchPort(append(excl, strconv.Itoa(m))...)
	}
	os.MkdirAll(P.Conf, 0o700)
	os.WriteFile(filepath.Join(P.Conf, name+".key"), []byte(keyText+"\n"), 0o600)
	var b strings.Builder
	b.WriteString("# WatTunnel - the exit server (server), auto: every carrier at once. Created by wattun-manager.\n")
	b.WriteString("mode: server\n")
	b.WriteString("key-file: " + filepath.Join(P.Conf, name+".key") + "\n")
	b.WriteString("carrier: icmp" + cars + "\n")
	for _, c := range strings.Split(pick.D, ",") {
		if p := planEntryPort(c); p != "" {
			fmt.Fprintf(&b, "listen-%s: \":%s\"\n", strings.SplitN(c, ":", 2)[0], p)
		}
	}
	b.WriteString("path: " + apath + "\n")
	if latch != "" {
		b.WriteString("latch-port: " + latch + "\n") // the scepter latch listener, picked collision-free
	}
	if m != 0 { // F25: free_metrics_port found no port; write no invalid line
		fmt.Fprintf(&b, "metrics: 127.0.0.1:%d\n", m)
	}
	if len(maps) > 0 {
		b.WriteString("ports:\n")
		for _, it := range maps {
			b.WriteString("  - \"" + it + "\"\n")
		}
	}
	if err := writeFile0600(filepath.Join(P.Conf, name+".yml"), b.String()); err != nil {
		res.Error = err
		return res
	}
	os.WriteFile(filepath.Join(P.Conf, name+".token"), []byte(tok+"\n"), 0o600)

	res.Name, res.Plan, res.Token = name, plan, tok
	res.Units = append(res.Units, name)
	_ = EnableNow(Unit(name)) // start_unit

	var fwl []string
	for _, c := range strings.Split(pick.D, ",") {
		p := planEntryPort(c)
		if p == "" {
			continue // B1: raw carriers have no listen port/firewall rule
		}
		cn := strings.SplitN(c, ":", 2)[0]
		if cn == "udp" || isShapedUDP(cn) {
			fwl = append(fwl, p+"/udp")
		} else {
			fwl = append(fwl, p+"/tcp")
		}
	}
	envFWOpen(fwl...)
	if extended { // B3: one hidden single-carrier listener per extended shape
		if err := autoExtWriteUnits(name, extD, strings.Split(MapsYamlBlock(maps), NL)); err != nil {
			// F16: this tunnel is fresh, so a child-write failure rolls it back instead of
			// leaving a running parent whose token promises `;e=1` shapes with no listeners.
			_ = Disable(Unit(name))
			for _, s := range stateFiles(name) {
				os.Remove(s)
			}
			ents, _ := filepath.Glob(filepath.Join(P.Conf, name+"-e-*"))
			for _, e := range ents {
				os.Remove(e)
			}
			envFWClose(fwl...)
			os.Remove(filepath.Join(P.Conf, name+".yml"))
			os.Remove(filepath.Join(P.Conf, name+".key"))
			os.Remove(filepath.Join(P.Conf, name+".token"))
			res.Error = fmt.Errorf("Could not write the extended listeners; the new tunnel was removed and nothing is running.")
			return res
		}
		autoExtStart(name)
		res.Units = append(res.Units, autoExtNames(name)...)
	}
	startWatcher(name)
	ensureHealTimer()
	res.Units = append(res.Units, autoHelpers(name)...)
	return res
}

// start_watcher — transient unit that waits for Iran's first connection, then writes NAME-r.
func startWatcher(name string) {
	u := P.Prefix + "-autowatch-" + name
	_ = systemctlQ("stop", u+".service")
	_ = systemctlQ("reset-failed", u+".service")
	_ = envSystemdRun(u, 3600, "auto-watch", name)
}

// =====================================================================================
// Reverse companion
// =====================================================================================

// companion_create — name ip [no_start]: writes/updates hidden NAME-r.
func companionCreate(name, ip string, noStart bool) error {
	ip = strings.Trim(ip, "[]")
	r := name + "-r"
	f := filepath.Join(P.Conf, r+".yml")
	noteReverseMove(name, strings.TrimSpace(mustRead(filepath.Join(P.Conf, name+".iranip"))), ip)
	os.WriteFile(filepath.Join(P.Conf, name+".iranip"), []byte(ip+"\n"), 0o600)
	if fileExists(f) && strings.TrimSpace(mustRead(filepath.Join(P.Conf, name+".iranip"))) == ip &&
		(Cfg(r, "peer-icmp") == ip || strings.Contains(mustRead(f), "Iran "+ip+")")) {
		return nil
	}
	tok, err := readTokFile(name)
	if err != nil || tok.Auto == "" {
		return fmt.Errorf("No auto token for '%s'.", name)
	}
	_, rp := planSplitShaped(planPart(tok.Auto, "d"), planPart(tok.Auto, "r"))
	m := portOf(Cfg(r, "metrics"))
	if m == "" {
		m = strconv.Itoa(envFreeMetricsPort())
	}
	cars := ""
	if isIPv4(ip) {
		cars = "icmp"
	}
	for _, c := range strings.Split(rp, ",") {
		cars = joinPlus(cars, strings.SplitN(c, ":", 2)[0])
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# WatTunnel - Kharej reverse side of auto tunnel '%s' (Iran %s). Hidden; written by wattun-manager.\n", name, ip)
	b.WriteString("mode: server\n")
	b.WriteString("key-file: " + filepath.Join(P.Conf, name+".key") + "\n")
	b.WriteString("carrier: " + cars + "\n")
	b.WriteString("reverse: true\n")
	if isIPv4(ip) {
		b.WriteString("peer-icmp: " + ip + "\n")
	}
	for _, c := range strings.Split(rp, ",") {
		cn := strings.SplitN(c, ":", 2)[0]
		fmt.Fprintf(&b, "peer-%s: %s\n", cn, JoinHP(ip, planEntryPort(c)))
		if cn == "udp" {
			b.WriteString("listen-udp: \":0\"\n") // ephemeral source port for reverse UDP punching (never collide with :4443)
		}
	}
	path := tok.Path
	if path == "" {
		path = "/wat"
	}
	b.WriteString("path: " + path + "\n")
	b.WriteString("pool-rotate: 30m\n")
	if m != "" && m != "0" { // F25: write no invalid metrics: line when the range is exhausted
		b.WriteString("metrics: 127.0.0.1:" + m + "\n")
	}
	for _, l := range strings.Split(MapsYamlBlock(YmlMaps(name)), NL) {
		b.WriteString(l + "\n")
	}
	if err := writeFile0600(f, b.String()); err != nil {
		return err
	}
	autoSyncHelperSettings(name, r)
	if !noStart {
		_ = Enable(Unit(r))
		_ = Restart(Unit(r))
	}
	envLogger("wattun-auto", fmt.Sprintf("learned the entry IP %s for %s; synced %s (hidden reverse companion)", ip, name, Unit(r)))
	return nil
}

func joinPlus(a, b string) string {
	if a == "" {
		return b
	}
	return a + "+" + b
}

// auto_detect_iran_ip — first usable Iran client IP (prefers non-CDN clients).
func autoDetectIranIP(name, cdn string) string {
	units := append([]string{name}, autoExtNames(name)...)
	var cdnIP string
	for _, u := range units {
		if !IsActive(Unit(u)) {
			continue
		}
		s := StatsRaw(u)
		if s == "" {
			continue
		}
		if info, ok := parseStatsLive(s); ok {
			for _, cl := range info.Clients {
				ip := cl.IP
				if ip == "" || (!isIPv4(ip) && !strings.Contains(ip, ":")) {
					continue
				}
				if isCDNCarrier(cl.Carrier) {
					if cdn == "" && cdnIP == "" {
						cdnIP = ip
					}
				} else {
					return ip
				}
			}
			continue
		}
		for _, obj := range strings.Split(strings.ReplaceAll(jsonFieldArray(s, "clients"), "},", "}\n"), "\n") {
			car := jsonString(obj, "carrier")
			ip := jsonString(obj, "ip")
			if ip == "" || (!isIPv4(ip) && !strings.Contains(ip, ":")) {
				continue
			}
			if isCDNCarrier(car) {
				if cdn == "" && cdnIP == "" {
					cdnIP = ip
				}
			} else {
				return ip
			}
		}
	}
	return cdnIP
}

// auto_sync_companion — called by heal() on Kharej: create/update NAME-r whenever
// Iran's IP appears or changes.
func autoSyncCompanion(name string) {
	if !IsAutoKharej(name) || !IsActive(Unit(name)) || AutoIsTrimmed(name) {
		return
	}
	tok, _ := readTokFile(name)
	ip := autoDetectIranIP(name, tok.SNI)
	if ip == "" {
		return
	}
	curIP := strings.SplitN(mustRead(filepath.Join(P.Conf, name+".iranip")), "\n", 2)[0]
	if m := linkStats(name + "-r"); curIP != ip && m != nil && get(m, "alive") == "true" {
		return // users are on the reverse half, so its address works: a second address of the same server is no reason to restart it
	}
	if !fileExists(filepath.Join(P.Conf, name+"-r.yml")) || curIP != ip {
		_ = companionCreate(name, ip, false)
		_ = systemctlQ("stop", P.Prefix+"-autowatch-"+name+".service")
		_ = systemctlQ("reset-failed", P.Prefix+"-autowatch-"+name+".service")
	}
}

// auto_ip — manual fallback: set/update Iran's IP for the hidden companion.
func autoIP(name, ip string) error {
	ip = strings.Trim(ip, "[]")
	if !IsAutoKharej(name) {
		return fmt.Errorf("'%s' is not an auto exit tunnel.", name)
	}
	if !isIPv4(ip) && !strings.Contains(ip, ":") {
		return fmt.Errorf("Usage: wattun-manager auto-ip %s IRAN_IP", name)
	}
	r := name + "-r"
	existed := fileExists(filepath.Join(P.Conf, r+".yml"))
	if err := companionCreate(name, ip, false); err != nil {
		return err
	}
	// 4.6.3: even when NAME-r.yml already existed with the same IP (so companionCreate returned early),
	// restart NAME-r so a companion sitting in retry backoff reconnects immediately for a reverse test.
	if existed {
		_ = Enable(Unit(r))
		_ = Restart(Unit(r))
	}
	_ = systemctlQ("stop", P.Prefix+"-autowatch-"+name+".service")
	ensureHealTimer()
	Ok(fmt.Sprintf("Reverse side for '%s' is set for the entry server %s. Run the test again on the entry server.", name, ip))
	return nil
}

// =====================================================================================
// auto_live / auto_set_carriers / reopen (3.3.8+ always-open lifecycle)
// =====================================================================================

// auto_live — live carrier picks: direct, reverse companion, extended shapes.
// reverseCarriersFromEdges identifies active reverse carriers on multi-leg reverse units whose
// /stats omit carrier names and only report connected peer endpoints in edges[].
func reverseCarriersFromEdges(unit string, info statsLiveInfo) []string {
	upEdges := map[string]bool{}
	for _, e := range info.Edges {
		if e.Up && e.Addr != "" {
			upEdges[strings.TrimSpace(e.Addr)] = true
		}
	}
	if len(upEdges) == 0 {
		return nil
	}
	raw := mustRead(filepath.Join(P.Conf, unit+".yml"))
	if raw == "" {
		return nil
	}
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		k := strings.Trim(strings.TrimSpace(line[:colon]), "\"'")
		if !strings.HasPrefix(k, "peer-") {
			continue
		}
		v := strings.Trim(strings.TrimSpace(line[colon+1:]), "\"'")
		if v != "" && upEdges[v] {
			if c := strings.TrimPrefix(k, "peer-"); c != "" {
				out = appendUnique(out, c)
			}
		}
	}
	return out
}

func autoLive(name string) (anD, anR, anE []string) {
	if s := StatsRaw(name); s != "" {
		var live []string
		if info, ok := parseStatsLive(s); ok {
			for _, cl := range info.Clients {
				if cl.Carrier != "" {
					live = appendUnique(live, cl.Carrier)
				}
			}
			for _, cr := range info.Carriers {
				if cr.Alive && cr.Name != "" {
					live = appendUnique(live, cr.Name)
				}
			}
			// 3.3.8: a finalized single-carrier tunnel has empty carriers[]; reverse units may expose edges[] instead
			if len(live) == 0 && info.Alive {
				if IsReverse(name) {
					live = reverseCarriersFromEdges(name, info)
				}
				if len(live) == 0 {
					if one := Cfg(name, "carrier"); one != "" && !strings.Contains(one, "+") {
						live = []string{one}
					}
				}
			}
		}
		if IsReverse(name) {
			anR = live
		} else {
			anD = live
		}
	}
	if s := StatsRaw(name + "-r"); s != "" {
		var live []string
		if info, ok := parseStatsLive(s); ok {
			for _, cl := range info.Clients {
				if cl.Carrier != "" {
					live = appendUnique(live, cl.Carrier)
				}
			}
			for _, cr := range info.Carriers {
				if cr.Alive && cr.Name != "" {
					live = appendUnique(live, cr.Name)
				}
			}
			if len(live) == 0 && info.Alive {
				live = reverseCarriersFromEdges(name+"-r", info)
				if len(live) == 0 {
					if one := Cfg(name+"-r", "carrier"); one != "" && !strings.Contains(one, "+") {
						live = []string{one}
					}
				}
			}
		}
		anR = live
	}
	if live, st := autoExtLive(name); st == 0 || len(live) > 0 {
		for _, u := range live {
			anE = append(anE, strings.TrimPrefix(u, name+"-e-"))
		}
	}
	return
}

func liveSummary(anD, anR, anE []string) string {
	var parts []string
	parts = append(parts, anD...)
	for _, c := range anR {
		parts = append(parts, "r:"+c)
	}
	parts = append(parts, anE...)
	return strings.Join(parts, "+")
}

// in_use — the types Iran is connected through ("udp", "tcp+wss", "r:icmp", "vxlan").
func inUse(name string) string {
	anD, anR, anE := autoLive(name)
	return liveSummary(anD, anR, anE)
}

// auto_set_carriers — rewrite the carrier lists of NAME and NAME-r from the token plan.
func autoSetCarriers(name, direct, reverse string) error {
	tok, err := readTokFile(name)
	if err != nil || tok.Auto == "" {
		return fmt.Errorf("No auto token for '%s'.", name)
	}
	d, r := planPart(tok.Auto, "d"), planPart(tok.Auto, "r")
	if direct != "" {
		var cars, blk []string
		for _, c := range strings.Fields(direct) {
			cars = append(cars, c)
			if p := planPort(d, c); p != "" {
				blk = append(blk, fmt.Sprintf("listen-%s: \":%s\"", c, p))
			}
		}
		replaceCarrierBlock(filepath.Join(P.Conf, name+".yml"), strings.Join(cars, "+"), blk, nil)
	}
	if reverse != "" {
		f := filepath.Join(P.Conf, name+"-r.yml")
		if !fileExists(f) {
			return nil
		}
		ip := Cfg(name+"-r", "peer-icmp")
		if ip == "" {
			ip = strings.SplitN(mustRead(filepath.Join(P.Conf, name+".iranip")), "\n", 2)[0]
		}
		var cars, blk []string
		for _, c := range strings.Fields(reverse) {
			if c == "icmp" && !isIPv4(ip) {
				continue
			}
			cars = append(cars, c)
			if p := planPort(r, c); p != "" && ip != "" {
				blk = append(blk, fmt.Sprintf("peer-%s: %s", c, JoinHP(ip, p)))
			}
		}
		replaceCarrierBlock(f, strings.Join(cars, "+"), blk, []string{"peer-icmp"})
	}
	return nil
}

// replaceCarrierBlock — the awk rewrite of `carrier:` + listen-*/peer-* lines.
func replaceCarrierBlock(path, carrierLine string, extra []string, keepPeers []string) {
	var out []string
	done := false
	keep := func(k string) bool {
		for _, p := range keepPeers {
			if p == k {
				return true
			}
		}
		return false
	}
	for _, l := range strings.Split(mustRead(path), "\n") {
		k := yamlKey(l)
		switch {
		case k == "carrier" && !done:
			out = append(out, "carrier: "+carrierLine)
			out = append(out, extra...)
			done = true
		case strings.HasPrefix(k, "listen-") || strings.HasPrefix(k, "peer-"):
			if keep(k) {
				out = append(out, l)
			}
		default:
			out = append(out, l)
		}
	}
	_ = writeFile0600(path, strings.Join(out, "\n"))
}

// fw_port_list — "4443/udp 4443/tcp ..." for the direct carriers.
func fwPortList(carriers []string, planD string) []string {
	var out []string
	for _, c := range carriers {
		p := planPort(planD, c)
		if p == "" {
			continue
		}
		proto := "tcp"
		if c == "udp" {
			proto = "udp"
		}
		out = append(out, p+"/"+proto)
	}
	return out
}

// auto_plan_lists — AP_D, AP_R; shaped entries are hidden units, not bond legs (B3).
func autoPlanLists(plan string) (apD, apR []string) {
	apD, apR = []string{"icmp"}, []string{"icmp"}
	for _, c := range strings.Split(planPart(plan, "d"), ",") {
		n := strings.SplitN(c, ":", 2)[0]
		if isExtCarrier(n) || n == "icmp" || n == "" {
			continue
		}
		apD = append(apD, n)
	}
	_, r := planSplitShaped(planPart(plan, "d"), planPart(plan, "r"))
	for _, c := range strings.Split(r, ",") {
		n := strings.SplitN(c, ":", 2)[0]
		if n == "icmp" || n == "" {
			continue
		}
		apR = append(apR, n)
	}
	return
}

// extFWSpec is the firewall rule a helper on carrier C listening on port P needs ("" for the raw shapes):
// ptcp one TCP port, spray its 1000 UDP ports (ufw writes a range with ':', firewalld with '-').
func extFWSpec(c, p string) string {
	switch {
	case p == "" || isShapedRaw(c):
		return ""
	case c == "ptcp":
		return p + "/tcp"
	case c == "spray":
		sep := ":"
		if fwKind() == "firewalld" {
			sep = "-"
		}
		return fmt.Sprintf("%s%s%d/udp", p, sep, atoi(p)+999)
	}
	return p + "/udp"
}

// auto_drop_unit — stop, disable and delete one internal helper unit (F17 keeps a port
// another tunnel also owns).
func autoDropUnit(u string) {
	_ = Stop(Unit(u))
	_ = Disable(Unit(u))
	p := portOf(Cfg(u, "listen"))
	if f := extFWSpec(Cfg(u, "carrier"), p); f != "" && isAutoExt(u) {
		envFWClose(f)
	}
	for _, s := range stateFiles(u) {
		os.Remove(s)
	}
	os.Remove(filepath.Join(P.Conf, u+".yml"))
	os.Remove(filepath.Join(P.Conf, u+".ech"))
	os.Remove(filepath.Join(P.Conf, u+".autoext"))
	os.Remove(filepath.Join(P.Conf, u+".iranip"))
	os.Remove(filepath.Join(P.Conf, u+".yml.bak"))
	os.Remove(filepath.Join(P.Conf, u+".autoext.bak"))
	os.Remove(filepath.Join(P.Conf, u+".iranip.bak"))
}

// auto_sync_helper_settings — propagate shared server settings & limits to hidden helpers.
func autoSyncHelperSettings(parent, only string) {
	if !fileExists(filepath.Join(P.Conf, parent+".yml")) {
		return
	}
	blk := helperKeysYml(parent)
	var targets []string
	if only != "" {
		targets = []string{only}
	} else {
		targets = autoHelpers(parent)
	}
	for _, u := range targets {
		f := filepath.Join(P.Conf, u+".yml")
		if !fileExists(f) {
			continue
		}
		var out []string
		inBlock := false
		for _, l := range strings.Split(mustRead(f), "\n") {
			k := yamlKey(l)
			if k != "" && isHelperKey(k) {
				inBlock = true
				continue
			}
			if inBlock && strings.HasPrefix(l, " ") {
				continue
			}
			inBlock = false
			out = append(out, l)
		}
		for _, l := range blk {
			if u == parent+"-r" && (strings.HasPrefix(l, "allow-clients:") || strings.HasPrefix(l, "allow-clients-file:")) {
				continue
			}
			out = append(out, l)
		}
		_ = writeFile0600(f, strings.TrimRight(strings.Join(out, "\n"), "\n")+"\n")
	}
}

// autoNeedsReopen — 0 when a tunnel was narrowed/finalized (legacy 3.3.0-3.3.8 markers)
// or is missing planned carriers/helpers. Pure decision over the given snapshot.
func autoNeedsReopen(n string) bool {
	if !IsAutoKharej(n) {
		return false
	}
	// Owner intentionally trimmed unused carriers to save RAM/CPU (4.6.3): never auto-reopen until asked.
	if fileExists(filepath.Join(P.Conf, n+".trimmed")) {
		return false
	}
	for _, m := range []string{n + ".finalized", n + ".keepopen"} {
		if fileExists(filepath.Join(P.Conf, m)) {
			return true
		}
	}
	for _, m := range []string{n + ".autoprune.done", n + ".autoprune", n + ".autowiden", n + ".autowiden.down", n + ".abandoned"} {
		if fileExists(filepath.Join(P.Run, m)) {
			return true
		}
	}
	if IsReverse(n) || isShapedRaw(Cfg(n, "carrier")) || isShapedUDP(Cfg(n, "carrier")) || Cfg(n, "listen") != "" {
		return true
	}
	tok, err := readTokFile(n)
	if err != nil || tok.Auto == "" {
		return false
	}
	apD, apR := autoPlanLists(tok.Auto)
	curD := Cfg(n, "carrier")
	// the 4.0.2-4.0.4 bash manager reopened ptcp/spray into the main bond, which the engine refuses: repair it
	for _, c := range strings.Split(curD, "+") {
		if c == "ptcp" || c == "spray" {
			return true
		}
	}
	for _, c := range apD {
		if !strings.Contains("+"+curD+"+", "+"+c+"+") {
			return true
		}
	}
	if fileExists(filepath.Join(P.Conf, n+"-r.yml")) {
		curR := Cfg(n+"-r", "carrier")
		rip := strings.SplitN(mustRead(filepath.Join(P.Conf, n+".iranip")), "\n", 2)[0]
		for _, c := range apR {
			if c == "icmp" && rip != "" && !isIPv4(rip) {
				continue
			}
			if !strings.Contains("+"+curR+"+", "+"+c+"+") {
				return true
			}
		}
	}
	if planPart(tok.Auto, "e") == "1" {
		for _, c := range strings.Split(planPart(tok.Auto, "d"), ",") {
			exp := strings.SplitN(c, ":", 2)[0]
			if !isShapedRaw(exp) && !isShapedUDP(exp) {
				continue
			}
			u := autoExtChild(n, exp)
			if !fileExists(filepath.Join(P.Conf, u+".yml")) ||
				autoExtParent(u) != n {
				return true
			}
		}
	}
	return false
}

// auto_reopen — reopen all planned carriers (migration from 3.3.0-3.3.8 narrowed/finalized).
func autoReopen(n string) error {
	if !fileExists(filepath.Join(P.Conf, n+".token")) {
		rebuildKharejToken(n)
	}
	if !IsAutoKharej(n) {
		return fmt.Errorf("'%s' is not an auto exit tunnel.", n)
	}
	tok, err := readTokFile(n)
	if err != nil || tok.Auto == "" {
		return fmt.Errorf("No auto token for '%s'.", n)
	}
	wasOn := IsActive(Unit(n)) || IsEnabled(Unit(n))
	for _, u := range autoHelpers(n) {
		if IsActive(Unit(u)) || IsEnabled(Unit(u)) {
			wasOn = true
			break
		}
	}
	if IsReverse(n) && fileExists(filepath.Join(P.Conf, n+".iranip")) {
		pip := Cfg(n, "peer-icmp")
		if pip == "" {
			if h, _ := SplitHP(Cfg(n, "peer")); h != "" {
				pip = h
			}
		}
		if pip == "" {
			if h, _ := SplitHP(Cfg(n, "peer-tcp")); h != "" {
				pip = h
			}
		}
		if pip != "" {
			os.WriteFile(filepath.Join(P.Conf, n+".iranip"), []byte(pip+"\n"), 0o600)
		}
	}
	f := filepath.Join(P.Conf, n+".yml")
	if fileExists(filepath.Join(P.Conf, n+".finalized")) || IsReverse(n) ||
		isShapedRaw(Cfg(n, "carrier")) || isShapedUDP(Cfg(n, "carrier")) || Cfg(n, "listen") != "" {
		var out []string
		for _, l := range strings.Split(mustRead(f), "\n") {
			k := yamlKey(l)
			if k == "peer-icmp" || isReopenDropKey(k) {
				continue
			}
			out = append(out, l)
		}
		_ = writeFile0600(f, strings.TrimRight(strings.Join(out, "\n"), "\n")+"\n")
		if Cfg(n, "path") == "" {
			p := tok.Path
			if p == "" {
				p = "/wat"
			}
			_ = SetValue(n, "path", p)
		}
	}
	for _, m := range []string{n + ".autoprune", n + ".autoprune.done"} {
		os.Remove(filepath.Join(P.Run, m))
	}
	os.Remove(filepath.Join(P.Conf, n+".finalized"))
	os.Remove(filepath.Join(P.Conf, n+".keepopen"))
	os.Remove(filepath.Join(P.Conf, n+".trimmed"))
	for _, m := range []string{n + ".autowiden", n + ".autowiden.down", n + ".abandoned"} {
		os.Remove(filepath.Join(P.Run, m))
	}
	d := planPart(tok.Auto, "d")
	apD, apR := autoPlanLists(tok.Auto)
	if err := autoSetCarriers(n, strings.Join(apD, " "), strings.Join(apR, " ")); err != nil {
		return err
	}
	envFWOpen(fwPortList(apD, d)...)
	if fileExists(filepath.Join(P.Conf, n+"-r.yml")) {
		autoSyncHelperSettings(n, n+"-r")
	} else if ip := strings.TrimSpace(mustRead(filepath.Join(P.Conf, n+".iranip"))); ip != "" {
		_ = companionCreate(n, ip, !wasOn)
	}
	if planPart(tok.Auto, "e") == "1" {
		var extD []string
		for _, c := range strings.Split(d, ",") {
			cn := strings.SplitN(c, ":", 2)[0]
			if isExtCarrier(cn) {
				extD = append(extD, c)
			}
		}
		if len(extD) > 0 {
			_ = autoExtWriteUnits(n, strings.Join(extD, ","), strings.Split(MapsYamlBlock(YmlMaps(n)), NL))
		}
	}
	if wasOn {
		_ = Enable(Unit(n))
		_ = Restart(Unit(n))
		for _, u := range autoHelpers(n) {
			_ = Enable(Unit(u))
			_ = Restart(Unit(u))
		}
		if !fileExists(filepath.Join(P.Conf, n+"-r.yml")) {
			startWatcher(n)
		}
	}
	ensureHealTimer()
	envLogger("wattun-auto", "migrated auto tunnel "+n+" to always-open carriers")
	return nil
}

// the keys auto_reopen strips from a narrowed/finalized config (the bash awk list)
func isReopenDropKey(k string) bool {
	switch k {
	case "reverse", "peer", "listen", "sni", "host", "pool-rotate", "pool-rotate-bytes",
		"fake-sni", "fake-mode", "fake-ttl", "ech", "ech-cache":
		return true
	}
	return strings.HasPrefix(k, "peer-")
}

// AutoIsTrimmed reports whether auto exit tunnel N was trimmed to its active carrier(s).
func AutoIsTrimmed(n string) bool {
	return fileExists(filepath.Join(P.Conf, n+".trimmed"))
}

// TrimResult describes what AutoTrimCarriers kept and what it stopped/removed.
type TrimResult struct {
	KeptDirect  []string `json:"kept_direct,omitempty"`
	KeptReverse []string `json:"kept_reverse,omitempty"`
	KeptExt     []string `json:"kept_ext,omitempty"`
	Dropped     []string `json:"dropped,omitempty"`
}

// AutoTrimCarriers inspects an auto exit tunnel N, detects which direct, reverse or shape-only (-e-*)
// carrier(s) currently have a live client, keeps only those, and stops/removes the unused helpers to
// reclaim RAM and CPU (4.6.3). Reversed by AutoReopenCarriers.
func AutoTrimCarriers(n string) (TrimResult, error) {
	var res TrimResult
	if !IsAutoKharej(n) {
		return res, fmt.Errorf("'%s' is not an auto exit tunnel", n)
	}
	liveExt, extSt := autoExtLive(n)
	anD, anR, anE := autoLive(n)
	if extSt == 1 && len(anD) == 0 && len(anR) == 0 && len(liveExt) == 0 {
		return res, fmt.Errorf("could not read /stats of a running helper on '%s'; refusing to trim blind", n)
	}
	if len(anD) == 0 && len(anR) == 0 && len(anE) == 0 {
		return res, fmt.Errorf("no active carrier detected on '%s'; connect the entry server first so trimming knows what to keep", n)
	}
	trimmedSig := liveSummary(anD, anR, anE)
	res.KeptDirect, res.KeptReverse, res.KeptExt = anD, anR, anE
	keepExt := map[string]bool{}
	for _, c := range anE {
		keepExt[autoExtChild(n, c)] = true
	}
	dropped := map[string]bool{}
	for _, u := range autoExtNames(n) {
		if !keepExt[u] {
			autoDropUnit(u)
			res.Dropped = append(res.Dropped, u)
			dropped[u] = true
		}
	}
	// Legacy shape/probe helpers without an .autoext marker still stay running unless swept explicitly.
	for _, extra := range []string{"ptcp", "spray"} {
		u := autoExtChild(n, extra)
		if keepExt[u] || dropped[u] {
			continue
		}
		if fileExists(filepath.Join(P.Conf, u+".yml")) ||
			fileExists(filepath.Join(P.Conf, u+".autoext")) ||
			ShowProp(Unit(u), "ActiveState") == "active" ||
			ShowProp(Unit(u), "UnitFileState") == "enabled" {
			autoDropUnit(u)
			res.Dropped = append(res.Dropped, u)
			dropped[u] = true
		}
	}
	if fileExists(filepath.Join(P.Conf, n+"-r.yml")) {
		if len(anR) == 0 {
			autoDropUnit(n + "-r")
			res.Dropped = append(res.Dropped, n+"-r")
		} else {
			if err := autoSetCarriers(n, "", strings.Join(anR, " ")); err != nil {
				return res, err
			}
			_ = Restart(Unit(n + "-r"))
		}
	}
	if len(anD) > 0 {
		if err := autoSetCarriers(n, strings.Join(anD, " "), ""); err != nil {
			return res, err
		}
		_ = Restart(Unit(n))
	} else {
		// Only shape-only (-e-*) or reverse (-r) helper(s) are live: stop and disable the idle main bond unit while
		// preserving NAME.yml and NAME.token so settings, ports and Reopen remain intact.
		_ = Stop(Unit(n))
		_ = Disable(Unit(n))
		res.Dropped = append(res.Dropped, n+" (stopped)")
	}
	_ = writeFile0600(filepath.Join(P.Conf, n+".trimmed"), trimmedSig+"\n")
	return res, nil
}

// AutoReopenCarriers restores all planned carriers and helpers of a previously trimmed auto exit tunnel.
func AutoReopenCarriers(n string) error {
	os.Remove(filepath.Join(P.Conf, n+".trimmed"))
	return autoReopen(n)
}

// auto_migrate_all — migrate any legacy narrowed/finalized auto Kharej tunnels.
func autoMigrateAll(announce bool) {
	for _, n := range ManagedTunnels() {
		if Role(n) != "Kharej" {
			continue
		}
		if !fileExists(filepath.Join(P.Conf, n+".token")) {
			rebuildKharejToken(n) // 3.3.3-3.3.7 finalize removed it
		}
		if !IsAutoKharej(n) {
			continue
		}
		if !autoNeedsReopen(n) {
			continue
		}
		if err := autoReopen(n); err == nil && announce {
			Ok(fmt.Sprintf("Reopened all carriers on '%s' (always-open mode).", n))
		}
	}
}

// =====================================================================================
// Iran side: variant table and test runner (AV/AR use P3's shared variant/result types)
// =====================================================================================

var av []variant // AV_* — the token's plan is the source (B1/B2/B4)
var ar []result  // AR_* — one measurement per variant
var avTok Token  // T_* of the auto token under test

// at state (mirrors the AT_* globals).
var (
	atAddr, atPath, atSkip, atAct string
	atQuiet                       bool
	atMB, atStreams               int
	atPeak                        float64
	atMovedMB                     int
	atStop                        bool
	atGSkip                       string
	atSecs                        int
	atNote, atPlan                string
	atPreset                      = "normal"
	atTunnel                      string
	atVerify                      bool
	atScreenSkipped               string // AT_SKIPPED (B2)
)

func avAdd(label, car, kind, peer, port, sni, fp, ech, frag, fs, fm, extra string) {
	av = append(av, variant{Label: label, Car: car, Kind: kind, Peer: peer, Port: port,
		SNI: sni, FP: fp, ECH: ech, Frag: frag, FS: fs, FM: fm, X: extra})
	ar = append(ar, result{}) // keeps AR_* as long as AV_* for variants added while testing
}

// auto_variants_anti — the anti-censor preset grid (skips fakeip which needs -fake-ip, and auto which probes on its own).
func autoVariantsAnti(d string) {
	first := strings.SplitN(acSNIs, ",", 2)[0]
	others := strings.Join(append(strings.Split(acSNIs, ",")[1:], "www.cloudflare.com"), ",")
	for _, c := range strings.Fields(autoVarAnti) {
		p := planPort(d, c)
		if p == "" {
			continue
		}
		hp := JoinHP(atAddr, p)
		for _, fm := range strings.Fields(acAllModes) {
			if fm == "fakeip" || fm == "auto" {
				continue
			}
			avAdd(c+" "+fm+" "+first, c, "d", hp, "", "", "", "", "", first, fm, "")
		}
		for _, fs := range strings.Split(others, ",") {
			for _, fm := range []string{"rst", "synrst", "paws"} {
				avAdd(c+" "+fm+" "+strings.TrimPrefix(fs, "www."), c, "d", hp, "", "", "", "", "", fs, fm, "")
			}
		}
		switch c {
		case "tls", "wss", "h2", "grpc":
			avAdd(c+" tls-frag mid-SNI", c, "d", hp, "", "", "", "", "-1", "", "", "")
			avAdd(c+" tls-frag 40", c, "d", hp, "", "", "", "", "40", "", "", "")
			for _, fm := range []string{"chrome", "firefox", "safari"} {
				avAdd(c+" fp "+fm, c, "d", hp, "", "", fm, "", "", "", "", "")
			}
			if avTok.SNI != "" {
				avAdd(c+" chrome+ech", c, "d", hp, "", avTok.SNI, "chrome", "auto", "", "", "", "")
			}
		}
	}
}

// auto_variants_fast — the fast preset's cut of the anti grid: autoVarAnti x acFastModes x acFastSNIs.
// The rows are ordinary anti variants (avAnti sees the fake-sni/fake-mode pair), so the ranked table,
// the 8 % rank margin and atToT's fake-sni/fake-mode lines all apply unchanged — no separate apply path.
func autoVariantsFast(d string) {
	for _, c := range strings.Fields(autoVarAnti) {
		p := planPort(d, c)
		if p == "" {
			continue
		}
		hp := JoinHP(atAddr, p)
		for _, fs := range strings.Fields(acFastSNIs) {
			for _, fm := range strings.Fields(acFastModes) {
				avAdd(c+" "+fm+" "+fs, c, "d", hp, "", "", "", "", "", fs, fm, "")
			}
		}
	}
}

// atCanDial: can this test's rows use carrier C? The raw ones need a bare IPv4 address, and ptcp and spray cannot cross
// IPv6. A new tunnel that will move to IPv6 leaves out what could not follow.
func atCanDial(c string) bool {
	return carrierIPv6(c) || !NI.IPv6 && (isIPv4(atAddr) || !isIPv6(atAddr) && !IsRawCarrier(c))
}

// auto_variants — T_* from the auto token -> AV_* (B1/B2/B4; 4.5.7: non-overlapping presets).
func autoVariants(tok Token) {
	av, ar = nil, nil
	avTok = tok
	atAddr = hostOf(tok.Peer)
	atPath = tok.Path
	if atPath == "" {
		atPath = "/wat"
	}
	atScreenSkipped = ""
	if sel, ok := atSelects[atPreset]; ok {
		autoVariantsSelect(tok, sel)
		return
	}
	d, r := planSplitShaped(planPart(tok.Auto, "d"), planPart(tok.Auto, "r"))
	switch atPreset {
	case "fast":
		autoVariantsFast(d)
		ar = make([]result, len(av))
		return
	case "verdict": // internal: plain carrier row(s) + fast anti-censor grid for scepterACVerdict (no icmp/reverse)
		for _, c := range strings.Split(d, ",") {
			name := strings.SplitN(c, ":", 2)[0]
			if p := planEntryPort(c); name != "" && p != "" && carrierOkHere(name) {
				avAdd(name, name, "d", JoinHP(atAddr, p), "", "", "", "", "", "", "", "")
			}
		}
		autoVariantsFast(d)
		ar = make([]result, len(av))
		return
	case "anti":
		autoVariantsAnti(d)
		ar = make([]result, len(av))
		return
	case "extended":
		for _, c := range strings.Split(d, ",") {
			name := strings.SplitN(c, ":", 2)[0]
			p := planEntryPort(c)
			if !isExtCarrier(name) {
				continue
			}
			if !atCanDial(name) {
				continue
			}
			if !carrierOkHere(name) {
				atScreenSkipped = joinNonEmpty(atScreenSkipped, ", ", name)
				continue
			}
			switch {
			case isShapedRaw(name):
				avAdd(name+" (shape only)", name, "d", atAddr, "", "", "", "", "", "", "", "")
			case isShapedUDP(name):
				avAdd(name+" (shape only)", name, "d", JoinHP(atAddr, p), "", "", "", "", "", "", "", "")
			case p != "":
				avAdd(name, name, "d", JoinHP(atAddr, p), "", "", "", "", "", "", "", "")
			default:
				avAdd(name, name, "d", atAddr, "", "", "", "", "", "", "", "")
			}
		}
		ar = make([]result, len(av))
		return
	}
	// normal: standard direct + CDN + reverse; reverse: reverse only
	if atPreset != "reverse" {
		if isIPv4(atAddr) && atCanDial("icmp") {
			avAdd("icmp", "icmp", "d", atAddr, "", "", "", "", "", "", "", "")
		}
		for _, c := range strings.Split(d, ",") {
			name := strings.SplitN(c, ":", 2)[0]
			p := planEntryPort(c)
			if name == "icmp" {
				continue // the bare-IP icmp variant is the first row, added above
			}
			if !atCanDial(name) {
				continue
			}
			if !carrierOkHere(name) { // B2: Iran skips what it cannot run
				atScreenSkipped = joinNonEmpty(atScreenSkipped, ", ", name)
				continue
			}
			if isExtCarrier(name) {
				continue // the single-only carriers are the "extended" rows (4.5.7)
			}
			if p != "" {
				avAdd(name, name, "d", JoinHP(atAddr, p), "", "", "", "", "", "", "", "")
				// Wraith (3.3.9, Iran side only): the same udp port from a new source port every 12-18 packets
				if name == "udp" && binVerOK("3.3.9") {
					avAdd("udp hop", "udp", "d", JoinHP(atAddr, p), "", "", "", "", "", "", "", "-udp-hop="+atHop)
				}
			} else {
				avAdd(name, name, "d", atAddr, "", "", "", "", "", "", "", "")
			}
		}
		if tok.SNI != "" {
			for _, c := range strings.Fields(autoVarCDN) { // h2 never connects through Cloudflare
				p := planPort(d, c)
				if p == "" || !cfPortOK(c, p) {
					continue
				}
				if binVerOK("2.2.0") {
					em := cdnECHMode()
					if e := csLast.Edges; len(e) > 0 { // the best Cloudflare edges, from autoTest's scan
						avAdd(fmt.Sprintf("%s · chrome+ech · %d edges", c, len(e)), c, "c", cdnPeerList(e, p), "", tok.SNI, "chrome", em, "", "", "", "")
					} else {
						avAdd(c+" · chrome+ech", c, "c", tok.SNI+":"+p, "", tok.SNI, "chrome", em, "", "", "", "")
					}
				} else {
					avAdd(c+" via CDN", c, "c", tok.SNI+":"+p, "", tok.SNI, "", "", "", "", "", "")
				}
			}
		}
	}
	if isIPv4(atAddr) && atCanDial("icmp") {
		avAdd("icmp reverse", "icmp", "r", atAddr, "", "", "", "", "", "", "", "")
	}
	for _, c := range strings.Split(r, ",") { // reverse plan: icmp first, then udp and pool legs
		name := strings.SplitN(c, ":", 2)[0]
		p := planEntryPort(c)
		if name == "icmp" || p == "" {
			continue
		}
		if !carrierOkHere(name) {
			atScreenSkipped = joinNonEmpty(atScreenSkipped, ", ", name)
			continue
		}
		avAdd(name+" reverse", name, "r", JoinHP(atAddr, p), p, "", "", "", "", "", "", "")
	}
	ar = make([]result, len(av))
}

// hostOf — the dial host of a peer (first endpoint of a bond token, brackets stripped).
func hostOf(peer string) string {
	h, _ := SplitHP(strings.SplitN(peer, ",", 2)[0])
	return strings.Trim(h, "[]")
}

// at_budget — true worst case, MB + rough minutes (H2).
func atBudget(n, screenMB, finalMB, probes, tuneMB int) string {
	mb := n*2*screenMB + 3*2*finalMB + probes*2*tuneMB
	m := (mb + 479) / 480
	if m < 1 {
		m = 1
	}
	return fmt.Sprintf("up to %d MB, about %d min", mb, m)
}

// at_tune_probe_count — 1 baseline + one probe per value.
func atTuneProbeCount(knobs string) int {
	out := 1
	for _, kv := range strings.Fields(knobs) {
		for _, v := range strings.Split(strings.SplitN(kv, ":", 2)[1], ",") {
			if v != "" {
				out++
			}
		}
	}
	return out
}

// the widest reduced grid, used by at_budget (H2)

// at_best_rate — the fastest measured direction so far.
func atBestRate(best float64, idx ...int) float64 {
	for _, i := range idx {
		if !ar[i].OK {
			continue
		}
		if v := maxF(ar[i].Down, ar[i].Up); v > best {
			best = v
		}
	}
	return best
}

// at_score — i -> down+up
func atScore(i int) float64 { return ar[i].Down + ar[i].Up }

// at_skipped_hint — B2: one clear sentence for carriers the Iran engine cannot run.
func atSkippedHint() string {
	if atScreenSkipped == "" {
		return ""
	}
	return fmt.Sprintf("Token includes %s; this server runs %s and cannot test them (both ends need newer wattun for these transports).",
		atScreenSkipped, orOld(engineVer()))
}

// at_to_t — AT_SEL (one index, or several = bond) -> the chosen variant fields.
type atChoice struct {
	Carrier, Peer, Path, SNI, Rev, Extra, Label, Key string
}

// atFallback: the fastest single row of the last pick when that pick was a bond (autoIranFront), so a new tunnel
// whose bond the engine still refuses starts on one carrier instead of being deleted (4.5.1).
var atFallback atChoice

func atToT(sel []int) (atChoice, error) {
	var c atChoice
	atPicks = atPicks[:0]
	for _, i := range sel {
		atPicks = append(atPicks, av[i].Label)
	}
	if len(sel) > 1 {
		if av[sel[0]].Kind == "r" {
			var cars, extra []string
			for _, i := range sel {
				car := av[i].Car
				cars = append(cars, car)
				if av[i].Port != "" {
					extra = append(extra, fmt.Sprintf("listen-%s: \":%s\"", car, av[i].Port))
				}
			}
			carrier := strings.Join(cars, "+")
			if !VCarrierList(carrier) { // B4: shaped carriers are single-carrier only
				return c, fmt.Errorf("Cannot join %s: shaped carriers are single-carrier only.", carrier)
			}
			c.Carrier, c.Peer, c.Path, c.Rev = carrier, atAddr, atPath, "1"
			c.Extra = strings.Join(extra, "\n")
			c.Label, c.Key = "reverse bond "+carrier, "bond/r"
			return c, nil
		}
		var cars, extra []string
		cdn := -1
		for _, i := range sel {
			car := av[i].Car
			cars = append(cars, car)
			extra = append(extra, fmt.Sprintf("peer-%s: %s", car, av[i].Peer))
			if av[i].Kind == "c" && cdn < 0 {
				cdn = i
				c.SNI = av[i].SNI
			}
		}
		carrier := strings.Join(cars, "+")
		// B4/D7: a joined list must be a valid bond; the engine refuses a shaped leg.
		if !VCarrierList(carrier) {
			return c, fmt.Errorf("Cannot join %s: shaped carriers are single-carrier only.", carrier)
		}
		c.Extra = strings.Join(extra, "\n")
		if cdn >= 0 {
			c.Extra = joinNonEmpty(c.Extra, "\n", atCdnLines(cdn))
		}
		c.Carrier, c.Peer, c.Path = carrier, atAddr, atPath
		c.Extra = joinNonEmpty(c.Extra, "\n", atHopLine(sel))
		c.Label, c.Key = "bond "+carrier, "bond"
		return c, nil
	}
	i := sel[0]
	car := av[i].Car
	c.Carrier, c.Peer = car, av[i].Peer
	if isCDNCarrier(car) || strings.Contains(car, "+") {
		c.Path = atPath
	}
	if av[i].Kind == "c" {
		c.SNI = av[i].SNI
		c.Extra = atCdnLines(i)
	}
	if avAnti(av[i]) {
		c.SNI = av[i].SNI
		c.Extra = atCdnLines(i)
		if av[i].FS != "" {
			fm := av[i].FM
			if fm == "" {
				fm = "seq"
			}
			c.Extra = joinNonEmpty(c.Extra, "\n", "fake-sni: "+av[i].FS, "fake-mode: "+fm)
		}
	}
	if av[i].Kind == "r" {
		c.Rev = "1"
	}
	c.Extra = joinNonEmpty(c.Extra, "\n", atHopLine(sel))
	c.Label, c.Key = av[i].Label, avKey(av[i])
	return c, nil
}

// atHop: Wraith packets per source port in the auto test (field cut ~30 per flow; 12-18 leaves a margin).
const atHop = "12"

// avHop: a variant's -udp-hop value, "" = none.
func avHop(v variant) string {
	for _, w := range strings.Fields(v.X) {
		if h, ok := strings.CutPrefix(w, "-udp-hop="); ok {
			return h
		}
	}
	return ""
}

// atHopLine: "udp-hop: N" when a chosen row hops.
func atHopLine(sel []int) string {
	for _, i := range sel {
		if h := avHop(av[i]); h != "" {
			return "udp-hop: " + h
		}
	}
	return ""
}

// at_cdn_lines — the fp / ech / tls-frag config lines of variant i.
func atCdnLines(i int) string {
	var l []string
	if av[i].FP != "" {
		l = append(l, "fp: "+av[i].FP)
	}
	if av[i].ECH != "" {
		l = append(l, "ech: "+av[i].ECH)
	}
	if av[i].Frag != "" && av[i].Frag != "0" {
		l = append(l, "tls-frag: "+av[i].Frag)
	}
	return strings.Join(l, "\n")
}

// at_joinable_summary — joinable direct/CDN and reverse row numbers (1-based).
func atJoinableSummary(rank []int) (jd, jr []int) {
	for k, i := range rank {
		if !CanBond(av[i].Car) || avAnti(av[i]) {
			continue
		}
		if av[i].Kind == "r" {
			jr = append(jr, k+1)
		} else {
			jd = append(jd, k+1)
		}
	}
	return
}

// at_rows — "1 3 4" / "1,3,4" / "1+3+4" -> selected variant indices.
func atRows(rank []int, spec string) ([]int, error) {
	var sel []int
	seen := map[int]bool{}
	cars := map[string]bool{}
	hasR, hasD := false, false
	for _, r := range strings.Fields(strings.NewReplacer(",", " ", "+", " ", ";", " ").Replace(spec)) {
		n, err := strconv.Atoi(r)
		if err != nil || n < 1 || n > len(rank) {
			return nil, fmt.Errorf("No row %s in the table.", r)
		}
		i := rank[n-1]
		if seen[i] {
			continue
		}
		seen[i] = true
		sel = append(sel, i)
	}
	if len(sel) == 0 {
		return nil, fmt.Errorf("Enter at least one row number.")
	}
	if len(sel) == 1 {
		return sel, nil
	}
	for _, i := range sel {
		if strings.Contains(av[i].Car, "+") {
			return nil, fmt.Errorf("%s is already a joined bond; pick individual rows to join.", av[i].Label)
		}
		if avAnti(av[i]) {
			return nil, fmt.Errorf("%s is an anti-censor variant; it cannot be joined with others. Pick it alone.", av[i].Label)
		}
		if av[i].Kind == "r" {
			hasR = true
		} else {
			hasD = true
		}
		if cars[av[i].Car] {
			return nil, fmt.Errorf("Two rows use %s; a joined tunnel can use each type once.", av[i].Car)
		}
		cars[av[i].Car] = true
	}
	if hasR && hasD {
		jd, jr := atJoinableSummary(rank)
		msg := "Cannot mix direct and reverse rows in one tunnel."
		if len(jd) > 0 {
			var es []string
			for _, v := range jd {
				es = append(es, strconv.Itoa(v))
			}
			msg += " Direct rows: " + strings.Join(es, " ") + "."
		}
		if len(jr) > 0 {
			var rs []string
			for _, v := range jr {
				rs = append(rs, strconv.Itoa(v))
			}
			msg += " Reverse rows: " + strings.Join(rs, " ") + "."
		}
		return nil, fmt.Errorf("%s", msg)
	}
	for c := range cars { // B4: a shaped row cannot be joined
		if isExtCarrier(c) {
			return nil, fmt.Errorf("Cannot join: shaped, ptcp, spray, gre-tcp and ipip-tcp carriers are single-carrier only.")
		}
	}
	return sel, nil
}

// at_tune_knobs — carrier|bond|reverse -> "key:value,value ..." in test order (D8 data).
func atTuneKnobs(kind, carrier string) string {
	hasDgram := func(list string) bool {
		for _, c := range strings.Split(list, "+") {
			if IsRawCarrier(c) || c == "udp" {
				return true
			}
		}
		return false
	}
	switch kind {
	case "icmp":
		return "" // no sessions/conns to tune on a raw-IP carrier
	case "udp":
		return autoTuneUDP
	case "bond":
		if hasDgram(carrier) {
			return autoTuneBondDGRAM
		}
		return autoTuneBondPool
	case "reverse":
		return autoTuneReverse
	case "tcp", "tls", "ws", "wss", "h2", "h2c", "grpc", "gre-tcp", "ipip-tcp":
		return autoTunePool
	}
	return ""
}

// auto_current_key — carrier/kind of the running config (d/c/r) or bond / bond/r.
func autoCurrentKey(name string) string {
	c := Cfg(name, "carrier")
	if strings.Contains(c, "+") {
		if IsReverse(name) {
			return "bond/r"
		}
		return "bond"
	}
	if IsReverse(name) {
		return c + "/r"
	}
	if Cfg(name, "sni") != "" {
		return c + "/c"
	}
	if Cfg(name, "udp-hop") != "" {
		return c + "/d/hop"
	}
	return c + "/d"
}

// auto_test — run the screening over all variants (duration-based 8-16 MB probes; the
// 3.3.8+ always-open lifecycle: NO auto-narrow/prune). Probing goes through the
// spawnClient adapter; ranking is P3's atRank.
// atRevVia / atRevName hold the paired Kharej channel and remote auto tunnel name when a wizard just created
// an auto tunnel on Kharej, so atKickReverse knows which NAME-r companion to create/restart before reverse probes.
var (
	atRevVia  string
	atRevName string
)

// atResetRunState clears every per-run control and accounting global before starting a carrier test so a
// previous stopped/failed run within the same interactive wattun process can never poison the next run (4.6.3).
func atResetRunState() {
	atDone = nil
	atStop = false
	atAct = ""
	atGSkip = ""
	atCtlHit.Store(0)
	atMovedMB = 0
	atPeak = 0
	atSecs = 0
	atNote = ""
	atPlan = ""
	atStreams = 0
}

// atKickReverse ensures Kharej's hidden NAME-r reverse companion exists and is freshly restarted out of retry
// backoff right before Iran starts reverse probing/linking (4.6.3). Skips when atTunnel is itself a live
// reverse tunnel so its active companion is never disrupted; falls back to tunnel.restart for older Kharej,
// and to atWakeReverseCompanion when no pairing channel exists.
func atKickReverse(tok Token, allowKnock bool) {
	if atTunnel != "" && IsReverse(atTunnel) && IsActive(Unit(atTunnel)) {
		return
	}
	via, rname := atRevVia, atRevName
	host := mainHost(hostOf(tok.Peer))
	if via == "" && atTunnel != "" && IsPaired(atTunnel) {
		via = atTunnel
		rname = KharejTwin(atTunnel, nil)
	}
	if via == "" && host != "" {
		if l := linkTo(host); l != "" && IsActive(Unit(l)) {
			via = l
		} else {
			for _, n := range ManagedTunnels() {
				if Role(n) == "Iran" && IsPaired(n) && PairHost(n) == host && IsActive(Unit(n)) {
					via = n
					break
				}
			}
		}
	}
	if via != "" {
		if rname == "" && atTunnel != "" {
			rname = KharejTwin(atTunnel, nil)
		}
		if rname != "" {
			args := map[string]any{"name": rname}
			ip := publicIPNow()
			if isIPv6(hostOf(tok.Peer)) { // a test over IPv6 has its reverse rows over IPv6 too
				ip = orStr(ip6Here(), ip)
			}
			if ip != "" {
				args["iranip"] = ip
			}
			_, refused, err := KharejCall(via, "auto.reverse", args)
			if err == nil && refused == "" {
				return
			}
			// Older exit servers (< 4.6.3) have no auto.reverse: restart NAME-r directly as fallback.
			if err == nil && strings.Contains(strings.ToLower(refused), "unknown") {
				_, _, _ = KharejCall(via, "tunnel.restart", map[string]any{"name": rname + "-r"})
				return
			}
		}
	}
	if allowKnock && atKeyFile != "" {
		atWakeReverseCompanion(tok)
	}
}

// It returns the cleanup of the probe key: callers defer it, since autoRefine and atTune probe again after the
// screening (deleting the key on return made every re-measure fail "no link" and picked a slower carrier).
func autoTest(tok Token) (done func()) {
	done = func() {}
	atResetRunState()
	if kd, err := atPrep(tok.Key); err == nil { // the probes dial with the tunnel key
		atKeyFile, atTok = kd.dir+"/key", tok
		done = func() { atKeyFile = ""; kd.cleanup() }
	}
	if rev, only := atWants("r"); rev && planPart(tok.Auto, "r") != "" {
		atKickReverse(tok, only)
	}
	csLast, ctSNI, ctFull = cdnScanRes{}, tok.SNI, false
	if cdn, _ := atWants("c"); cdn {
		atScanEdges(tok)
	}
	autoVariants(tok)
	n := len(av)
	atKeys = IsTTY && (atKeysTTY || !NonInteractive)
	if atKeys {
		drainKeys()
		Hint("While a carrier is tested: s skips it, q stops and ranks what was measured so far.")
	}
	defer func() {
		if atKeys {
			drainKeys()
		}
		atKeys = false
	}()
	if machineOut() {
		fmt.Fprintf(Stdout, "ATPRESET=%s\nATPLAN=%d\n", atPreset, n)
	}
	if atScreenSkipped != "" {
		Warn("Skipped (needs newer wattun): " + atScreenSkipped)
	}
	atMissingNote()
	atPlan = atBudget(n, atScreenCapMB, atFinalMBMax, atTuneProbesMax, atTuneProbeMB)
	atMB = atScreenMBStart
	bestRate := 0.0
	fakeSNICapErr := "" // non-empty when the host lacks CAP_NET_RAW / Linux AF_PACKET for fake-sni probes
	for i := 0; i < n; i++ {
		if atStop {
			av, ar = av[:i], ar[:i] // at_truncate
			break
		}
		if avAnti(av[i]) && atGSkip != "" && av[i].Car == atGSkip {
			ar[i] = result{Why: "skipped"}
			continue
		}
		if av[i].FS != "" && fakeSNICapErr != "" {
			ar[i] = result{Why: fakeSNICapErr}
			atEmit(i)
			if !atQuiet {
				atPrint(Stdout, i, av, ar, atMB)
			}
			continue
		}
		atNowEmit(i)
		if h := atCtlPoll(av[i].Label); h != 0 { // a command that came between two probes
			ar[i] = result{Why: "skipped"}
			atEmit(i)
			if h == atCtlStop {
				atStop = true
			}
			continue
		}
		w := atWaitFor(av[i])
		atMB = atProbeMB(bestRate, 1.5, atScreenCapMB) // H3: duration-based size
		atProbe(i, w)
		if av[i].FS != "" && !ar[i].OK && isFakeSNIHostErr(ar[i].Why) {
			fakeSNICapErr = ar[i].Why
		}
		if h := atCtlHit.Swap(0); h != 0 {
			ar[i] = result{Why: "skipped"}
			if h == atCtlStop {
				atStop = true
			}
		}
		atEmit(i)
		if ar[i].OK {
			atMovedMB += 2 * atMB
		}
		bestRate = atBestRate(bestRate, i)
		if !atQuiet {
			atPrint(Stdout, i, av, ar, atMB)
		}
		// after the last chrome+ech row: the other TLS variants of each CDN carrier whose chrome+ech failed
		// (cdnTry probes and prints them itself; they land after n, so this loop does not run them again)
		if av[i].Kind == "c" && cdnOK() && (i+1 >= n || av[i+1].Kind != "c") {
			cdnAutoExtras()
		}
		switch atAct {
		case "group":
			if avAnti(av[i]) {
				atGSkip = av[i].Car
			}
		case "stop":
			atStop = true
			ar[i].Why = "skipped"
		}
		atAct = ""
	}
	return done
}

// The web panel's carrier-test buttons (3.6.1): the panel appends "skip LABEL" or "stop" to the job's control file
// (WAT_AT_CTL); a probe in progress polls it and ends early, and the loop reads it between probes.
const (
	atCtlSkip int32 = 1
	atCtlStop int32 = 2
)

var (
	atCtlPath = os.Getenv("WAT_AT_CTL")
	atCtlSeen int          // complete lines already acted on
	atCtlHit  atomic.Int32 // set by atWatch for the probe it watched
)

// atCtlPoll: the newest command among the lines the panel added since the last poll. A skip counts only when it
// names LABEL, the probe running now, so a late click cannot skip the next carrier.
func atCtlPoll(label string) int32 {
	if atCtlPath == "" {
		return 0
	}
	b, err := os.ReadFile(atCtlPath)
	if err != nil {
		return 0
	}
	hit := int32(0)
	lines := strings.SplitAfter(string(b), "\n")
	for ; atCtlSeen < len(lines) && strings.HasSuffix(lines[atCtlSeen], "\n"); atCtlSeen++ {
		switch l := strings.TrimSpace(lines[atCtlSeen]); {
		case l == "stop":
			hit = atCtlStop
		case l == "skip "+label && hit == 0:
			hit = atCtlSkip
		}
	}
	return hit
}

// atWatch polls the control file while one probe runs and kills the probe client on a command for it. The returned
// func stops the watcher and waits for it, so atCtlSeen is never read by two goroutines at once.
func atWatch(label string, proc clientProc) (stop func()) {
	if atCtlPath == "" && !atKeys {
		return func() {}
	}
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(500 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-quit:
				return
			case <-t.C:
				h := atCtlPoll(label)
				if h == 0 && atKeys {
					h = atKeyPoll()
				}
				if h != 0 {
					atCtlHit.Store(h)
					_ = proc.Kill()
					return
				}
			}
		}
	}()
	return func() { close(quit); <-done }
}

// atKeys: the console's own skip and stop keys while a probe runs (field report 2026-12-04: no way to skip or end
// a carrier test). s skips the carrier being tested; q stops and ranks what was measured so far.
var atKeys bool

// atKeysTTY lets a non-interactive run started from the console (the pairing link's test) use the keys too.
var atKeysTTY bool

// atKeyPoll reads the keys typed since the last poll without waiting.
func atKeyPoll() int32 {
	for {
		b, ok, _ := keyByteTimeout(time.Millisecond)
		if !ok {
			return 0
		}
		switch b {
		case 's', 'S':
			drainKeys()
			return atCtlSkip
		case 'q', 'Q': // not Enter (pressed while waiting) and not Esc (arrow keys start with it)
			drainKeys()
			return atCtlStop
		}
	}
}

// atNowEmit names the probe that starts now, for the panel's "testing ..." row and its skip button.
func atNowEmit(i int) {
	if machineOut() {
		fmt.Fprintf(Stdout, "ATNOW=%s\n", av[i].Label)
	}
}

// atEmit writes one line per probe for the web panel's job view (non-interactive runs only):
// ATROW=ok|label|down|up|rtt or ATROW=fail|label|why. It prints even when atQuiet hides the table.
func atEmit(i int) {
	row := fmt.Sprintf("fail|%s|%s", av[i].Label, ar[i].Why)
	if ar[i].OK {
		row = fmt.Sprintf("ok|%s|%.1f|%.1f|%.0f", av[i].Label, ar[i].Down, ar[i].Up, ar[i].RTT)
	}
	atDone = append(atDone, row)
	if machineOut() {
		fmt.Fprintln(Stdout, "ATROW="+row)
	}
}

// atPicks: the result labels of the last choice (atToT), kept as NAME.atuse once it is applied, so the panel marks
// which tested rows the tunnel runs on.
var atPicks []string

func atSaveUse(name string) {
	if len(atPicks) > 0 && name != "" {
		atomicWrite(filepath.Join(P.Conf, name+".atuse"), []byte(strings.Join(atPicks, "\n")+"\n"), 0o600)
	}
}

// AutoInUse is the result labels tunnel NAME runs on (atSaveUse), nil when unknown.
func AutoInUse(name string) []string {
	b, err := os.ReadFile(filepath.Join(P.Conf, name+".atuse"))
	if err != nil {
		return nil
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

// atDone: the rows of the test running now (atEmit's lines), kept as NAME.atres once the tunnel is known, so the
// panel can switch to a tested carrier later without testing again (4.0.2).
var atDone []string

// atSaveResults keeps the finished test's rows for tunnel NAME: a header line "t=<unix> preset=<p>", then one
// ATROW body per probe. Nothing tested (a switch by label): the previous results stay.
func atSaveResults(name string) {
	if len(atDone) == 0 || name == "" {
		return
	}
	b := fmt.Sprintf("t=%d preset=%s\n%s\n", time.Now().Unix(), atPreset, strings.Join(atDone, "\n"))
	atomicWrite(filepath.Join(P.Conf, name+".atres"), []byte(b), 0o600)
}

// AutoResults reads tunnel NAME's last carrier test (atSaveResults): when it ran and its rows as ATROW bodies.
func AutoResults(name string) (at int64, preset string, rows []string) {
	b, err := os.ReadFile(filepath.Join(P.Conf, name+".atres"))
	if err != nil {
		return 0, "", nil
	}
	ls := strings.Split(strings.TrimSpace(string(b)), "\n")
	for _, f := range strings.Fields(ls[0]) {
		k, v, _ := strings.Cut(f, "=")
		switch k {
		case "t":
			at, _ = strconv.ParseInt(v, 10, 64)
		case "preset":
			preset = v
		}
	}
	return at, preset, ls[1:]
}

// at_probe — one throw-away client probe via the adapters (connect + speed test).
func atProbe(i, waitSecs int) { atProbeRun(i, waitSecs, true) }

// atProbeConnect checks only whether variant i establishes a live link (no speed test; used by pairing).
func atProbeConnect(i, waitSecs int) { atProbeRun(i, waitSecs, false) }

func atProbeRun(i, waitSecs int, measure bool) {
	ar[i] = result{}
	if atStop {
		ar[i].Why = "skipped"
		return
	}
	if measure && atSkip != "" && strings.Contains(" "+atSkip+" ", " "+avKey(av[i])+" ") {
		// a probe cannot listen where the running tunnel listens: measure the running tunnel itself (4.0.11; the
		// row used to read failed, so a test over a connected tunnel showed its own carrier as broken)
		if _, mp := SplitHP(Cfg(atTunnel, "metrics")); isDigits(mp) {
			if s, err := statsOf(atTunnel); err == nil && get(s, "alive") == "true" {
				atMeasure(i, atoi(mp))
				if ar[i].OK {
					return
				}
			}
		}
		ar[i] = result{Why: "in use by this tunnel"}
		return
	}
	args := []string{"-mode", "client", "-carrier", av[i].Car, "-peer", av[i].Peer}
	if atKeyFile != "" {
		args = append(args, "-key-file", atKeyFile)
	}
	if hasHTTPLeg(av[i].Car) {
		args = append(args, "-path", orStr(atTok.Path, "/wat"))
	}
	if atTok.Icmp != "" && strings.Contains("+"+av[i].Car+"+", "+icmp+") {
		args = append(args, "-icmp-type", atTok.Icmp)
	}
	args = append(args, probeArgs(av[i])...)
	if isDynamicECH(av[i].ECH) && csLast.ECH != "" && av[i].SNI != "" && binVerOK("2.2.3") {
		if tmp := cdnTempECHCache(av[i].SNI, csLast.ECH); tmp != "" {
			defer os.Remove(tmp)
			args = append(args, "-ech-cache", tmp)
		}
	}
	mp := envFreeMetricsPort()
	dmap, ok := atFreePort(mp+1, map[int]bool{mp: true})
	if !ok {
		ar[i].Why = "no free test port"
		return
	}
	// the engine refuses a client without any -map: a loopback-only dummy mapping publishes nothing
	args = append(args, "-map", fmt.Sprintf("%d:1@127.0.0.1", dmap))
	if av[i].Kind == "r" {
		args = append(args, "-reverse")
		if isRpool(av[i].Car) && av[i].Port != "" {
			// Kharej picked this port; if something here holds it the probe cannot listen and would only time out
			if pn, _ := strconv.Atoi(av[i].Port); pn > 0 && p2PortBusy(pn, p2Rproto(av[i].Car)) {
				ar[i].Why = "port " + av[i].Port + " busy here"
				if u := p2PortUser(pn, p2Rproto(av[i].Car)); u != "" {
					ar[i].Why += " (" + u + ")"
				}
				return
			}
			args = append(args, "-listen", ":"+av[i].Port)
		}
	}
	logPath := ""
	if atKeyFile != "" {
		logPath = filepath.Join(filepath.Dir(atKeyFile), fmt.Sprintf("probe-%d-%d.log", i, mp))
		defer os.Remove(logPath)
	}
	proc, err := envSpawnClient(append(args, "-metrics", "127.0.0.1:"+strconv.Itoa(mp)), logPath)
	if err != nil {
		ar[i].Why = "no free test port"
		return
	}
	defer proc.Kill()
	defer atWatch(av[i].Label, proc)()
	alive, exited := atWaitAliveProc(mp, waitSecs, proc)
	if !alive {
		if exited {
			if msg := probeExitReason(logPath); msg != "" {
				ar[i].Why = msg
				return
			}
			ar[i].Why = "probe exited early"
			return
		}
		ar[i].Why = fmt.Sprintf("no link in %d s", waitSecs)
		return
	}
	if !measure {
		ar[i].OK = true
		return
	}
	atMeasure(i, mp)
}

// atWakeReverseCompanion sends a brief direct knock (up to 2 s per carrier, stopping on the first link)
// before a reverse-only test on an auto token so Kharej's autowatch sees this server's IP and creates
// <NAME>-r.yml immediately (4.6.3). Best-effort: if direct is completely filtered, it returns after a few
// seconds and the reverse probes proceed normally.
func atWakeReverseCompanion(tok Token) {
	d := planPart(tok.Auto, "d")
	addr := hostOf(tok.Peer)
	if d == "" || addr == "" {
		return
	}
	type knock struct{ car, peer string }
	var knocks []knock
	if isIPv4(addr) {
		knocks = append(knocks, knock{"icmp", addr})
	}
	if p := planPort(d, "udp"); p != "" {
		knocks = append(knocks, knock{"udp", JoinHP(addr, p)})
	}
	if len(knocks) == 0 {
		if p := planPort(d, "tcp"); p != "" {
			knocks = append(knocks, knock{"tcp", JoinHP(addr, p)})
		}
	}
	for _, k := range knocks {
		mp := envFreeMetricsPort()
		dmap, ok := atFreePort(mp+1, map[int]bool{mp: true})
		if !ok {
			return
		}
		args := []string{"-mode", "client", "-carrier", k.car, "-peer", k.peer, "-key-file", atKeyFile,
			"-metrics", fmt.Sprintf("127.0.0.1:%d", mp), "-map", fmt.Sprintf("%d:1@127.0.0.1", dmap)}
		if k.car == "icmp" && tok.Icmp != "" {
			args = append(args, "-icmp-type", tok.Icmp)
		}
		p, err := envSpawnClient(args, "")
		if err != nil || p == nil {
			continue
		}
		alive := atWaitAlive(mp, 2)
		p.Kill()
		if alive {
			// give Kharej's autowatch a moment to read /stats and start NAME-r.yml
			timeSleep(1500)
			return
		}
	}
}

// atWaitForConnect: connect-only probe timeout for pairing (faster than full screening on direct legs).
func atWaitForConnect(v variant) int {
	if v.Kind == "r" {
		return 36
	}
	return 5
}

// autoConnectVariants builds the connect-first probe order for the hidden pairing link (4.5.6):
// direct ICMP first, then other direct carriers, then reverse carriers, then anti-censor quick fallback.
func autoConnectVariants(tok Token) {
	savedPreset := atPreset
	atPreset = "normal"
	autoVariants(tok)
	atPreset = savedPreset
	// drop udp hop (redundant with plain udp for a single handshake check)
	kept := av[:0]
	for _, v := range av {
		if avHop(v) != "" {
			continue
		}
		kept = append(kept, v)
	}
	av = kept
	// append anti-censor quick at the very end as fallback after direct and reverse
	d, _ := planSplitShaped(planPart(tok.Auto, "d"), planPart(tok.Auto, "r"))
	autoVariantsFast(d)
	ar = make([]result, len(av))
}

// autoConnectFirst tries carriers in priority order (ICMP -> direct -> reverse -> anti-censor quick)
// with zero speed tests and returns immediately on the very first carrier that connects (4.5.6).
func autoConnectFirst(tok Token) (atChoice, error) {
	var c atChoice
	atResetRunState()
	defer func() { atStop = false }()
	done := func() {}
	if kd, err := atPrep(tok.Key); err == nil {
		atKeyFile, atTok = kd.dir+"/key", tok
		done = func() { atKeyFile = ""; kd.cleanup() }
	}
	defer done()
	autoConnectVariants(tok)
	if len(av) == 0 {
		return c, fmt.Errorf("no carriers in pairing token")
	}
	atKeys = IsTTY && (atKeysTTY || !NonInteractive)
	if atKeys {
		drainKeys()
	}
	defer func() {
		if atKeys {
			drainKeys()
		}
		atKeys = false
	}()
	kickedRev := false
	for i := 0; i < len(av); i++ {
		if atStop {
			break
		}
		if av[i].Kind == "r" && !kickedRev {
			kickedRev = true
			atKickReverse(tok, false)
		}
		if h := atCtlPoll(av[i].Label); h != 0 {
			if h == atCtlStop {
				atStop = true
				break
			}
			continue
		}
		fmt.Fprintf(Stdout, "  %sTrying %s ...%s\n", GRY, av[i].Label, RST)
		atProbeConnect(i, atWaitForConnect(av[i]))
		if h := atCtlHit.Swap(0); h != 0 {
			if h == atCtlStop {
				atStop = true
				break
			}
			continue
		}
		if ar[i].OK {
			ch, err := atToT([]int{i})
			if err != nil {
				return c, err
			}
			Ok("Connected via " + ch.Label)
			return ch, nil
		}
	}
	return c, fmt.Errorf("no carrier connected")
}

// atWaitFor: seconds a probe waits for its link. A reverse leg waits for Kharej's companion to dial in;
// 4.6.3+ servers cap reverse dial backoff at 10 s, and 36 s also covers older servers' 30 s backoff + handshake.
func atWaitFor(v variant) int {
	if v.Kind == "r" {
		return 36
	}
	return 8
}

// procExited is optionally implemented by clientProc (execProc) so probes that crash on startup fail fast
// instead of polling a dead process for the full wait window (4.6.5).
type procExited interface{ Exited() bool }

// at_wait — wait for the link on the probe's metrics port.
func atWaitAlive(mp, secs int) bool {
	ok, _ := atWaitAliveProc(mp, secs, nil)
	return ok
}

func atWaitAliveProc(mp, secs int, proc clientProc) (alive, exited bool) {
	pe, _ := proc.(procExited)
	for t := 0; t < secs*2; t++ {
		if strings.Contains(p1FetchStats("127.0.0.1:"+strconv.Itoa(mp)), `"alive":true`) {
			return true, false
		}
		if pe != nil && pe.Exited() {
			return false, true
		}
		timeSleep(500)
	}
	return false, pe != nil && pe.Exited()
}

// probeExitReason returns the last concise error line from a crashed probe's stderr/stdout log.
func probeExitReason(logPath string) string {
	if logPath == "" {
		return ""
	}
	b, err := os.ReadFile(logPath)
	if err != nil || len(b) == 0 {
		return ""
	}
	lines := strings.Split(string(b), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(lines[i])
		if l == "" {
			continue
		}
		// Strip standard Go log timestamp "2006/01/02 15:04:05 " if present.
		if len(l) > 20 && l[4] == '/' && l[7] == '/' && l[10] == ' ' && l[13] == ':' && l[16] == ':' && l[19] == ' ' {
			l = strings.TrimSpace(l[20:])
		}
		if len(l) > 120 {
			l = l[:117] + "..."
		}
		return l
	}
	return ""
}

// isFakeSNIHostErr reports whether a probe failure is a host-wide fake-SNI capability/OS error that will fail
// identically for every fake-sni row in the same test run.
func isFakeSNIHostErr(why string) bool {
	l := strings.ToLower(why)
	return strings.Contains(l, "cap_net_raw") || strings.Contains(l, "operation not permitted") ||
		strings.Contains(l, "needs linux") || strings.Contains(l, "desync needs an ip")
}

var timeSleep = func(ms int) {}

// atKeyFile and atTok: the key file and token the auto-test probes dial with.
var (
	atKeyFile string
	atTok     Token
)

// p1Speedtest: one direction of a probe client's built-in speed test; the live
// form is speedtestLive (sysd.go wiring), the var default keeps tests inert.
var p1Speedtest = func(mp int, dir string) (ok bool, mbps float64) { return false, 0 }

// at_measure — speed test on a running client (down then up).
func atMeasure(i, mp int) {
	ar[i] = result{}
	if ok, mb := p1Speedtest(mp, "down"); ok {
		ar[i].Down = mb
		if ok, mb := p1Speedtest(mp, "up"); ok {
			ar[i].Up = mb
			ar[i].RTT = statsRTTOf(mp)
			ar[i].OK = true
		}
	}
	if !ar[i].OK {
		ar[i].Why = "speed test failed/stalled"
	}
	if atAct != "" {
		ar[i].OK = false
		ar[i].Why = "skipped"
	}
}

func statsRTTOf(mp int) float64 {
	s := p1FetchStats("127.0.0.1:" + strconv.Itoa(mp))
	if v := Jget(s, "rtt_ms"); v != "" { // s is the raw JSON body; a "{" prefix broke the decode (RTT was always 0)
		f, _ := strconv.ParseFloat(v, 64)
		return f
	}
	return 0
}

// at_failed — indices of variants that failed the test; ok=false when none did.
func atFailed() ([]int, bool) {
	var f []int
	for i := range av {
		if !ar[i].OK {
			f = append(f, i)
		}
	}
	return f, len(f) > 0
}

// at_none — nothing worked.
func atNone() {
	if atStop { // ended from the panel before a probe finished: nothing is wrong with Kharej
		Warn("The test was ended before any carrier finished; nothing changed.")
		return
	}
	if len(av) == 0 {
		Err(fmt.Sprintf("No testable carriers for preset '%s' in the exit server's plan.", atPreset))
		Hint(" · Reopen carriers on the exit server (tunnel menu -> a -> Reopen), or run the Normal test.")
		return
	}
	Err(fmt.Sprintf("No carrier reached %s", orNone(atAddr)))
	if atTunnel != "" {
		if s, err := statsOf(atTunnel); err == nil && get(s, "alive") == "true" {
			// the live tunnel works, so the route and the key are fine: Kharej's test listeners are not where
			// Iran's saved plan says (a token rebuilt on Kharej moves them) — the field case of 2026-11-15/22
			Warn("Your running tunnel works, but none of the exit server's test carriers answered on the ports this server saved.")
			Hint(" · the exit server's test ports most likely changed. On the exit server: " + P.Self + ", open the tunnel, t (token); paste it here with t, then test again")
		}
	}
	// nothing direct linked, so Kharej may never have learned this server's IP for its reverse companion
	Hint(" · Reverse didn't start? On the exit server run:  " + P.Self + " auto-ip <kharej tunnel name> " + orStr(envPublicIP(), "<this server's IP>"))
	Hint(" · Check that the exit tunnel runs, that the token is current, and the exit server's cloud firewall")
}

// at_preset_ask — normal | fast | anti | reverse | CDN domain. Non-interactive path takes NI_TEST.
// Time estimates per preset: one table, see atEst* above.
// tok is the token under test: the box reads its address and plan, and [d] writes the domain back into it. Before
// 4.1.2 the box ran before autoTest loaded the token, so it showed no address, refused [x] on every token, and
// lost a domain typed under [d].
func atPresetAsk(nonInteractive bool, niTest string, tok *Token) (string, error) {
	avTok, atAddr = *tok, hostOf(tok.Peer)
	defer func() { tok.SNI = avTok.SNI }()
	if nonInteractive {
		if niTest != "" {
			return niTest, nil
		}
		return "normal", nil
	}
	if p := atPresetSticky; p != "" { // the pairing test just ran with this preset: the first tunnel does not ask again
		atPresetSticky = "" // one test only: a retry or a later tunnel asks again
		Hint("Carrier test: " + atPresetLabel(p) + ", as for the pairing")
		return p, nil
	}
	// Interactive box: [a] All / [Enter] Normal / [o] Direct only / [r] Reverse only / [f] Anti-censor quick /
	// [c] Choose carriers / [d] domain / [q] Cancel. The panel shows the same list (owner, 2026-12-24).
	domLbl := avTok.SNI
	if domLbl == "" {
		domLbl = "none (optional)"
	}
	hasExt := autoPlanExtNames(planPart(avTok.Auto, "d")) != ""
	for t := 0; t < 6; t++ {
		Hint("Which connection types to test against exit server " + atAddr)
		row := func(k, label, desc, est string) string {
			return keyLabel(k) + strings.Repeat(" ", 7-len(k)) + fmt.Sprintf("%-20s", label) + GRY + fmt.Sprintf("%-28s", desc) + est + RST
		}
		var rows []string
		if hasExt { // without raw and shaped carriers in the token, All is the same test as Normal
			rows = append(rows, row("a", "All", "everything but anti-censor", atEstAll))
		}
		rows = append(rows,
			row("Enter", "Normal", "direct, CDN & reverse", atEstNormal),
			row("o", "Direct only", "this server dials out", atEstDirect),
			row("r", "Reverse only", "the exit server dials here", atEstReverse),
			row("f", "Anti-censor quick", "rst/synrst on tcp/tls/wss", atEstFast),
			row("c", "Choose carriers", "pick your own from a list", ""),
			row("d", "Cloudflare domain", domLbl, ""),
			row("q", "Cancel", "", ""))
		Box(Stdout, "Carrier test", rows...)
		fmt.Fprintf(Stdout, "  %s?%s Choice %s[Enter]%s %s›%s ", CYN, RST, GRY, RST, GRY, RST) // bash's prompt: a bare cursor read as a hang
		k, _, _ := KeyRead(0)
		fmt.Fprintln(Stdout)
		switch k {
		case "enter":
			return "normal", nil
		case "f", "F":
			return "fast", nil
		case "o", "O":
			return "direct", nil
		case "c", "C":
			if atAskCarriers() {
				return "custom", nil
			}
		case "a", "A":
			if hasExt {
				return "all", nil
			}
		case "r", "R":
			return "reverse", nil
		case "d", "D":
			Hint("Domain proxied to the exit server via Cloudflare (orange cloud, SSL Full).")
			avTok.SNI = Ask("Cloudflare domain", avTok.SNI)
			domLbl = avTok.SNI
			if domLbl == "" {
				domLbl = "none (optional)"
			}
		case "q", "Q", "esc":
			return "", fmt.Errorf("cancelled")
		}
	}
	return "", fmt.Errorf("cancelled")
}

// atReuseFrom: tunnel/link name whose just-finished .atres rows autoIranFront should rank and pick from instead
// of testing the route a second time (4.5.5: pairing token in New tunnel).
var atReuseFrom string

// atSkipPickEmit suppresses ATPICK= during an internal pairing-link build so only the real tunnel's pick (single
// or bonded) reaches the panel's job board (4.5.5).
var atSkipPickEmit bool

var errNoCarrier = fmt.Errorf("no carrier worked")

// auto_iran_front — token: test everything, ranked table, choose.
func autoIranFront(tok Token) (atChoice, error) {
	var c atChoice
	if tok.Auto == "" {
		return c, fmt.Errorf("This auto token has no test plan. Make a new token on the exit server (wattun 2.1.0 or newer).")
	}
	atResetRunState()
	defer func() { atStop = false }()
	atPendingRev = nil
	if NI.Test == "connect" {
		return autoConnectFirst(tok)
	}
	if NI.Use != "" {
		return atUseTested(tok, NI.Use)
	}
	if from := atReuseFrom; from != "" {
		atReuseFrom = ""
		ch, err := atPickFromSaved(tok, from, NonInteractive, NI.Pick)
		if err == nil || err.Error() == "Cancelled." {
			return ch, err
		}
	}
	preset, err := atPresetAsk(NonInteractive, NI.Test, &tok)
	if err != nil {
		return c, fmt.Errorf("Cancelled.")
	}
	atPreset = preset
	atQuiet = false
	atMB = 8
	atSkip = ""
	defer autoTest(tok)()
	rank := autoRefine(atRank(av, ar, ""))
	if len(rank) == 0 {
		atNone()
		return c, errNoCarrier
	}
	atTable(Stdout, av, ar, rank, atMB, atSecs)
	sel, err := atChoose(rank, NonInteractive, NI.Pick)
	if err != nil {
		return c, fmt.Errorf("Cancelled.")
	}
	atFallback = atChoice{}
	if len(sel) > 1 { // a bond that still fails to start falls back to the fastest single row, not a deleted tunnel
		atFallback, _ = atToT([]int{rank[0]})
	}
	ch, err := atToT(sel)
	if err != nil {
		return c, err
	}
	Ok("Selected: " + ch.Label)
	if machineOut() && !atSkipPickEmit {
		for _, l := range atPicks {
			fmt.Fprintf(Stdout, "ATPICK=%s\n", l)
		}
	}
	tune, _, _ := atTune(sel)
	atTuneExtra(&ch, tune)
	return ch, nil
}

// autoSavedRows reads NAME.atres and deduplicates rows by label so refined rows overwrite earlier screening rows.
func autoSavedRows(name string) (int64, string, map[string]result, []string) {
	at, preset, rows := AutoResults(name)
	if len(rows) == 0 {
		return at, preset, nil, nil
	}
	byLabel := map[string]result{}
	for _, row := range rows {
		f := strings.Split(row, "|")
		if len(f) < 3 {
			continue
		}
		switch f[0] {
		case "ok":
			if len(f) < 5 {
				continue
			}
			down, _ := strconv.ParseFloat(f[2], 64)
			up, _ := strconv.ParseFloat(f[3], 64)
			rtt, _ := strconv.ParseFloat(f[4], 64)
			byLabel[f[1]] = result{OK: true, Down: down, Up: up, RTT: rtt}
		case "fail":
			byLabel[f[1]] = result{Why: strings.Join(f[2:], "|")}
		}
	}
	return at, preset, byLabel, rows
}

// atPickFromSaved maps the saved ATROW lines of FROM (the pairing link just tested) onto the new tunnel's TOK
// variants, ranks them, and lets atChoose pick — interactive table for a terminal, or best / bond unattended
// (4.5.5). Later rows for the same label (autoRefine re-measures) overwrite earlier screening rows.
func atPickFromSaved(tok Token, from string, nonInteractive bool, niPick string) (atChoice, error) {
	var c atChoice
	_, savedPreset, byLabel, rows := autoSavedRows(from)
	if len(rows) == 0 {
		return c, fmt.Errorf("no saved test results for %s", from)
	}
	if atPreset = orStr(savedPreset, "normal"); atPreset == "custom" || !atTestOK(atPreset) {
		atPreset = "all" // the ticked rows are not saved; every row it can have is among these. Same for a test that is gone
	}
	autoVariants(tok)
	ar = make([]result, len(av))
	for i := range av {
		if r, ok := byLabel[av[i].Label]; ok {
			ar[i] = r
		}
	}
	rank := atRank(av, ar, "")
	if len(rank) == 0 {
		return c, fmt.Errorf("no matching carrier in saved results for %s", from)
	}
	atDone = append([]string(nil), rows...)
	if !nonInteractive {
		atTable(Stdout, av, ar, rank, 8, 0)
	}
	sel, err := atChoose(rank, nonInteractive, niPick)
	if err != nil {
		return c, fmt.Errorf("Cancelled.")
	}
	atFallback = atChoice{}
	if len(sel) > 1 {
		atFallback, _ = atToT([]int{rank[0]})
	}
	ch, err := atToT(sel)
	if err != nil {
		return c, err
	}
	Ok("Selected: " + ch.Label)
	if machineOut() {
		for _, l := range atPicks {
			fmt.Fprintf(Stdout, "ATPICK=%s\n", l)
		}
	}
	return ch, nil
}

// atPendingRev: reverse rows picked next to direct ones (--use, 4.5.1), added as -rev legs once the new tunnel's
// link is up (bondAddReverse needs the running tunnel and its pairing).
var atPendingRev []string

// atUseTested builds the choice from rows an earlier test measured (the pairing test of this exit server, 4.5.1)
// instead of testing again: the panel's "Make a tunnel" after Add exit server. The labels name carriers, and the new
// tunnel's auto plan has the same carriers, so they map onto its variants. The pairing link's rows are kept as this
// tunnel's test results.
func atUseTested(tok Token, labels string) (atChoice, error) {
	var c atChoice
	want := strings.Split(labels, ",")
	found, ok := atFindTested(tok, want)
	if !ok {
		return c, fmt.Errorf("'%s' is not a carrier of this exit server's plan; test instead", labels)
	}
	var dir, rev []int
	for _, i := range found {
		if av[i].Kind == "r" {
			rev = append(rev, i)
		} else {
			dir = append(dir, i)
		}
	}
	sel := dir
	if len(dir) == 0 {
		sel = rev
	} else {
		for _, i := range rev {
			if !slices.Contains(revLegBases, av[i].Car) {
				return c, fmt.Errorf("%s cannot share a bond with direct carriers: a reverse leg next to direct ones can be %s", av[i].Label, strings.Join(revLegBases, ", "))
			}
			atPendingRev = append(atPendingRev, av[i].Car)
		}
	}
	if len(sel) > 1 {
		atFallback, _ = atToT(sel[:1])
	}
	ch, err := atToT(sel)
	if err != nil {
		return c, err
	}
	atPicks = append(atPicks[:0], want...)
	if host, _ := SplitHP(strings.SplitN(tok.Peer, ",", 2)[0]); host != "" {
		if l := linkTo(mainHost(host)); l != "" {
			_, _, atDone = AutoResults(l)
		}
	}
	Ok("Using the tested " + strings.Join(want, " + ") + " (no new test)")
	return ch, nil
}

// auto_refine — re-measure the top 3 with 16 streams and a sustained run, re-rank.
func autoRefine(rank []int) []int {
	if len(rank) == 0 || atStop { // the panel ended the test: rank what the screening measured, no re-measure
		return rank
	}
	top := rank
	if len(top) > 3 {
		top = top[:3]
	}
	if machineOut() { // the panel's card switches to the re-measure stage and lights these rows (4.0.8)
		labs := make([]string, len(top))
		for k, i := range top {
			labs[k] = av[i].Label
		}
		fmt.Fprintf(Stdout, "ATREFINE=%s\n", strings.Join(labs, "|"))
	}
	saved, savedStreams := atMB, atStreams
	atStreams = 16
	kickedRev := false
	for _, i := range top {
		if av[i].Kind == "r" && !kickedRev {
			kickedRev = true
			atKickReverse(atTok, false)
		}
		rate := maxF(ar[i].Down, ar[i].Up)
		mb := atProbeMB(rate, 1.5, atFinalMBMax)
		if mb < atFinalMBMin {
			mb = atFinalMBMin
		}
		atMB = mb
		was := ar[i]
		atNowEmit(i)
		atProbe(i, atWaitFor(av[i]))
		if h := atCtlHit.Swap(0); h != 0 { // skipped or stopped from the panel: keep the screening result
			ar[i] = was
			atEmit(i)
			if h == atCtlStop {
				atStop = true
				break
			}
			continue
		}
		atEmit(i)
	}
	atMB, atStreams = saved, savedStreams
	return atRank(av, ar, "")
}

// at_choose — pick from the table. Non-interactive: --pick best|bond|rbond|N|N,N.
// atBondBest is the bond an auto pick makes (4.5.1; the panel's "Bond the best N" uses the same rule): the side of the
// fastest joinable row (direct and CDN, or reverse), the rows of that side within half of its speed, each carrier
// once, at most three. nil when fewer than two qualify. Before 4.5.1 "bond" took every direct row however slow, even
// one the engine refuses in a bond (spray), and preferred the direct side over a faster reverse one.
func atBondBest(rank []int) []int {
	side := func(i int) bool { return av[i].Kind == "r" }
	var out []int
	lead := -1
	cars := map[string]bool{}
	for _, i := range rank {
		if !CanBond(av[i].Car) || avAnti(av[i]) || !ar[i].OK {
			continue
		}
		if lead < 0 {
			lead = i
		}
		if side(i) != side(lead) || cars[av[i].Car] || ar[i].Down < ar[lead].Down*0.5 {
			continue
		}
		cars[av[i].Car] = true
		if out = append(out, i); len(out) == 3 {
			break
		}
	}
	if len(out) < 2 {
		return nil
	}
	return out
}

// atLabels: the row labels of sel, joined with " + ".
func atLabels(sel []int) string {
	l := make([]string, len(sel))
	for k, i := range sel {
		l[k] = av[i].Label
	}
	return strings.Join(l, " + ")
}

func atChoose(rank []int, nonInteractive bool, niPick string) ([]int, error) {
	best := rank[0]
	var bond, rbond []int
	for _, i := range rank {
		if !CanBond(av[i].Car) {
			continue
		}
		if av[i].Kind == "d" && !avAnti(av[i]) {
			bond = append(bond, i)
		} else if av[i].Kind == "r" {
			rbond = append(rbond, i)
		}
	}
	if nonInteractive {
		pick := niPick
		if pick == "" {
			pick = "best"
		}
		switch {
		case pick == "best":
			return []int{best}, nil
		case pick == "bond":
			if b := atBondBest(rank); b != nil {
				return b, nil
			}
			return []int{best}, nil
		case pick == "rbond":
			if len(rbond) >= 2 {
				return rbond, nil
			}
			return []int{best}, nil
		case strings.ContainsAny(pick, ",+"):
			return atRows(rank, pick)
		default:
			n, err := strconv.Atoi(pick)
			if err != nil || n < 1 || n > len(rank) {
				return nil, fmt.Errorf("--pick must be best, bond, a row number of the table, or several joined with commas or + (1,3)")
			}
			return []int{rank[n-1]}, nil
		}
	}
	jd, jr := atJoinableSummary(rank)
	canJoin := len(jd) >= 2 || len(jr) >= 2
	fmt.Fprintln(Stdout)
	fmt.Fprintf(Stdout, "  %s  Use #1 %s(%s · %.1f / %.1f MB/s)%s\n", keyLabel("Enter"), GRY, av[best].Label, ar[best].Down, ar[best].Up, RST)
	bb := atBondBest(rank)
	if bb != nil {
		fmt.Fprintf(Stdout, "  %s      Bond the best %d %s(%s: failover + aggregate)%s\n", keyLabel("b"), len(bb), GRY, atLabels(bb), RST)
	}
	var opts []string
	if len(rank) > 1 {
		opts = append(opts, fmt.Sprintf("1-%d", len(rank)), "pick row")
		if canJoin {
			opts = append(opts, "c", "custom join")
		}
	}
	if _, any := atFailed(); any {
		opts = append(opts, "f", "force failed")
	}
	menuLine(Stdout, append(opts, "q", "cancel")...)
	for {
		k, _, ok := KeyRead(0)
		if !ok { // EOF: the loop would spin on "" forever
			return nil, fmt.Errorf("cancelled")
		}
		switch k {
		case "enter":
			return []int{best}, nil
		case "b", "B":
			if bb != nil {
				return bb, nil
			}
			Warn("Bonding needs two or more working carriers on one side (direct or reverse) within half of the fastest one's speed.")
		case "c", "C": // custom join (bash at_custom): rows of one kind, each carrier once
			if !canJoin {
				Warn("Joining needs at least two compatible direct rows or two reverse rows.")
				continue
			}
			var hs []string
			if len(jd) >= 2 {
				hs = append(hs, "Direct: "+intsJoin(jd))
			}
			if len(jr) >= 2 {
				hs = append(hs, "Reverse: "+intsJoin(jr))
			}
			Hint(strings.Join(hs, "  ·  ") + " (cannot mix)")
			v := Ask("Join rows (e.g. 1+3, Enter = cancel)", "")
			if v == "" {
				continue
			}
			sel, err := atRows(rank, v)
			if err != nil {
				Warn(err.Error())
				continue
			}
			return sel, nil
		case "f", "F":
			f, any := atFailed()
			if !any {
				Warn("Every type passed.")
				continue
			}
			Warn("Failed variants (may not connect until route opens):")
			for j, i := range f {
				Hint(fmt.Sprintf("    %d %-24s %s", j+1, atLbl(av[i].Label, 24), ar[i].Why))
			}
			v := Ask("Number (Enter = cancel)", "")
			n, err := strconv.Atoi(v)
			if v == "" || err != nil || n < 1 || n > len(f) {
				Warn("No number " + v + ".")
				continue
			}
			return []int{f[n-1]}, nil
		case "1", "2", "3", "4", "5", "6", "7", "8", "9":
			if len(rank) > 9 { // two-digit rows: finish the number on a line
				k = Ask("Row", k)
			}
			n, _ := strconv.Atoi(k)
			if n >= 1 && n <= len(rank) {
				return []int{rank[n-1]}, nil
			}
			Warn("No row " + k + ".")
		case "q", "Q", "esc":
			return nil, fmt.Errorf("cancelled")
		default:
			Warn("Press Enter, b, c, f, a row number or q.")
		}
	}
}

func intsJoin(v []int) string {
	s := make([]string, len(v))
	for i, x := range v {
		s[i] = strconv.Itoa(x)
	}
	return strings.Join(s, " ")
}

// at_skip_reverse_keys — space-padded AT_SKIP of active reverse leg keys.
func atSkipReverseKeys(name string) string {
	if !IsReverse(name) {
		return ""
	}
	out := " "
	for _, c := range strings.Split(Cfg(name, "carrier"), "+") {
		if c != "" {
			out += c + "/r "
		}
	}
	return out
}

// auto_apply — write the chosen variant into NAME.yml, restart, wait for the link.
func autoApply(name string, ch atChoice, tuneKeys []string) error {
	for _, c := range strings.Split(ch.Carrier, "+") {
		if !carrierOkHere(c) {
			return fmt.Errorf("Carrier '%s' needs wattun %s on this server; not writing it into '%s'.", c, carrierMinVer(c), name)
		}
	}
	f := filepath.Join(P.Conf, name+".yml")
	bak := f + ".bak"
	if b, err := os.ReadFile(f); err != nil {
		return fmt.Errorf("Could not back up %s; not applying.", f)
	} else if err := os.WriteFile(bak, b, 0o600); err != nil {
		return fmt.Errorf("Could not back up %s; not applying.", f)
	}
	// strip the variant keys, then write the new ones
	drop := map[string]bool{"carrier": true, "peer": true, "path": true, "sni": true,
		"host": true, "reverse": true, "listen": true, "fp": true, "ech": true,
		"ech-cache": true, "tls-frag": true, "udp-hop": true}
	// tuned for the old type; the engine exits when sessions > 1 meets a carrier or direction without them (PR 13)
	if Cfg(name, "carrier") != ch.Carrier || IsReverse(name) != (ch.Rev == "1") {
		drop["sessions"], drop["conns"] = true, true
	}
	var out []string
	for _, l := range strings.Split(mustRead(f), "\n") {
		k := yamlKey(l)
		if drop[k] || strings.HasPrefix(k, "peer-") || strings.HasPrefix(k, "listen-") {
			continue
		}
		out = append(out, l)
	}
	_ = writeFile0600(f, strings.Join(out, "\n")+"\n")
	_ = SetValue(name, "carrier", ch.Carrier)
	// A working fake-SNI/pool-rotate combination survives a type switch only while the new carrier set has a pool
	// leg, this side is the dialer, and the chosen variant did not specify its own anti-censor config (4.6.5).
	keepPoolAC := IsPoolList(ch.Carrier) && ((ch.Rev == "1" && Role(name) == "Kharej") || (ch.Rev != "1" && Role(name) == "Iran"))
	chSetsAC := strings.Contains(ch.Extra, "fake-sni:") || strings.Contains(ch.Extra, "tls-frag:") ||
		strings.Contains(ch.Extra, "fp:") || strings.Contains(ch.Extra, "ech:")
	if !keepPoolAC || chSetsAC {
		var o2 []string
		for _, l := range strings.Split(mustRead(f), "\n") {
			k := yamlKey(l)
			if k == "fake-sni" || k == "fake-mode" || k == "fake-ttl" ||
				(!keepPoolAC && (k == "pool-rotate" || k == "pool-rotate-bytes")) {
				continue
			}
			o2 = append(o2, l)
		}
		_ = writeFile0600(f, strings.Join(o2, "\n"))
	}
	_ = SetValue(name, "peer", ch.Peer)
	if ch.Path != "" {
		_ = SetValue(name, "path", ch.Path)
	}
	if ch.SNI != "" {
		_ = SetValue(name, "sni", ch.SNI)
		_ = SetValue(name, "host", ch.SNI)
	}
	if ch.Rev == "1" {
		_ = SetValue(name, "reverse", "true")
		if !strings.Contains(ch.Carrier, "+") && isRpool(ch.Carrier) {
			if rport := portOf(ch.Peer); rport != "" {
				_ = SetValue(name, "listen", "\":"+rport+"\"")
			}
		}
		atKickReverse(atTok, false)
	}
	// Clear previously tuned keys BEFORE applying ch.Extra so atTune's newly chosen values are kept (4.6.5).
	for _, k := range tuneKeys {
		_ = UnsetValue(name, k)
	}
	for _, l := range strings.Split(ch.Extra, "\n") {
		if l == "" {
			continue
		}
		k, v, _ := strings.Cut(l, ": ")
		_ = SetValue(name, k, v)
	}
	if isDynamicECH(Cfg(name, "ech")) && binVerOK("2.2.3") {
		cp := filepath.Join(P.Conf, name+".ech")
		_ = SetValue(name, "ech-cache", cp)
		cdnSeedECHCache(cp, orStr(ch.SNI, Cfg(name, "sni")), csLast.ECH)
	}
	_ = Restart(Unit(name))
	// AT_QUIET=1 applies without waiting unless AT_VERIFY=1 (auto_retest verifies and rolls back).
	if atQuiet && !atVerify {
		os.Remove(bak)
		atSaveUse(name)
		return nil
	}
	// wait like the bash wait_link: a restarted unit needs seconds, a reverse one longer
	if waitLink(name, 25) {
		Ok(fmt.Sprintf("CONNECTED — %s", ch.Label))
		os.Remove(bak)
		atSaveUse(name)
		ip6Tidy(name)
		return nil
	}
	Warn("Not connected yet; restoring the previous config.")
	if b, err := os.ReadFile(bak); err == nil {
		_ = os.WriteFile(f, b, 0o600)
		os.Remove(bak)
		_ = Restart(Unit(name))
		if atVerify {
			return fmt.Errorf("link check failed")
		}
		return nil
	}
	return fmt.Errorf("Could not restore %s; the backup is kept at %s", f, bak)
}

// at_tune — try the settings that actually moved speed in the field, one setting at a
// time, each value against the best so far. A value is kept only when it beats that by
// 10 % (one run is noisy). Probes are fixed at AT_TUNE_PROBE_MB each way (D8).
func atTune(sel []int) (tune string, keys []string, mb int) {
	tune, keys, mb = "", nil, 0
	if len(sel) == 0 {
		return
	}
	var kind string
	target := sel[0]
	if len(sel) == 1 {
		if av[target].Kind == "r" {
			kind = "reverse"
		} else {
			kind = av[target].Car
		}
	} else if av[sel[0]].Kind == "r" {
		kind = "reverse"
	} else {
		kind = "bond"
	}
	knobs := atTuneKnobs(kind, av[target].Car)
	if knobs == "" {
		return
	}
	// AT_SKIP only skips the live variant during screening; tuning must measure that very
	// variant as its baseline.
	savedSkip, savedMB := atSkip, atMB
	atSkip, atMB = "", atTuneProbeMB
	if av[target].Kind == "r" {
		atKickReverse(atTok, false)
	}
	atProbe(target, atWaitFor(av[target]))
	mb += 2 * atMB
	if !ar[target].OK { // no baseline, no comparison: keep engine auto values
		Warn("Baseline did not come up — keeping engine auto values")
		atSkip, atMB = savedSkip, savedMB
		return
	}
	best := atScore(target)
	var extra []string
	sessions := 1
	if strings.Contains(knobs, "sessions:") {
		sessions = wat.HostProfile().DefaultSessions // what the engine runs until a value is kept
	}
	for _, kv := range strings.Fields(knobs) {
		k := strings.SplitN(kv, ":", 2)[0]
		keys = append(keys, k)
		kept := ""
		for _, v := range strings.Split(strings.SplitN(kv, ":", 2)[1], ",") {
			if k == "conns" && sessions*atoi(v) > wat.MaxAutoConns {
				continue
			}
			// one synthetic probe variant per value, cloned from the target
			avAdd(k+" "+v, av[target].Car, av[target].Kind, av[target].Peer, av[target].Port,
				av[target].SNI, av[target].FP, av[target].ECH, av[target].Frag, av[target].FS, av[target].FM,
				strings.Join(append(append([]string{}, extra...), "-"+k+"="+v), " "))
			i := len(av) - 1
			atProbe(i, atWaitFor(av[i]))
			mb += 2 * atMB
			if ar[i].OK && atScore(i) > best*1.1 {
				best = atScore(i)
				kept = v
			}
		}
		if kept != "" {
			if k == "sessions" {
				sessions = atoi(kept)
			}
			extra = append(extra, "-"+k+"="+kept)
			tune += k + ": " + kept + "\n"
		}
	}
	tune = strings.TrimSuffix(tune, "\n")
	atSkip, atMB = savedSkip, savedMB
	if tune != "" {
		Ok("Tuned: " + strings.ReplaceAll(tune, "\n", ", ") + fmt.Sprintf("  (%d MB)", mb))
	} else {
		Ok(fmt.Sprintf("Engine auto values are fastest  (%d MB)", mb))
	}
	return
}

// at_tune_extra — after atToT the tuned lines go into the config with the rest.
func atTuneExtra(ch *atChoice, tune string) {
	if tune != "" {
		ch.Extra = joinNonEmpty(ch.Extra, "\n", tune)
	}
}

// autoSwitchFromSaved offers the tunnel's saved .atres table before running a fresh carrier test.
func autoSwitchFromSaved(name string, tok Token) (bool, error) {
	at, savedPreset, byLabel, _ := autoSavedRows(name)
	if len(byLabel) == 0 {
		return false, nil
	}
	okN := 0
	for _, r := range byLabel {
		if r.OK {
			okN++
		}
	}
	if okN == 0 {
		return false, nil
	}
	age := "previously"
	if at > 0 {
		d := time.Since(time.Unix(at, 0)).Round(time.Minute)
		if d < time.Minute {
			age = "just now"
		} else {
			age = d.String() + " ago"
		}
	}
	Say(fmt.Sprintf("  Saved carrier test from %s (%d working, preset: %s)", age, okN, atPresetLabel(savedPreset)))
	Say("    1) Open saved results (switch or bond without re-testing)")
	Say("    2) Run a fresh carrier test")
	choice := strings.TrimSpace(strings.ToLower(Ask("Choice", "1")))
	switch choice {
	case "", "1", "s", "saved":
	case "2", "n", "new", "retest":
		return false, nil
	default:
		Warn("Cancelled.")
		return true, nil
	}
	if atPreset = orStr(savedPreset, "normal"); atPreset == "custom" || !atTestOK(atPreset) {
		atPreset = "all"
	}
	autoVariants(tok)
	ar = make([]result, len(av))
	for i := range av {
		if r, ok := byLabel[av[i].Label]; ok {
			ar[i] = r
		}
	}
	rank := atRank(av, ar, "")
	if len(rank) == 0 {
		atResetRunState()
		atTunnel = name
		atSkip = atSkipReverseKeys(name)
		atQuiet = false
		atMB = 8
		Hint("Saved results do not match this tunnel's current plan; running a fresh test instead.")
		return false, nil
	}
	atTable(Stdout, av, ar, rank, 8, 0)
	sel, cerr := atChoose(rank, false, "")
	if cerr != nil {
		Warn("No change.")
		return true, nil
	}
	labels := make([]string, 0, len(sel))
	for _, i := range sel {
		labels = append(labels, av[i].Label)
	}
	if !Confirm(fmt.Sprintf("Switch '%s' to %s? (open connections drop)", name, strings.Join(labels, " + ")), true) {
		Warn("No change.")
		return true, nil
	}
	return true, autoUse(name, strings.Join(labels, ","))
}

// auto_test_cmd — re-run the test for an existing auto Iran tunnel, offer to switch.
func autoTestCmd(name string) error {
	if Role(name) != "Iran" {
		return fmt.Errorf("'%s' is not an entry tunnel: the carrier test runs on the entry side.", name)
	}
	unlock, ok := lockTest(name)
	if !ok {
		return fmt.Errorf("another carrier test of %s is still running: let it finish or end it, then test again", name)
	}
	defer unlock()
	var tok Token
	var ft *fixedTest
	if fileExists(filepath.Join(P.Conf, name+".auto")) {
		t, err := readAutoTok(name)
		if err != nil || t.Auto == "" {
			return fmt.Errorf("%s.auto is not a valid auto token.", filepath.Join(P.Conf, name+".auto"))
		}
		tok = t
	} else { // a tunnel made with one carrier: Kharej opens every carrier for the test (4.1.1)
		f, err := fixedTestOpen(name)
		if err != nil {
			return err
		}
		ft, tok = f, f.tok
		defer ft.close()
	}
	savedTunnel, savedVerify := atTunnel, atVerify
	defer func() {
		atTunnel, atVerify = savedTunnel, savedVerify
		atStop = false
	}()
	atResetRunState()
	atTunnel = name
	atSkip = atSkipReverseKeys(name)
	atQuiet = false
	atMB = 8
	Hint("Current: " + autoCurrentKey(name) + " · live tunnel untouched")
	if !NonInteractive && ft == nil {
		if handled, err := autoSwitchFromSaved(name, tok); handled || err != nil {
			return err
		}
	}
	if machineOut() { // the panel and scripts: which tunnel the result rows belong to
		fmt.Fprintf(Stdout, "TUNNEL=%s\n", name)
	}
	preset, perr := atPresetAsk(NonInteractive, NI.Test, &tok)
	if perr != nil {
		Warn("Cancelled.")
		return nil
	}
	atPreset = preset
	defer autoTest(tok)()
	if ft == nil { // a fixed tunnel's live carrier is not a row of the test tunnel's plan
		atProbeLiveTunnel(name, 8)
	}
	rank := autoRefine(atRank(av, ar, ""))
	atSaveResults(name)
	if len(rank) == 0 {
		atNone()
		if atStop {
			return nil
		}
		return fmt.Errorf("no carrier worked")
	}
	atTable(Stdout, av, ar, rank, atMB, atSecs)
	if atStop && NonInteractive && ft == nil { // ended from the panel: the user picks from the partial table there, nothing switches here
		// (a fixed tunnel goes on to the pick: its test tunnel on Kharej is removed when this run ends)
		Hint("Test ended early: " + name + " keeps its carrier; pick one from the table.")
		return nil
	}
	sel, cerr := atChoose(rank, NonInteractive, NI.Pick)
	if cerr != nil {
		Warn("No change.")
		return nil
	}
	if machineOut() {
		for _, i := range sel {
			fmt.Fprintf(Stdout, "ATPICK=%s\n", av[i].Label)
		}
	}
	ch, terr := atToT(sel)
	if terr != nil {
		return terr
	}
	if !Confirm(fmt.Sprintf("Switch '%s' to %s? (open connections drop)", name, ch.Label), true) {
		Warn("No change.")
		return nil
	}
	tune, tuneKeys, _ := atTune(sel)
	atTuneExtra(&ch, tune)
	if ft != nil {
		return ft.adopt(ch, tuneKeys)
	}
	return autoApply(name, ch, tuneKeys)
}

// autoUse applies tested variants by their result labels ("tcp :443", or several joined with "," for a bond)
// without testing again: the variants come from the tunnel's auto plan, so the panel can switch to a row of a
// finished test. No tuning pass; the engine's auto values apply.
func autoUse(name, labels string) error {
	if Role(name) != "Iran" || !fileExists(filepath.Join(P.Conf, name+".auto")) {
		return fmt.Errorf("'%s' is not an auto entry tunnel.", name)
	}
	tok, err := readAutoTok(name)
	if err != nil || tok.Auto == "" {
		return fmt.Errorf("%s.auto is not a valid auto token.", filepath.Join(P.Conf, name+".auto"))
	}
	want := strings.Split(labels, ",")
	atTunnel = name
	sel, ok := atFindTested(tok, want)
	if !ok {
		return fmt.Errorf("'%s' is not a variant of this tunnel's auto plan.", labels)
	}
	var dir, rev []int
	for _, i := range sel {
		if av[i].Kind == "r" {
			rev = append(rev, i)
		} else {
			dir = append(dir, i)
		}
	}
	if len(dir) > 0 && len(rev) > 0 {
		return autoUseMixed(name, dir, rev)
	}
	ch, terr := atToT(sel)
	if terr != nil {
		return terr
	}
	Ok("Switching " + name + " to " + ch.Label)
	return autoApply(name, ch, nil)
}

// autoUseMixed bonds direct rows DIR with reverse rows REV (4.5.1): the direct rows become the tunnel's bond as
// usual, then each reverse row joins it as a -rev leg (bondAddReverse: the exit server dials this server through
// the pairing). The engine's -rev legs exist for the pool carriers only, and the exit server must be paired.
func autoUseMixed(name string, dir, rev []int) error {
	for _, i := range rev {
		if !slices.Contains(revLegBases, av[i].Car) {
			return fmt.Errorf("%s cannot share a bond with direct carriers: a reverse leg next to direct ones can be %s", av[i].Label, strings.Join(revLegBases, ", "))
		}
	}
	if !IsPaired(name) {
		return fmt.Errorf("%s is not paired with its exit server, and a reverse leg next to direct ones changes both servers; pair it first, or bond one side only", name)
	}
	labels := make([]string, 0, len(dir)+len(rev))
	for _, i := range append(append([]int{}, dir...), rev...) {
		labels = append(labels, av[i].Label)
	}
	ch, err := atToT(dir)
	if err != nil {
		return err
	}
	Ok("Switching " + name + " to " + ch.Label + ", then adding the reverse legs")
	if err := autoApply(name, ch, nil); err != nil {
		return err
	}
	var failed []string
	for _, i := range rev {
		if err := bondAddReverse(name, av[i].Car, func(s string) { Say("  " + s) }); err != nil {
			Warn(av[i].Label + ": " + err.Error())
			failed = append(failed, av[i].Label)
			labels = slices.DeleteFunc(labels, func(l string) bool { return l == av[i].Label })
		}
	}
	atPicks = labels
	atSaveUse(name)
	if len(failed) > 0 {
		return fmt.Errorf("%s runs on %s; these reverse legs did not come up and were left out: %s", name, Cfg(name, "carrier"), strings.Join(failed, ", "))
	}
	Ok(name + " runs on " + Cfg(name, "carrier"))
	return nil
}

// auto_retest — unattended (auto-heal or auto-optimize): same duration-based screening;
// switch only when the current variant no longer works (no flapping), unless optimize
// or an SLA breach triggered it. 3.3.8+ lifecycle: no auto-narrow/prune.
func autoRetest(name string) error {
	if !fileExists(filepath.Join(P.Conf, name+".auto")) {
		if cdnTunnelP(name) { // not an auto tunnel: a plain CDN tunnel only gets a fresh edge scan
			cdnRefreshEdges(name)
			return nil
		}
		return fmt.Errorf("not an auto tunnel")
	}
	tok, err := readAutoTok(name)
	if err != nil || tok.Auto == "" {
		return fmt.Errorf("not an auto tunnel")
	}
	unlock, ok := lockTest(name)
	if !ok {
		return fmt.Errorf("another carrier test of %s is still running", name)
	}
	defer unlock()
	savedTunnel, savedVerify := atTunnel, atVerify
	defer func() {
		atTunnel, atVerify = savedTunnel, savedVerify
		atStop = false
	}()
	atResetRunState()
	atTunnel = name
	atQuiet = true
	atMB = 1
	atSkip = atSkipReverseKeys(name)
	atPreset = "normal"
	defer autoTest(tok)()
	atProbeLiveTunnel(name, atScreenMBStart)
	rank := atRank(av, ar, "")
	atSaveResults(name)
	if len(rank) == 0 {
		envLogger("wattun-heal", "retest of "+name+": no connection type works right now")
		if _, v6 := ip6Pair(name); v6 != "" && !IsReverse(name) { // all of it was over IPv6: the next retest gets IPv4
			_ = ipv6Off(name, "")
			setIP6Pair(name, "", "", "Auto-heal went back to IPv4: no carrier worked over IPv6.")
		}
		return nil
	}
	cur := autoCurrentKey(name)
	winner := rank[0]
	if machineOut() {
		fmt.Fprintf(Stdout, "ATPICK=%s\n", av[winner].Label)
	}
	if avKey(av[winner]) == cur {
		envLogger("wattun-heal", "retest of "+name+": current variant "+cur+" is already the top-ranked carrier, no switch")
		os.Remove(filepath.Join(P.Run, name+".sla_triggered"))
		if cur == Cfg(name, "carrier")+"/c" { // same carrier through the CDN: replace dead edge IPs
			cdnRefreshEdges(name)
		}
		return nil
	}
	// If off-peak optimization or SLA breach triggered this, always upgrade to the winner!
	// Otherwise (connection recovery), if the current variant still works, avoid flapping.
	if os.Getenv("AUTO_OPTIMIZE") != "1" && !fileExists(filepath.Join(P.Run, name+".sla_triggered")) {
		for _, best := range rank {
			if avKey(av[best]) == cur {
				envLogger("wattun-heal", "retest of "+name+": current variant "+cur+" still works, no switch")
				if cur == Cfg(name, "carrier")+"/c" {
					cdnRefreshEdges(name)
				}
				return nil
			}
		}
	}
	pol := strings.TrimSpace(mustRead(filepath.Join(P.Conf, name+".policy")))
	sel := []int{winner}
	if pol == "bond" {
		if b := atBondBest(rank); b != nil {
			sel = b
		}
	}
	ch, terr := atToT(sel)
	if terr != nil {
		return terr
	}
	atVerify = true
	if aerr := autoApply(name, ch, nil); aerr != nil {
		envLogger("wattun-heal", "switch of "+name+" from "+cur+" to "+ch.Key+" failed link check; restored previous config")
	} else {
		envLogger("wattun-heal", "switched "+name+" from "+cur+" to "+ch.Key)
	}
	os.Remove(filepath.Join(P.Run, name+".sla_triggered"))
	return nil
}

// =====================================================================================
// Auto menu (tunnel page)
// =====================================================================================

// autoMenu — the Auto mode screen (policy / SLA / daily retest / retest now).
func autoMenu(name string) {
	isAuto := false
	if tok, err := readAutoTok(name); err == nil && tok.Auto != "" {
		isAuto = true
	}
	for {
		cur := autoCurrentKey(name)
		pol := strings.TrimSpace(mustRead(filepath.Join(P.Conf, name+".policy")))
		if pol == "" {
			pol = "speed"
		}
		if !isAuto {
			Hint("Fixed-type token: policy and retest need a new token (tunnel page, t).")
		}
		Say(fmt.Sprintf("      %-13s %s", "in use", orNone(cur)))
		SetRow("p", "policy", pol, "", "")
		SetRow("s", "heal when", "", "", "the link is down")
		SetRow("o", "daily retest", "", "", "off")
		k, _, _ := KeyRead(0)
		switch k {
		case "p":
			if !isAuto {
				Warn("The selection policy is read only by auto tunnels; this one was made with a fixed type.")
				Hint("For an auto tunnel: make one on the exit server, paste its token here (t), run auto-test.")
				Pause()
				continue
			}
			Say("  Choose carrier selection policy:")
			Say("    1 speed    (rank by Down+Up throughput, lowest RTT tiebreak)")
			Say("    2 latency  (rank by lowest round-trip latency)")
			Say("    3 direct   (prioritize direct unproxied paths over CDN)")
			Say("    4 bond     (automatically bond top direct performers)")
			v := Ask("Choice", "1")
			var p string
			switch v {
			case "1", "speed":
				p = "speed"
			case "2", "latency":
				p = "latency"
			case "3", "direct":
				p = "direct"
			case "4", "bond":
				p = "bond"
			default:
				Warn("Unknown policy '" + v + "'.")
				continue
			}
			os.WriteFile(filepath.Join(P.Conf, name+".policy"), []byte(p+"\n"), 0o600)
			Ok("Policy saved: " + p)
			Pause()
		case "s":
			min := Ask("Minimum required throughput in kbps (0 = none)", "0")
			rtt := Ask("Maximum tolerable RTT in ms (0 = none, e.g. 300)", "0")
			loss := Ask("Maximum tolerable packet loss % (0 = none, e.g. 10)", "0")
			os.WriteFile(filepath.Join(P.Conf, name+".sla"), []byte(
				"sla_min_rate_kbps="+min+"\nsla_max_rtt_ms="+rtt+"\nsla_max_loss_pct="+loss+"\n"), 0o600)
			Ok("SLA configured.")
			Pause()
		case "r":
			if !isAuto {
				Hint("Nothing to re-rank: this tunnel was made with a fixed type. To switch types, make a new tunnel or use an auto token.")
				Pause()
				continue
			}
			Say("  Running auto-test & policy re-evaluation...")
			_ = autoRetest(name)
			Pause()
		case "o":
			_ = Systemctl("is-active", P.Prefix+"-auto-optimize.timer") // toggled via the optimize timer (P1 timers)
		case "b", "0", "q", "enter", "esc":
			return
		}
	}
}

// p1FetchStats adapter: P4 uses the raw string fetch (grep-style access).
var p1FetchStats = func(addr string) string {
	raw, _ := FetchStatsRaw(addr)
	return raw
}

// probeArgs: the per-variant TLS / desync / tuning flags of a throw-away client (bash at_start).
func probeArgs(v variant) []string {
	var a []string
	if v.SNI != "" {
		a = append(a, "-sni", v.SNI, "-host", v.SNI)
	}
	if v.FP != "" {
		a = append(a, "-fp", v.FP)
	}
	if v.ECH != "" {
		a = append(a, "-ech", v.ECH)
	}
	if v.Frag != "" && v.Frag != "0" {
		a = append(a, "-tls-frag", v.Frag)
	}
	if v.FS != "" {
		a = append(a, "-fake-sni", v.FS)
		if v.FM != "" {
			a = append(a, "-fake-mode", v.FM)
		}
	}
	return append(a, strings.Fields(v.X)...) // auto tuning: -key=value words
}

// atProbeLiveTunnel measures a running reverse tunnel through its own /speedtest, since its
// port was skipped in the screening (bash at_probe_live_tunnel). Without it the current
// variant never ranks and every retest switches away from it.
func atProbeLiveTunnel(n string, mb int) {
	if !IsReverse(n) {
		return
	}
	_, mp := SplitHP(Cfg(n, "metrics"))
	if !isDigits(mp) {
		return
	}
	if s, err := statsOf(n); err != nil || get(s, "alive") != "true" {
		return
	}
	cur, idx := autoCurrentKey(n), -1
	if cur == "bond/r" {
		avAdd("reverse bond "+Cfg(n, "carrier")+" (current)", Cfg(n, "carrier"), "r", atAddr, "", "", "", "", "", "", "", "")
		idx = len(av) - 1
	} else {
		for i := range av {
			if avKey(av[i]) == cur {
				idx = i
				break
			}
		}
	}
	if idx < 0 || ar[idx].OK { // measured already in its own turn (atProbe)
		return
	}
	save := atMB
	atMB = mb
	atMeasure(idx, atoi(mp))
	atMB = save
	if !atQuiet {
		atPrint(Stdout, idx, av, ar, atMB)
	}
}

// atPresetSticky: the preset the pairing test ran with in this process (addKharejCmd); the first tunnel's test
// reuses it instead of asking again (field report 2026-12-04: two test menus, worded differently, back to back).
var atPresetSticky string

func atPresetLabel(p string) string {
	switch p {
	case "fast":
		return "Anti-censor quick"
	case "anti":
		return "Anti-censor full"
	case "all":
		return "All"
	case "reverse":
		return "Reverse only"
	case "direct":
		return "Direct only"
	case "custom":
		return "Your selection"
	}
	return "Normal"
}
