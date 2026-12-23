package mgr

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// The test presets that are a selection of the Normal and Extended rows (4.7.2). A preset names rows by avKey
// (carrier/kind: d direct, c through Cloudflare, r reverse), so it keeps working when labels change.
type atSelect struct {
	label, desc, est, key string // key: the letter in the console's box
	keep                  func(v variant) bool
}

var atSelectOrder = []string{"quick", "direct", "cdn", "web", "nontcp", "all"}

var atSelects = map[string]atSelect{
	"quick": {"Quick", "the usual winners only", "~1 min", "s", func(v variant) bool {
		return slices.Contains([]string{"tcp/d", "tls/d", "wss/d", "udp/d", "tcp/r", "tls/r"}, avKey(v))
	}},
	"direct": {"Direct only", "this server dials out", "~1-2 min", "o", func(v variant) bool { return v.Kind == "d" && !isExtCarrier(v.Car) }},
	"cdn":    {"Cloudflare only", "wss and grpc, needs a domain", "~1 min", "c", func(v variant) bool { return v.Kind == "c" }},
	"web": {"Looks like HTTPS", "tls, wss, h2, grpc, both ways", "~1-2 min", "w", func(v variant) bool {
		return slices.Contains([]string{"tls", "wss", "h2", "grpc"}, v.Car)
	}},
	"nontcp": {"Without TCP", "ping, udp and raw carriers", "~2-4 min", "n", func(v variant) bool {
		return v.Car == "udp" || v.Car == "icmp" || IsRawCarrier(v.Car) || isExtCarrier(v.Car) && v.Car != "ptcp"
	}},
	"all": {"Everything", "every carrier, both ways", "~3-6 min", "e", func(variant) bool { return true }},
	// custom keeps the rows named with --carriers
	"custom": {"Your selection", "", "", "", func(v variant) bool { return slices.Contains(atOnly, avKey(v)) }},
}

var (
	atOnly    []string // --carriers: the row keys of the custom preset
	atMissing string   // the ones the exit server's plan does not have
)

var carrierKeyRe = regexp.MustCompile(`^[a-z0-9-]+/(d|c|r|d/hop)$`)

// vCarrierKeys checks a --carriers list.
func vCarrierKeys(s string) ([]string, bool) {
	l := strings.Split(s, ",")
	for _, k := range l {
		if !carrierKeyRe.MatchString(k) {
			return nil, false
		}
	}
	return l, len(l) <= 64
}

func atTestOK(p string) bool {
	switch p {
	case "normal", "anti", "fast", "reverse", "extended":
		return true
	}
	_, ok := atSelects[p]
	return ok
}

// autoVariantsSelect fills av with the preset's part of the Normal and Extended rows.
func autoVariantsSelect(tok Token, sel atSelect) {
	saved := atPreset
	defer func() { atPreset = saved }()
	var rows []variant
	skipped := ""
	for _, p := range []string{"normal", "extended"} {
		atPreset = p
		autoVariants(tok)
		rows = append(rows, av...)
		skipped = joinNonEmpty(skipped, ", ", atScreenSkipped)
	}
	av = slices.DeleteFunc(rows, func(v variant) bool { return !sel.keep(v) })
	ar = make([]result, len(av))
	atScreenSkipped, atMissing = "", ""
	if saved == "all" {
		atScreenSkipped = skipped
	}
	if saved == "custom" {
		var miss []string
		for _, k := range atOnly {
			if !slices.ContainsFunc(av, func(v variant) bool { return avKey(v) == k }) {
				miss = append(miss, keyName(k))
			}
		}
		atMissing = strings.Join(miss, ", ")
	}
}

func keyName(k string) string {
	c, kind, _ := strings.Cut(k, "/")
	return c + map[string]string{"d": "", "d/hop": " hop", "c": " through Cloudflare", "r": " reverse"}[kind]
}

// atWants says whether the preset can have rows of a kind (r reverse, c Cloudflare); only says it has nothing else.
func atWants(kind string) (want, only bool) {
	switch atPreset {
	case "fast", "anti", "extended", "direct":
		return false, false
	case "reverse":
		return kind == "r", kind == "r"
	case "cdn":
		return kind == "c", kind == "c"
	case "custom":
		n := 0
		for _, k := range atOnly {
			if strings.HasSuffix(k, "/"+kind) {
				n++
			}
		}
		return n > 0, n == len(atOnly)
	}
	return true, false
}

// atScanEdges looks for the best Cloudflare edges, one scan for all CDN carriers with a Cloudflare-proxyable port.
func atScanEdges(tok Token) {
	csLast, ctSNI, ctFull = cdnScanRes{}, tok.SNI, false
	if tok.SNI == "" || !cdnOK() {
		return
	}
	d := planPart(tok.Auto, "d")
	for _, c := range strings.Fields(autoVarCDN) {
		if p := planPort(d, c); p != "" && cfPortOK(c, p) {
			_ = spin("Cloudflare edges", func() error {
				csLast, _ = cdnScan(tok.SNI, p, orStr(tok.Path, "/wat"), c)
				return nil
			})
			return
		}
	}
}

// A row label says how many Cloudflare edges its scan found. Another process scans again and may find another number.
var edgesRe = regexp.MustCompile(` · \d+ edges$`)

func sameLabel(a, b string) bool {
	return edgesRe.ReplaceAllString(strings.TrimSpace(a), "") == edgesRe.ReplaceAllString(strings.TrimSpace(b), "")
}

// atFindTested builds the rows of a finished test again (any preset) and gives the index of every wanted label. The
// first preset that has them all wins: one test ran one preset.
func atFindTested(tok Token, want []string) ([]int, bool) {
	if slices.ContainsFunc(want, func(w string) bool { return edgesRe.MatchString(strings.TrimSpace(w)) }) {
		atScanEdges(tok)
	}
	for _, pr := range []string{"all", "anti", "fast"} {
		atPreset = pr
		autoVariants(tok)
		var sel []int
		for _, w := range want {
			if i := slices.IndexFunc(av, func(v variant) bool { return sameLabel(v.Label, w) }); i >= 0 {
				sel = append(sel, i)
			}
		}
		if len(sel) == len(want) {
			return sel, true
		}
	}
	return nil, false
}

func atSelectRows(row func(k, label, desc, est string) string) (rows []string) {
	for _, p := range atSelectOrder {
		s := atSelects[p]
		rows = append(rows, row(s.key, s.label, s.desc, s.est))
	}
	return rows
}

func atMissingNote() {
	if atMissing == "" {
		return
	}
	Warn("Not open on this exit server: " + atMissing)
	if machineOut() {
		fmt.Fprintln(Stdout, "ATMISS="+atMissing)
	}
}
