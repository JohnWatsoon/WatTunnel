package mgr

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The tests that are a selection of the "normal" and "extended" rows (5.0.0). They name rows by avKey (carrier/kind: d direct,
// c through Cloudflare, r reverse), so they keep working when labels change.
var atSelects = map[string]func(variant) bool{
	"direct": func(v variant) bool { return v.Kind == "d" && !isExtCarrier(v.Car) },
	"custom": func(v variant) bool { return slices.Contains(atOnly, avKey(v)) },
	"all":    func(variant) bool { return true }, // every row, without the anti-censor grids
}

var (
	atOnly    []string // --carriers: the row keys of the custom preset
	atMissing string   // the ones the exit server's plan does not have
	atNoCDN   string   // the ones that need a Cloudflare domain, on a tunnel without one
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
	case "all", "normal", "direct", "reverse", "fast", "anti", "custom":
		return true
	}
	return false
}

// autoVariantsSelect fills av with the preset's part of the "normal" and "extended" rows.
func autoVariantsSelect(tok Token, keep func(variant) bool) {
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
	av = slices.DeleteFunc(rows, func(v variant) bool { return !keep(v) })
	ar = make([]result, len(av))
	atScreenSkipped, atMissing, atNoCDN = "", "", ""
	if saved == "all" {
		atScreenSkipped = skipped
	}
	if saved == "custom" {
		var miss, cdn []string
		for _, k := range atOnly {
			if slices.ContainsFunc(av, func(v variant) bool { return avKey(v) == k }) {
				continue
			}
			if tok.SNI == "" && strings.HasSuffix(k, "/c") {
				cdn = append(cdn, strings.TrimSuffix(k, "/c"))
			} else {
				miss = append(miss, keyName(k))
			}
		}
		atMissing, atNoCDN = strings.Join(miss, ", "), strings.Join(cdn, ", ")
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

// atAskCarriers is "Choose carriers" on the console: the rows of the exit server's plan, and the numbers to test.
func atAskCarriers() bool {
	saved := atPreset
	atPreset = "all"
	autoVariants(avTok)
	atPreset = saved
	var keys, rows []string
	for _, v := range av {
		if k := avKey(v); carrierKeyRe.MatchString(k) && !slices.Contains(keys, k) {
			keys = append(keys, k)
			rows = append(rows, fmt.Sprintf("%3d  %s", len(keys), keyName(k)))
		}
	}
	Box(Stdout, "Choose carriers", rows...)
	var only []string
	for _, f := range strings.Fields(strings.NewReplacer(",", " ", "+", " ").Replace(Ask("Numbers to test (e.g. 1,3,4, a = all, Enter = back)", ""))) {
		if strings.EqualFold(f, "a") {
			only = keys
			break
		}
		n, err := strconv.Atoi(f)
		if err != nil || n < 1 || n > len(keys) {
			Err("No row " + f + " in the list.")
			return false
		}
		only = append(only, keys[n-1])
	}
	if len(only) > 0 {
		atOnly = only
	}
	return len(only) > 0
}

func atMissingNote() {
	if atNoCDN != "" {
		Hint("Not tested through Cloudflare, this tunnel has no Cloudflare domain: " + atNoCDN)
	}
	if atMissing == "" {
		return
	}
	Warn("Not open on this exit server: " + atMissing)
	if machineOut() {
		fmt.Fprintln(Stdout, "ATMISS="+atMissing)
	}
}
