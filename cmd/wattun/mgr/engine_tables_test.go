package mgr

import (
	"slices"
	"strings"
	"testing"

	"github.com/JohnWatsoon/WatTunnel/wat"
)

// The manager keeps its own name lists for picker order; they must hold exactly the shapes the engine ships.
func TestShapedCarriersMatchEngine(t *testing.T) {
	for _, c := range []struct {
		tier            string
		conf, pick, eng []string
		is              map[string]bool
	}{
		{"raw", strings.Fields(shapedRawList), p2ShapedRawList, wat.RawShapedCarrierNames(), shapedRaw},
		{"udp", strings.Fields(shapedUDPList), p2ShapedUDPList, wat.UDPShapedCarrierNames(), shapedUDP},
	} {
		slices.Sort(c.eng)
		for what, l := range map[string][]string{"conf list": c.conf, "picker": slices.Clone(c.pick)} {
			slices.Sort(l)
			if !slices.Equal(l, c.eng) {
				t.Errorf("%s %s = %v, engine ships %v", c.tier, what, l, c.eng)
			}
		}
		if len(c.is) != len(c.eng) {
			t.Errorf("%s set holds %d names, engine ships %d", c.tier, len(c.is), len(c.eng))
		}
		for _, n := range c.eng {
			if !c.is[n] {
				t.Errorf("%s set lacks %s", c.tier, n)
			}
		}
	}
}

// Every preset the manager offers must exist in the engine catalog, and the shaping pair must stay unknown here.
func TestPresetsComeFromEngine(t *testing.T) {
	for _, p := range []string{"cloudflare", "rst-fast", "mci", "irancell", "blackout", "conservative"} {
		if v, err := presetOf(p); err != nil || v.fs == "" || v.fm == "" {
			t.Errorf("presetOf(%s) = %+v, %v", p, v, err)
		}
	}
	if v, err := presetOf("off"); err != nil || v != (presetVals{}) {
		t.Errorf("presetOf(off) = %+v, %v", v, err)
	}
	for _, p := range []string{"stealth", "plain", "nope"} {
		if _, err := presetOf(p); err == nil {
			t.Errorf("presetOf(%s) must fail", p)
		}
	}
}
