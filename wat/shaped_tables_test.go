package wat

import (
	"os"
	"strings"
	"testing"
)

// audit H5 (2026-11-04): docs/TECHNICAL.md must name every shaped carrier the engine ships, and each has a usable MTU.
// The manager reads the names and MTUs from the engine (mgr TestShapedCarriersMatchEngine), so it cannot drift.
func TestShapedCarriersDocumented(t *testing.T) {
	docs, err := os.ReadFile("../docs/TECHNICAL.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range append(RawShapedCarrierNames(), UDPShapedCarrierNames()...) {
		if !strings.Contains(string(docs), name) {
			t.Errorf("docs/TECHNICAL.md does not mention shaped carrier %q", name)
		}
		if m := ShapedCarrierMTU(name); m < 1300 || m >= 1400 {
			t.Errorf("%s: MTU ceiling %d outside 1300..1399", name, m)
		}
	}
	if m := ShapedCarrierMTU("tcp"); m != 0 {
		t.Errorf("tcp is not shaped, got MTU %d", m)
	}
}
