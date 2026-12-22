package wat

import (
	"math/rand"
	"testing"
)

// The wide checksum must equal the plain RFC 1071 sum for every length, carry pattern and even split.
func TestCsumMatchesPlainSum(t *testing.T) {
	plain := func(b []byte) uint16 {
		var s uint32
		for i, x := range b {
			if i%2 == 0 {
				s += uint32(x) << 8
			} else {
				s += uint32(x)
			}
			s = s&0xffff + s>>16
		}
		return ^uint16(s)
	}
	r := rand.New(rand.NewSource(1))
	for n := 0; n < 1500; n++ {
		b := make([]byte, n)
		for _, fill := range []func(){func() { r.Read(b) }, func() {
			for i := range b {
				b[i] = 0xff
			}
		}} {
			fill()
			if got, want := csum(b), plain(b); got != want {
				t.Fatalf("len %d: csum %04x, want %04x", n, got, want)
			}
			k := r.Intn(n/2+1) * 2
			if got, want := csumFold(csumAdd(csumAdd(0, b[:k]), b[k:])), plain(b); got != want {
				t.Fatalf("len %d split %d: csum %04x, want %04x", n, k, got, want)
			}
		}
	}
}
