package wat

import (
	"bytes"
	"net/netip"
	"testing"
)

// The introduction of gre-tcp and ipip-tcp: only a client that holds the key and receives at its address gets through.
func TestKernTunAnswer(t *testing.T) {
	key, secret := []byte("key"), []byte("secret")
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	nc := bytes.Repeat([]byte{7}, kernTunNonce)
	hello := append(append([]byte(nil), nc...), kernTunSum(key, 1, nc)...)
	const now = 1000
	reply, proven := kernTunAnswer(key, secret, hello, a, now)
	if proven || len(reply) != kernTunNonce+kernTunMAC {
		t.Fatalf("hello: %d bytes, proven %v", len(reply), proven)
	}
	ns := reply[:kernTunNonce]
	if !kernTunOK(key, 2, reply[kernTunNonce:], nc, ns) {
		t.Fatal("the client cannot check the server's answer")
	}
	proof := append(append(append([]byte(nil), nc...), ns...), kernTunSum(key, 3, nc, ns)...)
	for _, c := range []struct {
		name string
		key  []byte
		m    []byte
		from netip.Addr
		at   int64
		want bool
	}{
		{"right", key, proof, a, now, true},
		{"one slot later", key, proof, a, now + kernTunSlot, true},
		{"replayed later", key, proof, a, now + 2*kernTunSlot, false},
		{"replayed from another address", key, proof, b, now, false},
		{"another key", []byte("other"), proof, a, now, false},
		{"cut", key, proof[:len(proof)-1], a, now, false},
		{"empty", key, nil, a, now, false},
	} {
		if r, got := kernTunAnswer(c.key, secret, c.m, c.from, c.at); got != c.want || r != nil {
			t.Errorf("%s: proven %v, want %v (reply %d bytes)", c.name, got, c.want, len(r))
		}
	}
	if r, _ := kernTunAnswer([]byte("other"), secret, hello, a, now); r != nil {
		t.Error("a stranger's hello was answered")
	}
	done := kernTunDone(key, proof, 443)
	if len(done) != 2+kernTunMAC || !kernTunOK(key, 4, done[2:], nc, ns, done[:2]) {
		t.Error("the client cannot check the last message")
	}
}
