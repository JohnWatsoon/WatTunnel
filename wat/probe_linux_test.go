//go:build linux

package wat

import (
	"io"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
)

// TestProbeOnceAckSignal: the probe calls a flow alive only when its filler is acknowledged. A receiver that keeps
// reading passes; one with a 4 KB window that stops reading (a stand-in for a filter that drops after a few KB)
// fails within probeWait.
func TestProbeOnceAckSignal(t *testing.T) {
	listen := func(rcvbuf int) net.Listener {
		lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
			if rcvbuf > 0 {
				c.Control(func(fd uintptr) { syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, rcvbuf) })
			}
			return nil
		}}
		ln, err := lc.Listen(t.Context(), "tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		return ln
	}
	reading, stalled := listen(0), listen(4096)
	go func() {
		for {
			c, err := reading.Accept()
			if err != nil {
				return
			}
			go io.Copy(io.Discard, c)
		}
	}()
	held := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := stalled.Accept()
			if err != nil {
				return
			}
			held <- c // never read
		}
	}()
	for _, carrier := range []string{"tcp", "tls", "ws"} {
		f := probeFiller(carrier, "example.com", "")
		if ok, err := probeOnce(DesyncConfig{}, "none", reading.Addr().String(), "", f); err != nil || !ok {
			t.Fatalf("%s: reading peer: ok=%v err=%v, want alive", carrier, ok, err)
		}
	}
	if ok, err := probeOnce(DesyncConfig{}, "none", stalled.Addr().String(), "", probeFiller("tcp", "", "")); err != nil || ok {
		t.Fatalf("stalled peer: ok=%v err=%v, want cut", ok, err)
	}
}

// A fake that cannot leave the host is counted and logged by the tunnel it belongs to, once in its log and every time in
// its counter. The broadcast address fails as root (no SO_BROADCAST) and the raw socket itself fails for anyone else.
func TestRawSendFailsPerTunnel(t *testing.T) {
	inj := func() (*desyncInjector, *atomic.Uint64, *int) {
		n, lines := new(atomic.Uint64), new(int)
		cfg := DesyncConfig{SNI: "a.ir", Mode: "rst", SendFails: n, Logf: func(string, ...any) { *lines++ }}
		return &desyncInjector{tr: newDesyncTracker(cfg, testIP4("255.255.255.255"))}, n, lines
	}
	v4 := make([]byte, 40)
	v4[0] = 0x45
	copy(v4[16:20], []byte{255, 255, 255, 255})
	a, an, al := inj()
	_, bn, bl := inj()
	a.sendRaw(v4)
	a.sendRaw(v4)
	if an.Load() != 2 || *al != 1 {
		t.Errorf("failing tunnel: %d counted, %d logged, want 2 and 1", an.Load(), *al)
	}
	if bn.Load() != 0 || *bl != 0 {
		t.Errorf("the other tunnel: %d counted, %d logged, want none", bn.Load(), *bl)
	}
}
