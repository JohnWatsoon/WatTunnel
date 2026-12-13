package wat

import (
	"testing"
	"time"
)

func TestCCMaxRateClampsInitAndMin(t *testing.T) {
	// Shaped / UDP / TCP profiles use InitBps=8e6; a lower explicit MaxBps must clamp rate immediately.
	c := newCC(8e6, 2e5, 2e6, 8*time.Millisecond)
	if c.rate != 2e6 {
		t.Fatalf("newCC rate = %g, want 2e6", c.rate)
	}
	if c.minRate != 2e5 || c.hardMin != 2e5 {
		t.Fatalf("newCC floors = (%g, %g), want (2e5, 2e5)", c.minRate, c.hardMin)
	}

	// Explicit ceiling below MinBps (200 KB/s): floor must also clamp so tick/tickReliable never exceed maxRate.
	low := newCC(8e6, 2e5, 1e5, 8*time.Millisecond)
	if low.rate != 1e5 || low.minRate != 1e5 || low.hardMin != 1e5 {
		t.Fatalf("low maxRate = (%g, %g, %g), want all 1e5", low.rate, low.minRate, low.hardMin)
	}

	// Reliable delivery-rate pacer must also respect maxRate even when maxRate < hardMin.
	low.reliable = true
	low.maxBW = 5e6
	low.bwSeen = true
	low.tickReliable(time.Now(), false, true)
	if low.rate > 1e5 {
		t.Fatalf("tickReliable rate = %g, exceeded maxRate 1e5", low.rate)
	}
}

func TestCCSetMaxRateLive(t *testing.T) {
	c := newCC(8e6, 2e5, 16e6, 8*time.Millisecond)
	c.tokens = 500 << 10
	c.setMaxRate(1e6, 2e5)
	if c.maxRate != 1e6 || c.rate != 1e6 {
		t.Fatalf("after lower: maxRate=%g rate=%g, want 1e6", c.maxRate, c.rate)
	}
	if c.tokens > c.burstCeiling() {
		t.Fatalf("tokens %g not clamped to burst ceiling %g", c.tokens, c.burstCeiling())
	}

	// Lower below defaultMin, then raise back: hardMin must clamp and then recover.
	c.setMaxRate(1e5, 2e5)
	if c.hardMin != 1e5 || c.minRate != 1e5 || c.rate != 1e5 {
		t.Fatalf("below defaultMin: rate=%g min=%g hardMin=%g", c.rate, c.minRate, c.hardMin)
	}
	c.setMaxRate(5e6, 2e5)
	if c.maxRate != 5e6 || c.hardMin != 2e5 {
		t.Fatalf("after raise: maxRate=%g hardMin=%g", c.maxRate, c.hardMin)
	}
}

func TestSessionAndServerSetMaxBps(t *testing.T) {
	key := []byte("maxbps-live-test-key")
	us, err := NewUDPServer("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(Config{Key: key, MaxBps: 50e6}, us)
	t.Cleanup(srv.Close)

	uc, err := NewUDPClient(us.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cl, err := NewSession(Config{Key: key, MaxBps: 2e6}, uc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cl.Close)

	// UDP profile has InitBps=8e6; client with MaxBps=2e6 must start clamped at 2e6, not 8e6.
	if st := cl.Stats(); st.RateBps > 2e6 {
		t.Fatalf("client initial RateBps = %g, exceeded MaxBps 2e6", st.RateBps)
	}

	// Wait for server to admit the session, then lower Server.SetMaxBps live.
	var ss *Session
	select {
	case ss = <-srv.New:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not admit session")
	}
	srv.SetMaxBps(1e6)
	if st := ss.Stats(); st.RateBps > 1e6 {
		t.Fatalf("server session RateBps = %g after SetMaxBps(1e6)", st.RateBps)
	}
	cl.SetMaxBps(5e5)
	if st := cl.Stats(); st.RateBps > 5e5 {
		t.Fatalf("client session RateBps = %g after SetMaxBps(5e5)", st.RateBps)
	}
}
