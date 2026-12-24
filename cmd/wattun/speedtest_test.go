package main

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// stuckWriter holds a handler at its first Header call.
type stuckWriter struct {
	*httptest.ResponseRecorder
	once    sync.Once
	in, out chan struct{}
}

func (w *stuckWriter) Header() http.Header {
	w.once.Do(func() { close(w.in); <-w.out })
	return w.ResponseRecorder.Header()
}

// A speed test keeps a second one off its own tunnel, not off the other tunnels of the process: Auto tune counts a
// refused test as "failed", so a test on one tunnel spoiled the tuning of another (until 5.0.0).
func TestSpeedTestLockIsPerTunnel(t *testing.T) {
	a, b := speedTestHandler(newTunnel(nil)), speedTestHandler(newTunnel(nil))
	get := func(h http.HandlerFunc) int {
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest("GET", "/speedtest", nil))
		return w.Code
	}
	w := &stuckWriter{ResponseRecorder: httptest.NewRecorder(), in: make(chan struct{}), out: make(chan struct{})}
	done := make(chan struct{})
	go func() { a(w, httptest.NewRequest("GET", "/speedtest", nil)); close(done) }()
	<-w.in
	if c := get(a); c != http.StatusTooManyRequests {
		t.Errorf("second test on the same tunnel: %d, want 429", c)
	}
	if c := get(b); c != http.StatusOK {
		t.Errorf("test on another tunnel: %d, want 200", c)
	}
	close(w.out)
	<-done
}

// R2 (3.3.0): /speedtest's streams= default is 16 (was 8), the range stays 1..32, and anything absent or out of range
// falls back to the default so auto mode and `wattun speedtest` measure multi-stream capacity.
func TestSpeedTestStreams(t *testing.T) {
	if speedTestStreamsDefault != 16 {
		t.Fatalf("default streams = %d, want 16", speedTestStreamsDefault)
	}
	for _, c := range []struct {
		in   string
		want int
	}{
		{"", 16},
		{"16", 16},
		{"1", 1},
		{"8", 8},
		{"32", 32},
		{"33", 16},
		{"0", 16},
		{"-5", 16},
		{"abc", 16},
		{"1.5", 16},
	} {
		if got := speedTestStreams(c.in); got != c.want {
			t.Errorf("speedTestStreams(%q) = %d, want %d", c.in, got, c.want)
		}
	}
}
