package wat

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type tailWriter struct {
	n    int
	want chan int // the total so far after each write
}

func (w *tailWriter) Write(p []byte) (int, error) {
	w.n += len(p)
	w.want <- w.n
	return len(p), nil
}

// WriteTo gathers data on a busy stream. A stream that then sends a small tail and goes quiet, without closing, must
// still deliver that tail at once.
func TestWriteToGatherDeliversTail(t *testing.T) {
	cli, srv, _, _ := newPair(t, 0, time.Millisecond, 0, Config{})
	st, err := cli.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	const head, tail = gatherAfter + 100<<10, 300
	go st.Write(make([]byte, head)) // more than the window: needs the reader below
	in, err := srv.Accept()
	if err != nil {
		t.Fatal(err)
	}
	w := &tailWriter{want: make(chan int, 1<<16)}
	go in.WriteTo(w)
	wait := func(total int) {
		t.Helper()
		limit := time.After(5 * time.Second)
		for {
			select {
			case n := <-w.want:
				if n >= total {
					return
				}
			case <-limit:
				t.Fatalf("%d bytes never arrived", total)
			}
		}
	}
	wait(head)
	for i := 1; i <= 20; i++ {
		t0 := time.Now()
		if _, err := st.Write(make([]byte, tail)); err != nil {
			t.Fatal(err)
		}
		wait(head + i*tail)
		if d := time.Since(t0); d > 100*time.Millisecond { // ~3 ms; the bound only allows for a loaded machine
			t.Fatalf("tail %d took %v", i, d)
		}
	}
}

// In single-daemon mode a state ends with its tunnel: Close must end both of its pollers.
func TestScepterCloseEndsWatchers(t *testing.T) {
	ss, err := NewScepterState(testPairing(CapFull), &fakeSource{}, filepath.Join(t.TempDir(), ".pairing.journal"))
	if err != nil {
		t.Fatal(err)
	}
	ss.SetOps(newFakeOps(t))
	running := func() (n int) {
		b := make([]byte, 4<<20)
		all := string(b[:runtime.Stack(b, true)])
		return strings.Count(all, "watchTunnels(") + strings.Count(all, "watchUpdateStatus(")
	}
	time.Sleep(20 * time.Millisecond)
	before := running()
	if before < 2 {
		t.Fatalf("%d watchers running, want 2", before)
	}
	ss.Close()
	for end := time.Now().Add(2 * time.Second); running() > before-2; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("a watcher outlived Close")
		}
	}
	ss.Close() // twice is harmless
}
