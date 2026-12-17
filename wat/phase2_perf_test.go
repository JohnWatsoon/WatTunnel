package wat

import "testing"

func TestWriteCapScalesWithStreamCount(t *testing.T) {
	oldBud := memBudget.Load()
	oldHeld := sndHeld.Load()
	sndHeld.Store(0)
	defer func() {
		memBudget.Store(oldBud)
		sndHeld.Store(oldHeld)
	}()

	s := &Session{
		winCap:  16 << 20,
		streams: map[uint64]*Stream{},
	}
	st := &Stream{s: s, peerMax: streamWindow}
	for i := uint64(1); i <= 10; i++ {
		s.streams[i] = st
	}

	memBudget.Store(200 << 20)
	if got := st.writeCap(); got != sendBufMax {
		t.Fatalf("10 streams: writeCap=%d, want sendBufMax (%d)", got, sendBufMax)
	}

	for i := uint64(11); i <= 500; i++ {
		s.streams[i] = st
	}
	wantProportional := int((200 << 20) / 500)
	if got := st.writeCap(); got != wantProportional {
		t.Fatalf("500 streams @ 200MB budget: writeCap=%d, want %d", got, wantProportional)
	}

	memBudget.Store(64 << 20)
	if got := st.writeCap(); got != sendStage {
		t.Fatalf("500 streams @ 64MB budget: writeCap=%d, want sendStage floor (%d)", got, sendStage)
	}
}
