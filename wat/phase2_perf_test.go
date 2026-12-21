package wat

import (
	"path/filepath"
	"testing"
)

func TestScepterStateClose(t *testing.T) {
	dir := t.TempDir()
	jp := filepath.Join(dir, ".pairing.journal")
	var pair PairingConfig
	ss, err := NewScepterState(&pair, nil, jp)
	if err != nil {
		t.Fatalf("NewScepterState: %v", err)
	}
	ss.journal.Record("tunnel.start", "id-1", 100, ScepterResponse{ID: "id-1", Code: CodeOK})
	ss.Close()
	if ss.journal.f != nil {
		t.Fatal("expected journal file to be closed after ss.Close()")
	}
	// Idempotent second close and nil safety.
	ss.Close()
	var nilSS *ScepterState
	nilSS.Close()
}
