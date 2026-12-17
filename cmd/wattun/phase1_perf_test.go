package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRegistrySaveSkipsUnchangedDiskWrites(t *testing.T) {
	dir := t.TempDir()
	quotaPath := filepath.Join(dir, "quota.json")
	totPath := filepath.Join(dir, "totals.json")

	var sessIn, sessOut uint64 = 100, 200
	r := newRegistry()
	r.loadQuota(quotaPath)
	r.loadTotals(totPath, func() (uint64, uint64) { return sessIn, sessOut })
	r.applyLimits([]limitSpec{{Port: 443, Rate: 1000, Quota: 50000}})
	p := r.get("c", 443)
	p.add(true, 1024)

	r.save()

	past := time.Now().Add(-1 * time.Hour).Truncate(time.Second)
	for _, path := range []string{quotaPath, totPath} {
		if err := os.Chtimes(path, past, past); err != nil {
			t.Fatal(err)
		}
	}

	// Unchanged state must not rewrite either JSON file.
	r.save()
	for _, path := range []string{quotaPath, totPath} {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if !st.ModTime().Equal(past) {
			t.Fatalf("%s rewritten despite unchanged state: mtime=%v, want %v", filepath.Base(path), st.ModTime(), past)
		}
	}

	// After new traffic, both files must be written and advance mtime.
	p.add(true, 512)
	sessOut += 512
	r.save()
	for _, path := range []string{quotaPath, totPath} {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if !st.ModTime().After(past) {
			t.Fatalf("%s not rewritten after traffic change: mtime=%v, past=%v", filepath.Base(path), st.ModTime(), past)
		}
	}
}
