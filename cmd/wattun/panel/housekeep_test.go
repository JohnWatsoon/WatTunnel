package panel

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAppendJSONLBoundedTrims(t *testing.T) {
	f := filepath.Join(t.TempDir(), "speedtests.jsonl")
	for i := 0; i < 40; i++ {
		appendJSONLBounded(f, map[string]int{"i": i}, 200, 10)
	}
	var got []string
	readJSONL(f, func(b []byte) { got = append(got, string(b)) })
	if len(got) > 15 {
		t.Fatalf("expected bounded line count after trimming, got %d", len(got))
	}
	if !strings.Contains(got[len(got)-1], `"i":39`) {
		t.Fatalf("newest record missing: last=%s", got[len(got)-1])
	}
}

func TestWatchdogPruneDiskAndMemory(t *testing.T) {
	now := time.Now()
	old := now.Add(-100 * 24 * time.Hour).Unix()
	recent := now.Add(-2 * time.Hour).Unix()
	f := filepath.Join(t.TempDir(), "outages.jsonl")
	seed := fmt.Sprintf(`{"tunnel":"a","start":%d,"end":%d}`+"\n"+`{"tunnel":"a","start":%d,"end":%d}`+"\n",
		old-60, old, recent-60, recent)
	if err := os.WriteFile(f, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	// Startup load must prune expired rows from disk as well as memory.
	w := newWatchdog(f)
	if len(w.past) != 1 || w.past[0].End != recent {
		t.Fatalf("startup past = %+v, want only recent", w.past)
	}
	var lines []string
	readJSONL(f, func(b []byte) { lines = append(lines, string(b)) })
	if len(lines) != 1 {
		t.Fatalf("outages.jsonl on disk has %d lines after startup prune, want 1", len(lines))
	}
	// Runtime prune after 91 more days drops the remaining outage from disk too.
	w.prune(now.Add(91 * 24 * time.Hour))
	if len(w.past) != 0 {
		t.Fatalf("runtime past = %+v, want empty", w.past)
	}
	lines = nil
	readJSONL(f, func(b []byte) { lines = append(lines, string(b)) })
	if len(lines) != 0 {
		t.Fatalf("outages.jsonl on disk has %d lines after runtime prune, want 0", len(lines))
	}
}

func TestJobsPruneAtRuntimeSkipsRunning(t *testing.T) {
	dir := t.TempDir()
	j := newJobs(dir)
	// Seed jobsKeep+5 old finished jobs plus mark the oldest one as actively running.
	var firstID string
	for i := 0; i < jobsKeep+5; i++ {
		id := fmt.Sprintf("20260101-0000%02d-aaaaa", i)
		if i == 0 {
			firstID = id
		}
		os.WriteFile(j.path(id, "json"), []byte(`{"id":"`+id+`","kind":"test","started":1}`), 0o600)
		os.WriteFile(j.path(id, "log"), []byte("hi\n"), 0o600)
		os.WriteFile(j.path(id, "rc"), []byte("0\n"), 0o600)
	}
	j.setRunning(firstID, true)
	j.prune()
	// Oldest running job stays; the other 4 excess finished jobs are removed.
	if _, err := os.Stat(j.path(firstID, "json")); err != nil {
		t.Fatalf("running job %s was pruned: %v", firstID, err)
	}
	if got := len(j.ids()); got != jobsKeep+1 {
		t.Fatalf("remaining jobs = %d, want %d", got, jobsKeep+1)
	}
	j.setRunning(firstID, false)
	j.prune()
	if got := len(j.ids()); got != jobsKeep {
		t.Fatalf("remaining jobs after finish = %d, want %d", got, jobsKeep)
	}
}

func TestServerHousekeepBoundsAllStores(t *testing.T) {
	s, _ := newTestServer(t, "")
	now := time.Now()
	// Seed oversized speedtests & alerts files (> jsonlKeepLines).
	var sb strings.Builder
	for i := 0; i < jsonlKeepLines+40; i++ {
		fmt.Fprintf(&sb, `{"t":%d,"name":"t1","down":1.5}`+"\n", now.Unix()-int64(i))
	}
	spFile := filepath.Join(s.dataDir, "speedtests.jsonl")
	alFile := filepath.Join(s.dataDir, "alerts.jsonl")
	os.WriteFile(spFile, []byte(sb.String()), 0o600)
	os.WriteFile(alFile, []byte(sb.String()), 0o600)
	// Seed an expired traffic row (> 400 days old) + a fresh one.
	trFile := filepath.Join(s.dataDir, "traffic.jsonl")
	os.WriteFile(trFile, []byte(fmt.Sprintf(
		`{"t":%d,"n":"t1","d":10,"u":5}`+"\n"+`{"t":%d,"n":"t1","d":20,"u":10}`+"\n",
		now.AddDate(0, 0, -450).Unix(), now.Add(-time.Hour).Unix(),
	)), 0o600)

	s.housekeep(now)

	countLines := func(p string) int {
		n := 0
		readJSONL(p, func(b []byte) {
			if len(b) > 0 {
				n++
			}
		})
		return n
	}
	if n := countLines(spFile); n != jsonlKeepLines {
		t.Fatalf("speedtests.jsonl lines = %d, want %d", n, jsonlKeepLines)
	}
	if n := countLines(alFile); n != jsonlKeepLines {
		t.Fatalf("alerts.jsonl lines = %d, want %d", n, jsonlKeepLines)
	}
	if n := countLines(trFile); n != 1 {
		t.Fatalf("traffic.jsonl lines = %d, want 1", n)
	}
}
