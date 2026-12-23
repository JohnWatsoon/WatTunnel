package panel

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// The resource history of this server and of every exit server (4.7.2): CPU, memory, swap and disk in percent and
// the default interface's speed in bytes per second, as means per minute for a day and per half hour for 30 days.
// The exit servers' numbers come with the hello the panel sends them anyway.

const (
	hostVals   = 6 // cpu, mem, swap, disk, rx, tx
	hostFine   = 24*time.Hour + time.Minute
	hostCoarse = 30 * 24 * time.Hour
	halfHour   = 30 * time.Minute
)

type hostBucket struct {
	v [hostVals]float64 // mean, -1 = no reading
	n [hostVals]float64
}

func (b *hostBucket) add(v [hostVals]float64) {
	for i, x := range v {
		if x < 0 {
			continue
		}
		b.n[i]++
		if b.n[i] == 1 {
			b.v[i] = x
		} else {
			b.v[i] += (x - b.v[i]) / b.n[i]
		}
	}
}

func newHostBucket() *hostBucket {
	b := &hostBucket{}
	for i := range b.v {
		b.v[i] = -1
	}
	return b
}

type hostSeries struct {
	fine, coarse map[int64]*hostBucket
	at           time.Time // last sample and its counters
	rx, tx       float64
	rate         [2]float64 // bytes per second between the last two samples, -1 = unknown
}

type hostHist struct {
	mu    sync.Mutex
	file  string
	h     map[string]*hostSeries
	saved time.Time
}

func newHostHist(dir string) *hostHist {
	hh := &hostHist{h: map[string]*hostSeries{}, saved: time.Now()}
	if dir == "" {
		return hh
	}
	hh.file = filepath.Join(dir, "hosts.json")
	b, err := os.ReadFile(hh.file)
	if err != nil {
		return hh
	}
	var f map[string][2][][]float64
	if json.Unmarshal(b, &f) != nil {
		return hh
	}
	for name, two := range f {
		s := hh.series(name)
		for i, m := range []map[int64]*hostBucket{s.fine, s.coarse} {
			for _, r := range two[i] {
				if len(r) == hostVals+1 {
					nb := newHostBucket()
					nb.add([hostVals]float64(r[1:]))
					m[int64(r[0])] = nb
				}
			}
		}
	}
	return hh
}

func (hh *hostHist) series(name string) *hostSeries {
	s := hh.h[name]
	if s == nil {
		s = &hostSeries{fine: map[int64]*hostBucket{}, coarse: map[int64]*hostBucket{}, rate: [2]float64{-1, -1}}
		hh.h[name] = s
	}
	return s
}

func hostBump(m map[int64]*hostBucket, at int64, v [hostVals]float64, oldest int64) {
	b := m[at]
	if b == nil {
		b = newHostBucket()
		m[at] = b
		for k := range m {
			if k < oldest {
				delete(m, k)
			}
		}
	}
	b.add(v)
}

func (hh *hostHist) add(name string, r Host, now time.Time) {
	hh.mu.Lock()
	defer hh.mu.Unlock()
	s := hh.series(name)
	dt := now.Sub(s.at).Seconds()
	if dt < 1 {
		return // two readers at once: too short for a rate
	}
	s.rate = [2]float64{-1, -1}
	if !s.at.IsZero() && dt < 180 && r.NetRx >= s.rx && r.NetTx >= s.tx && s.rx >= 0 && s.tx >= 0 { // smaller = it restarted
		s.rate = [2]float64{(r.NetRx - s.rx) / dt, (r.NetTx - s.tx) / dt}
	}
	s.at, s.rx, s.tx = now, r.NetRx, r.NetTx
	v := [hostVals]float64{r.CPUPct, r.MemPct, r.SwapPct, r.DiskPct, s.rate[0], s.rate[1]}
	hostBump(s.fine, now.Truncate(time.Minute).Unix(), v, now.Add(-hostFine).Unix())
	hostBump(s.coarse, now.Truncate(halfHour).Unix(), v, now.Add(-hostCoarse).Unix())
	if hh.file != "" && now.Sub(hh.saved) > 5*time.Minute { // a restart loses 5 minutes at most
		hh.saved = now
		hh.saveLocked(now)
	}
}

func (hh *hostHist) saveLocked(now time.Time) {
	f := map[string][2][][]float64{}
	for name, s := range hh.h {
		two := [2][][]float64{hostRows(s.fine, now.Add(-hostFine).Unix(), 60), hostRows(s.coarse, now.Add(-hostCoarse).Unix(), 1800)}
		if len(two[0])+len(two[1]) == 0 {
			delete(hh.h, name) // a server removed 30 days ago
			continue
		}
		f[name] = two
	}
	b, _ := json.Marshal(f)
	if os.WriteFile(hh.file+".tmp", b, 0o600) == nil {
		atomicReplace(hh.file+".tmp", hh.file)
	}
}

// hostRows is the buckets since FROM as [unix, values...], averaged over STEP seconds, oldest first.
func hostRows(m map[int64]*hostBucket, from, step int64) [][]float64 {
	bs := map[int64]*hostBucket{}
	for t, b := range m {
		if t < from {
			continue
		}
		k := t / step * step
		if bs[k] == nil {
			bs[k] = newHostBucket()
		}
		bs[k].add(b.v)
	}
	out := make([][]float64, 0, len(bs))
	for t, b := range bs {
		r := []float64{float64(t)}
		for _, x := range b.v {
			r = append(r, math.Round(x*10)/10)
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i][0] < out[j][0] })
	return out
}

// apiHosts: GET hosts?h=1|24|168|720, every server's history (key "here" or its address) and its speed now.
func (s *Server) apiHosts(c *call) {
	h := 24
	fmt.Sscan(c.r.URL.Query().Get("h"), &h)
	step, ok := map[int]int64{1: 60, 24: 300, 168: 1800, 720: 7200}[h]
	if !ok {
		c.fail(http.StatusBadRequest, "h is 1, 24, 168 or 720")
		return
	}
	from := time.Now().Add(-time.Duration(h) * time.Hour).Unix()
	rows, now := map[string][][]float64{}, map[string][2]float64{}
	s.hh.mu.Lock()
	for name, x := range s.hh.h {
		m := x.fine
		if h > 24 {
			m = x.coarse
		}
		rows[name], now[name] = hostRows(m, from, step), x.rate
	}
	s.hh.mu.Unlock()
	c.ok(map[string]any{"h": h, "step": step, "hosts": rows, "now": now})
}

func (s *Server) apiProcs(c *call) { c.ok(s.be.Procs()) }

func (s *Server) apiKharejProcs(c *call) {
	if p, ok := s.kharejDo(c, "", c.arg[0], "host.procs", nil); ok {
		c.ok(p)
	}
}
