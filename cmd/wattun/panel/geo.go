package panel

// Where the servers are, for the overview map. The binary asks a public IP-location service (through the update
// proxy) once per address and keeps the answer in geo.json; the page then fits the map around the real points.

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Geo is one address's place. Zero Lat/Lon with an empty CC means unknown.
type Geo struct {
	Lat  float64 `json:"lat"`
	Lon  float64 `json:"lon"`
	CC   string  `json:"cc"`             // ISO country code
	City string  `json:"city,omitempty"` // may be empty
}

type geoCache struct {
	mu    sync.Mutex
	m     map[string]Geo
	tried map[string]time.Time // last failed lookup, retried after 10 minutes
}

func (s *Server) geoFile() string { return filepath.Join(s.dataDir, "geo.json") }

func (s *Server) geoLoad() {
	s.geo.mu.Lock()
	defer s.geo.mu.Unlock()
	s.geo.m, s.geo.tried = map[string]Geo{}, map[string]time.Time{}
	if s.dataDir == "" {
		return
	}
	if b, err := os.ReadFile(s.geoFile()); err == nil {
		json.Unmarshal(b, &s.geo.m)
	}
}

// geoAll is the known places, keyed by address as the overview names it (host.ip, kharej[].host).
func (s *Server) geoAll() map[string]Geo {
	s.geo.mu.Lock()
	defer s.geo.mu.Unlock()
	out := make(map[string]Geo, len(s.geo.m))
	for k, v := range s.geo.m {
		out[k] = v
	}
	return out
}

// publicAddr: a name or a public IP worth asking about (private, loopback and empty are not).
func publicAddr(a string) bool {
	if a == "" {
		return false
	}
	ip := net.ParseIP(a)
	return ip == nil || !(ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified())
}

// geoRefresh looks up every address of this server and its Kharej servers that has no place yet in parallel,
// notifies open browser tabs as soon as any location resolves, and reports whether every known address is placed.
func (s *Server) geoRefresh(now time.Time) bool {
	selfIP := s.be.Host().IP
	want := []string{selfIP}
	s.khMu.Lock()
	for _, k := range s.kh {
		want = append(want, k.Host)
	}
	s.khMu.Unlock()
	seen := map[string]bool{}
	var todo []string
	for _, a := range want {
		if !publicAddr(a) || seen[a] {
			continue
		}
		seen[a] = true
		s.geo.mu.Lock()
		_, have := s.geo.m[a]
		last := s.geo.tried[a]
		s.geo.mu.Unlock()
		if have || (!last.IsZero() && now.Sub(last) < 30*time.Second) {
			continue
		}
		todo = append(todo, a)
	}
	changed := false
	if len(todo) > 0 {
		var wg sync.WaitGroup
		for _, a := range todo {
			wg.Add(1)
			go func(addr string) {
				defer wg.Done()
				g, err := s.be.Geo(addr)
				s.geo.mu.Lock()
				if err != nil || g.CC == "" {
					s.geo.tried[addr] = now
				} else {
					s.geo.m[addr] = g
					changed = true
				}
				s.geo.mu.Unlock()
			}(a)
		}
		wg.Wait()
	}
	if changed {
		if s.dataDir != "" {
			s.geo.mu.Lock()
			b, _ := json.Marshal(s.geo.m)
			s.geo.mu.Unlock()
			os.WriteFile(s.geoFile(), b, 0o600)
		}
		s.notifyOverview()
	}
	if selfIP == "" {
		return false // public IP still resolving on startup
	}
	s.geo.mu.Lock()
	defer s.geo.mu.Unlock()
	for a := range seen {
		if _, ok := s.geo.m[a]; !ok {
			return false
		}
	}
	return true
}

// pollGeo runs geoRefresh immediately on start, retries quickly while this server or any exit server has no
// place yet, wakes right away when a new exit server appears or a user visits, and idles at 2 minutes once placed.
func (s *Server) pollGeo(ctx context.Context) {
	fast := 0
	for {
		allPlaced := s.geoRefresh(time.Now())
		d := 2 * time.Minute
		if !allPlaced {
			fast++
			if fast <= 5 {
				d = 3 * time.Second
			} else {
				d = 15 * time.Second
			}
		} else {
			fast = 0
		}
		select {
		case <-ctx.Done():
			return
		case <-s.geoWake:
			fast = 0
		case <-time.After(d):
		}
	}
}
