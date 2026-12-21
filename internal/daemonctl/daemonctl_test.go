package daemonctl

import (
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestEnabledStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	got, err := LoadEnabled(dir)
	if err != nil || got != nil {
		t.Fatalf("missing file: got=%v err=%v", got, err)
	}
	if err := SaveEnabled(dir, []string{"zeta", "alpha", "zeta", "  "}); err != nil {
		t.Fatal(err)
	}
	got, err = LoadEnabled(dir)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"alpha", "zeta"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("LoadEnabled = %v, want %v", got, want)
	}
	if err := SetEnabled(dir, "beta", true); err != nil {
		t.Fatal(err)
	}
	if err := SetEnabled(dir, "alpha", false); err != nil {
		t.Fatal(err)
	}
	got, err = LoadEnabled(dir)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"beta", "zeta"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("after SetEnabled = %v, want %v", got, want)
	}
	if err := SetEnabled(dir, "../escape", true); err == nil {
		t.Fatal("expected error for invalid tunnel name")
	}
	if err := os.WriteFile(filepath.Join(dir, ".daemon-enabled"), []byte("# comment\nir-1\n\nbad/name\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEnabled(dir); err == nil {
		t.Fatal("expected error for invalid line in .daemon-enabled")
	}
}

type fakeAPI struct {
	tunnels map[string]TunnelStatus
	reloads int
	logs    map[string][]string
}

func (f *fakeAPI) Health() HealthInfo {
	run := 0
	for _, s := range f.tunnels {
		if s.State == "active" {
			run++
		}
	}
	return HealthInfo{Version: "5.0.0-phase3", PID: 42, UptimeSec: 100, Tunnels: len(f.tunnels), Running: run}
}

func (f *fakeAPI) Tunnels() map[string]TunnelStatus {
	out := make(map[string]TunnelStatus, len(f.tunnels))
	for k, v := range f.tunnels {
		out[k] = v
	}
	return out
}

func (f *fakeAPI) Start(name string) error {
	st := f.tunnels[name]
	st.Name = name
	st.State = "active"
	f.tunnels[name] = st
	return nil
}

func (f *fakeAPI) Stop(name string) error {
	st := f.tunnels[name]
	st.Name = name
	st.State = "inactive"
	f.tunnels[name] = st
	return nil
}

func (f *fakeAPI) Restart(name string) error {
	st := f.tunnels[name]
	st.Name = name
	st.State = "active"
	st.Restarts++
	f.tunnels[name] = st
	return nil
}

func (f *fakeAPI) Enable(name string, now bool) error {
	st := f.tunnels[name]
	st.Name = name
	st.Enabled = true
	if now {
		st.State = "active"
	}
	f.tunnels[name] = st
	return nil
}

func (f *fakeAPI) Disable(name string, now bool) error {
	st := f.tunnels[name]
	st.Name = name
	st.Enabled = false
	if now {
		st.State = "inactive"
	}
	f.tunnels[name] = st
	return nil
}

func (f *fakeAPI) Reload() error {
	f.reloads++
	return nil
}

func (f *fakeAPI) Logs(name string, n int) ([]string, error) {
	ls, ok := f.logs[name]
	if !ok {
		return nil, fmt.Errorf("unknown tunnel %s", name)
	}
	if n > 0 && len(ls) > n {
		return ls[len(ls)-n:], nil
	}
	return ls, nil
}

func TestHandlerClientRoundTrip(t *testing.T) {
	api := &fakeAPI{
		tunnels: map[string]TunnelStatus{
			"t.1": {Name: "t.1", State: "inactive", Enabled: false},
		},
		logs: map[string][]string{"t.1": {"line1", "line2", "line3"}},
	}
	srv := httptest.NewServer(NewHandler(api))
	defer srv.Close()

	cl := NewClientWithHTTP(srv.URL, srv.Client())
	h, err := cl.Health()
	if err != nil {
		t.Fatal(err)
	}
	if h.Tunnels != 1 || h.Running != 0 || h.Version != "5.0.0-phase3" {
		t.Fatalf("unexpected health: %+v", h)
	}
	if err := cl.Enable("t.1", true); err != nil {
		t.Fatal(err)
	}
	ts, err := cl.Tunnels()
	if err != nil {
		t.Fatal(err)
	}
	if !ts["t.1"].Enabled || ts["t.1"].State != "active" {
		t.Fatalf("unexpected tunnel state after Enable(now=true): %+v", ts["t.1"])
	}
	if err := cl.Restart("t.1"); err != nil {
		t.Fatal(err)
	}
	if api.tunnels["t.1"].Restarts != 1 {
		t.Fatalf("expected restart count 1, got %d", api.tunnels["t.1"].Restarts)
	}
	if err := cl.Stop("t.1"); err != nil {
		t.Fatal(err)
	}
	if err := cl.Disable("t.1", false); err != nil {
		t.Fatal(err)
	}
	if err := cl.Reload(); err != nil || api.reloads != 1 {
		t.Fatalf("reload failed: err=%v reloads=%d", err, api.reloads)
	}
	lines, err := cl.Logs("t.1", 2)
	if err != nil || !reflect.DeepEqual(lines, []string{"line2", "line3"}) {
		t.Fatalf("Logs = %v err=%v", lines, err)
	}
	if _, err := cl.Logs("missing", 10); err == nil {
		t.Fatal("expected error for missing tunnel logs")
	}
}
