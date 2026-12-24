package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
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

func TestBridgeBidirectional(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port
	trailer := []byte("--echo-done--")

	go func() {
		conn, err := echoLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		req, _ := io.ReadAll(conn)
		_, _ = conn.Write(append(req, trailer...))
	}()

	tun := newMultiRig(t, 1, 0, newAllow(t.Context(), strconv.Itoa(echoPort), "", nil))
	st, err := tun.pick().OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(echoPort))
	if _, err := st.Write(hdr[:]); err != nil {
		t.Fatal(err)
	}

	cliLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cliLn.Close()

	clientDone := make(chan net.Conn, 1)
	go func() {
		c, err := net.Dial("tcp", cliLn.Addr().String())
		if err != nil {
			t.Error(err)
			return
		}
		clientDone <- c
	}()
	srvConn, err := cliLn.Accept()
	if err != nil {
		t.Fatal(err)
	}
	cliConn := <-clientDone
	defer cliConn.Close()

	ps := newRegistry().get("c", echoPort)
	bridgeDone := make(chan struct{})
	go func() {
		defer close(bridgeDone)
		bridge(srvConn, st, fmt.Sprintf("test:%d", echoPort), ps, false)
	}()

	payload := bytes.Repeat([]byte("wattun-bridge-test-"), 2048)
	if _, err := cliConn.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := cliConn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(cliConn)
	if err != nil {
		t.Fatal(err)
	}
	want := append(append([]byte{}, payload...), trailer...)
	if !bytes.Equal(got, want) {
		t.Fatalf("echo mismatch: got %d bytes, want %d", len(got), len(want))
	}

	select {
	case <-bridgeDone:
	case <-time.After(5 * time.Second):
		t.Fatal("bridge did not finish after EOF")
	}
	if ps.bytesUp.Load() != int64(len(payload)) {
		t.Fatalf("bytesUp=%d, want %d", ps.bytesUp.Load(), len(payload))
	}
	if ps.bytesDown.Load() != int64(len(want)) {
		t.Fatalf("bytesDown=%d, want %d", ps.bytesDown.Load(), len(want))
	}
}

func TestRegistryTickZeroAllocReuse(t *testing.T) {
	r := newRegistry()
	p := r.get("s", 8080)
	p.add(true, 1000)
	p.add(false, 2000)

	r.tick()
	if got := p.rateUp.Load(); got != 1000 {
		t.Fatalf("tick1 rateUp=%d, want 1000", got)
	}
	if got := p.peakDown.Load(); got != 2000 {
		t.Fatalf("tick1 peakDown=%d, want 2000", got)
	}
	cap0 := cap(r.tickBuf)
	if cap0 < 1 {
		t.Fatalf("expected tickBuf cap >= 1, got %d", cap0)
	}
	if r.tickBuf[:cap0][0] != nil {
		t.Fatal("expected tickBuf elements cleared after tick")
	}

	p.add(true, 400)
	r.tick()
	if got := p.rateUp.Load(); got != 400 {
		t.Fatalf("tick2 rateUp=%d, want 400", got)
	}
	if got := p.peakUp.Load(); got != 1000 {
		t.Fatalf("tick2 peakUp=%d, want 1000", got)
	}
	if cap(r.tickBuf) != cap0 {
		t.Fatalf("expected tickBuf capacity reused (%d -> %d)", cap0, cap(r.tickBuf))
	}
	if r.tickBuf[:cap0][0] != nil {
		t.Fatal("expected tickBuf elements cleared after second tick")
	}
}
