package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

func TestBridgeBidirectional(t *testing.T) {
	// Target TCP server: reads client request until half-close EOF, echoes it back with a trailer, then closes.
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

	tun := newMultiRig(t, 1, 0, newAllow(strconv.Itoa(echoPort), ""))
	st, err := tun.pick().OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(echoPort))
	if _, err := st.Write(hdr[:]); err != nil {
		t.Fatal(err)
	}

	// Local TCP socket pair so bridge exercises real *net.TCPConn CloseWrite half-close.
	cliLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cliLn.Close()

	// Standard Dial to cliLn in goroutine; Accept gives server-side *net.TCPConn for bridge.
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

	payload := bytes.Repeat([]byte("wattun-phase2-bridge-"), 2048)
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
