package main

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/JohnWatsoon/WatTunnel/wat"
)

func testLoopbackStreamPair(t *testing.T) (*wat.Stream, *wat.Stream) {
	t.Helper()
	key := []byte("bridge-halfclose-test-key-32byte")
	srvRaw, err := wat.NewUDPServer("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := wat.NewServer(wat.Config{Key: key}, srvRaw)
	t.Cleanup(func() { srv.Close() })

	cliIO, err := wat.NewUDPClient(srvRaw.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cli, err := wat.NewSession(wat.Config{Key: key}, cliIO)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cli.Close() })

	srvStCh := make(chan *wat.Stream, 1)
	go func() {
		sess, ok := <-srv.New
		if !ok {
			return
		}
		st, err := sess.Accept()
		if err == nil {
			srvStCh <- st
		}
	}()
	cliSt, err := cli.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cliSt.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	select {
	case srvSt := <-srvStCh:
		var buf [2]byte
		if _, err := io.ReadFull(srvSt, buf[:]); err != nil {
			t.Fatal(err)
		}
		return cliSt, srvSt
	case <-time.After(3 * time.Second):
		t.Fatal("timed out opening test stream pair")
		return nil, nil
	}
}

func testTCPConnPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c2 := <-accepted
	t.Cleanup(func() { c1.Close(); c2.Close() })
	return c1.(*net.TCPConn), c2.(*net.TCPConn)
}

// 4.6.5: a silent half-closed connection (user or backend sent FIN, other side never closes) must be reaped
// after bridgeHalfClose instead of holding a publicConns slot forever; an active half-closed transfer resets
// the timer and completes intact.
func TestBridgeHalfCloseReapsZombieAndKeepsActive(t *testing.T) {
	oldHC := bridgeHalfClose
	bridgeHalfClose = 120 * time.Millisecond
	t.Cleanup(func() { bridgeHalfClose = oldHC })

	// Case 1: peer TCP side sends FIN (c->st EOF), remote stream stays silent -> reaped promptly.
	t.Run("reap_after_tcp_eof", func(t *testing.T) {
		cliSt, srvSt := testLoopbackStreamPair(t)
		defer srvSt.Reset()
		localBridge, userPeer := testTCPConnPair(t)
		ps := &portStat{port: 9001}
		done := make(chan struct{})
		go func() {
			bridge(localBridge, cliSt, "test-tcp-eof", ps, false)
			close(done)
		}()
		_ = userPeer.CloseWrite()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("bridge leaked half-closed zombie after TCP CloseWrite")
		}
	})

	// Case 2: remote stream sends FIN (st->c EOF), local TCP peer stays silent -> reaped promptly.
	t.Run("reap_after_stream_eof", func(t *testing.T) {
		cliSt, srvSt := testLoopbackStreamPair(t)
		localBridge, userPeer := testTCPConnPair(t)
		defer userPeer.Close()
		ps := &portStat{port: 9002}
		done := make(chan struct{})
		go func() {
			bridge(localBridge, cliSt, "test-stream-eof", ps, false)
			close(done)
		}()
		_ = srvSt.CloseWrite()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("bridge leaked half-closed zombie after stream CloseWrite")
		}
	})

	// Case 3: active half-closed download (client sent FIN, server streams chunks every 40 ms for 280 ms > 120 ms)
	// must NOT be cut early and must deliver every byte.
	t.Run("keeps_active_half_closed_download", func(t *testing.T) {
		cliSt, srvSt := testLoopbackStreamPair(t)
		localBridge, userPeer := testTCPConnPair(t)
		ps := &portStat{port: 9003}
		done := make(chan struct{})
		go func() {
			bridge(localBridge, cliSt, "test-active-hc", ps, false)
			close(done)
		}()
		_ = userPeer.CloseWrite()
		go func() {
			for i := 0; i < 7; i++ {
				time.Sleep(40 * time.Millisecond)
				_, _ = srvSt.Write([]byte("chunk!"))
			}
			_ = srvSt.CloseWrite()
		}()
		got, err := io.ReadAll(userPeer)
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if len(got) != 42 {
			t.Fatalf("half-closed active download got %d bytes, want 42", len(got))
		}
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("bridge did not finish after active half-closed download completed")
		}
	})
}
