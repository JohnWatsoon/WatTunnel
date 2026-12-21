package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/JohnWatsoon/WatTunnel/internal/sysutil"
	"github.com/JohnWatsoon/WatTunnel/wat"
)

// The cockpit's way into a running client unit (Handoff 4, R1): the unit owns the ONE scepter stream its session
// allows (sid 0), and a local unix socket lets the manager run commands over it. The old path started a
// second, one-shot tunnel per command: a new session handshake per click, and on a reverse pool carrier the
// one-shot had to bind the listen port the running unit already holds, so it could never work there.

// scepterSockPath delegates to internal/sysutil so wattun and wattund derive the exact same path.
func scepterSockPath(cfgPath string) string {
	return sysutil.ScepterSockPath(cfgPath)
}

// scepterHub serializes every scepter call of this client unit over one ScepterClient: the keep-alive ping and
// the manager's socket requests share the reserved stream, and the client's decoder is single-reader.
type scepterHub struct {
	mu      sync.Mutex
	dial    func() (*wat.ScepterClient, error)
	c       *wat.ScepterClient
	up      bool      // last known channel state, for one log line per change
	lost    time.Time // when the last client was aborted: Kharej drops sid 0 for a short while after (wat.ScepterTomb)
	noHello bool      // the last hello got no answer: wait out an old exit server's long tombstone (oldScepterTomb)
	logf    func(string, ...any)
	onNew   func(*wat.ScepterClient) // a fresh client (after the hello): the claim store hooks in here
}

// oldScepterTomb outlasts the 2-minute sid-0 tombstone of exit servers before 4.1.2.
const oldScepterTomb = 125 * time.Second

func (h *scepterHub) callRaw(cmd string, args map[string]any, id string, w io.Writer) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.c == nil {
		if h.noHello && time.Since(h.lost) < oldScepterTomb {
			// an exit server before 4.1.2 tombstones sid 0 for 2 min after every reset: a hello inside that
			// window is dropped and its reset renews it, so the channel would never come back
			return wat.CodeInternal, wat.ErrScepterNoHello
		}
		if w := wat.ScepterTomb - time.Since(h.lost); w > 0 {
			time.Sleep(w) // a hello inside the window is dropped and costs the full 30 s hello timeout
		}
		c, err := h.dial()
		if err != nil {
			if c != nil {
				c.Abort()
				h.lost = time.Now()
			}
			if h.noHello = errors.Is(err, wat.ErrScepterNoHello); h.noHello {
				h.lost = time.Now()
			}
			h.mark(false, err)
			return wat.CodeInternal, err
		}
		h.c, h.noHello = c, false
		if h.onNew != nil {
			h.onNew(c)
		}
	}
	code, err := h.c.CallRaw(cmd, args, id, w)
	if err != nil {
		h.c.Abort()
		h.c, h.lost = nil, time.Now()
		h.mark(false, err)
		return code, err
	}
	h.mark(true, nil)
	return code, nil
}

func (h *scepterHub) mark(up bool, err error) {
	if up == h.up {
		return
	}
	h.up = up
	if up {
		h.logf("scepter: channel up")
	} else {
		h.logf("scepter: channel down (%v); the tunnel keeps running", err)
	}
}

// keepAlive pings every 30 s: it keeps the channel warm and re-dials after a session or channel drop.
func (h *scepterHub) keepAlive(done <-chan struct{}) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		default:
		}
		h.callRaw("scepter.ping", nil, "", io.Discard)
		select {
		case <-done:
			return
		case <-t.C:
		}
	}
}

// scepterSockReq is one socket request: the -scepter-call contract (cmd, args, optional id for retries).
type scepterSockReq struct {
	Cmd  string         `json:"cmd"`
	Args map[string]any `json:"args,omitempty"`
	ID   string         `json:"id,omitempty"`
}

// scepterSockErr is the line the socket writes instead of an answer when the channel failed; -scepter-call
// turns it into its exit 1 + stderr (the manager's transport-failure contract).
type scepterSockErr struct {
	Err string `json:"transport_error"`
}

// serveScepterSock listens on path (mode 0600) and answers one request per connection.
func serveScepterSock(path string, h *scepterHub) (io.Closer, error) {
	_ = os.Remove(path) // a stale socket from a killed unit
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	// the config dir is 0700 already; 0600 on the socket is the second fence (Windows dev boxes cannot chmod one)
	if err := os.Chmod(path, 0o600); err != nil && runtime.GOOS != "windows" {
		l.Close()
		return nil, err
	}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go serveScepterConn(conn, h)
		}
	}()
	return l, nil
}

func serveScepterConn(conn net.Conn, h *scepterHub) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(6 * time.Minute)) // a call waits behind a few others; an auto create alone takes up to 4 min (wat.ScepterCallWait)
	br := bufio.NewReaderSize(conn, 64<<10)
	line, err := br.ReadSlice('\n')
	if err != nil {
		return
	}
	var req scepterSockReq
	if json.Unmarshal(line, &req) != nil || req.Cmd == "" {
		json.NewEncoder(conn).Encode(scepterSockErr{"bad request"})
		return
	}
	var out strings.Builder // buffered: a transport error must not leave a half answer behind it
	if _, err := h.callRaw(req.Cmd, req.Args, req.ID, &out); err != nil && out.Len() == 0 {
		json.NewEncoder(conn).Encode(scepterSockErr{err.Error()})
		return
	}
	io.WriteString(conn, out.String())
}

// keepClaim stores the credential a hello handed out (the claim of the token bootstrap).
func keepClaim(path string, c *wat.ScepterClient, logf func(string, ...any)) {
	line, _ := c.Hello["claim"].(string)
	if line == "" {
		return
	}
	if path == "" {
		logf("scepter: claimed the pairing, but this run has no config dir to keep it in; the next start cannot prove it")
		return
	}
	if err := addClaim(path, line); err != nil {
		logf("scepter: claimed the pairing but storing it in %s failed: %v", path, err)
		return
	}
	logf("scepter: paired — this entry server now holds its own credential (%s); the token alone no longer manages the exit server", path)
}

// errNoSock delegates to sysutil.ErrNoSock.
var errNoSock = sysutil.ErrNoSock

// scepterCallSock runs one command through a running unit's socket and copies the answer lines to w.
func scepterCallSock(path, cmd string, args map[string]any, id string, w io.Writer) error {
	return sysutil.CallScepterSock(path, cmd, args, id, w)
}

// startScepterClient wires a paired client unit: the hub, its keep-alive and (with a config file) the socket.
// Every dial proves the token bootstrap AND every credential this box claimed before; a claim answered in the
// hello is stored for the next dial (Handoff 4 R2).
func startScepterClient(tun *tunnel, cfgPath string, tokBoot *wat.PairingConfig) *scepterHub {
	h, _ := startScepterClientCtx(context.Background(), tun, cfgPath, tokBoot, log.Printf)
	return h
}

func startScepterClientCtx(ctx context.Context, tun *tunnel, cfgPath string, tokBoot *wat.PairingConfig, logf func(string, ...any)) (*scepterHub, io.Closer) {
	if logf == nil {
		logf = log.Printf
	}
	cp := claimsPath(cfgPath)
	h := &scepterHub{
		dial: func() (*wat.ScepterClient, error) {
			return wat.DialScepter(tun.pick(), clientExtraProofs(cp, tokBoot)...)
		},
		logf:  logf,
		onNew: func(c *wat.ScepterClient) { keepClaim(cp, c, logf) },
	}
	go h.keepAlive(ctx.Done())
	var sock io.Closer
	if cfgPath != "" {
		p := scepterSockPath(cfgPath)
		var err error
		if sock, err = serveScepterSock(p, h); err != nil {
			logf("scepter: control socket %s: %v (the cockpit falls back to a one-shot dial)", p, err)
		}
	}
	return h, sock
}
