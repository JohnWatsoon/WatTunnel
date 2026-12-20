package wat

import (
	"bufio"
	"context"
	crand "crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// A small RFC 6455 implementation, just enough to carry the pool's byte stream through a CDN: binary frames only,
// client frames masked, ping answered, close honoured. wsConn is a net.Conn whose Write is one binary frame and whose
// Read walks the payload of incoming data frames, so the tcp pool runs on it unchanged.

const (
	wsGUID     = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	wsMaxFrame = 4 << 20
	// wsFrameBuf fits a full poolBufSize (64 KB) flush plus the 14-byte RFC 6455 header/mask so full-batch flushes
	// never miss the pool by 8 bytes.
	wsFrameBuf = poolBufSize + 16
)

var wsBufPool = sync.Pool{New: func() any { return new([wsFrameBuf]byte) }}

type wsConn struct {
	net.Conn
	br     *bufio.Reader
	client bool
	wmu    sync.Mutex
	left   int64 // payload bytes still unread in the current data frame
	masked bool
	key    [4]byte
	kpos   int
	once   sync.Once
	rng    *mrand.ChaCha8 // client masking key CSPRNG, seeded once from crypto/rand (guarded by wmu)
}

func newWSConn(c net.Conn, br *bufio.Reader, client bool) *wsConn {
	w := &wsConn{Conn: c, br: br, client: client}
	if client {
		var seed [32]byte
		_, _ = crand.Read(seed[:])
		w.rng = mrand.NewChaCha8(seed)
	}
	return w
}

// wsMask XORs b with the masking key, starting at key position pos (RFC 6455 5.3), eight bytes at a time.
func wsMask(b []byte, key [4]byte, pos int) {
	var k8 [8]byte
	for i := range k8 {
		k8[i] = key[(pos+i)&3]
	}
	kw := binary.LittleEndian.Uint64(k8[:])
	i := 0
	for ; i+8 <= len(b); i += 8 {
		binary.LittleEndian.PutUint64(b[i:], binary.LittleEndian.Uint64(b[i:])^kw)
	}
	for ; i < len(b); i++ {
		b[i] ^= k8[i&7]
	}
}

// wsMaskCopy copies src into dst while XORing with the 4-byte masking key in a single 8-byte-wide pass,
// cutting memory traffic in half compared to copy() followed by wsMask().
func wsMaskCopy(dst, src []byte, key [4]byte) {
	var k8 [8]byte
	copy(k8[:4], key[:])
	copy(k8[4:], key[:])
	kw := binary.LittleEndian.Uint64(k8[:])
	i := 0
	for ; i+8 <= len(src); i += 8 {
		binary.LittleEndian.PutUint64(dst[i:], binary.LittleEndian.Uint64(src[i:])^kw)
	}
	for ; i < len(src); i++ {
		dst[i] = src[i] ^ key[i&3]
	}
}

func (w *wsConn) writeFrame(op byte, p []byte) error {
	w.wmu.Lock()
	defer w.wmu.Unlock()
	return w.writeFrameLocked(op, p)
}

func (w *wsConn) writeFrameLocked(op byte, p []byte) error {
	var hdr [14]byte
	hdr[0] = 0x80 | op
	n := 2
	switch l := len(p); {
	case l < 126:
		hdr[1] = byte(l)
	case l < 1<<16:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:], uint16(l))
		n = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:], uint64(l))
		n = 10
	}
	// Unmasked server frame over plain TCP: writev directly without copying the payload or touching a staging buffer.
	if !w.client {
		if tc, isTCP := w.Conn.(*net.TCPConn); isTCP {
			return writeWSTCP(tc, hdr[:n], p)
		}
	}
	need := n + len(p)
	if w.client {
		need += 4
	}
	var pooled *[wsFrameBuf]byte
	var buf []byte
	if need <= wsFrameBuf {
		pooled = wsBufPool.Get().(*[wsFrameBuf]byte)
		buf = pooled[:need]
	} else {
		buf = make([]byte, need)
	}
	copy(buf, hdr[:n])
	body := buf[n:]
	if w.client {
		buf[1] |= 0x80
		var k [4]byte
		if w.rng != nil {
			binary.LittleEndian.PutUint32(k[:], uint32(w.rng.Uint64()))
		} else {
			_, _ = crand.Read(k[:])
		}
		copy(body, k[:])
		wsMaskCopy(body[4:4+len(p)], p, k)
	} else {
		copy(body, p)
	}
	_, err := w.Conn.Write(buf)
	if pooled != nil {
		wsBufPool.Put(pooled)
	}
	return err
}

type wsVecScratch struct {
	h    [14]byte
	bufs net.Buffers
	iovs [2][]byte
}

var wsVecPool = sync.Pool{New: func() any { return new(wsVecScratch) }}

func writeWSTCP(tc *net.TCPConn, hdr, p []byte) error {
	sc := wsVecPool.Get().(*wsVecScratch)
	n := copy(sc.h[:], hdr)
	sc.iovs[0] = sc.h[:n]
	sc.iovs[1] = p
	sc.bufs = net.Buffers(sc.iovs[:])
	_, err := sc.bufs.WriteTo(tc)
	sc.iovs[1] = nil
	sc.bufs = nil
	wsVecPool.Put(sc)
	return err
}

func (w *wsConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := w.writeFrame(2, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// nextFrame reads frame headers until a data frame with payload starts; control frames are handled on the way.
func (w *wsConn) nextFrame() error {
	for {
		var h [2]byte
		if _, err := io.ReadFull(w.br, h[:]); err != nil {
			return err
		}
		op, masked, l := h[0]&0x0f, h[1]&0x80 != 0, int64(h[1]&0x7f)
		switch l {
		case 126:
			var b [2]byte
			if _, err := io.ReadFull(w.br, b[:]); err != nil {
				return err
			}
			l = int64(binary.BigEndian.Uint16(b[:]))
		case 127:
			var b [8]byte
			if _, err := io.ReadFull(w.br, b[:]); err != nil {
				return err
			}
			u := binary.BigEndian.Uint64(b[:])
			if u > wsMaxFrame {
				return errors.New("ws: frame too large")
			}
			l = int64(u)
		}
		if l > wsMaxFrame || (op >= 8 && l > 125) {
			return errors.New("ws: bad frame size")
		}
		var key [4]byte
		if masked {
			if _, err := io.ReadFull(w.br, key[:]); err != nil {
				return err
			}
		}
		if op == 0 || op == 1 || op == 2 { // continuation/text/binary: all payload to the stream
			if l == 0 {
				continue
			}
			w.left, w.masked, w.key, w.kpos = l, masked, key, 0
			return nil
		}
		pl := make([]byte, l)
		if _, err := io.ReadFull(w.br, pl); err != nil {
			return err
		}
		if masked {
			for i := range pl {
				pl[i] ^= key[i&3]
			}
		}
		switch op {
		case 8:
			w.writeFrame(8, pl)
			return io.EOF
		case 9:
			if err := w.writeFrame(10, pl); err != nil {
				return err
			}
		case 10: // pong
		default:
			return fmt.Errorf("ws: unknown opcode %d", op)
		}
	}
}

func (w *wsConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if w.left == 0 {
		if err := w.nextFrame(); err != nil {
			return 0, err
		}
	}
	if int64(len(p)) > w.left {
		p = p[:w.left]
	}
	n, err := w.br.Read(p)
	if w.masked {
		wsMask(p[:n], w.key, w.kpos)
		w.kpos += n
	}
	w.left -= int64(n)
	return n, err
}

func (w *wsConn) Close() error {
	w.once.Do(func() {
		if w.wmu.TryLock() {
			w.Conn.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
			_ = w.writeFrameLocked(8, []byte{0x03, 0xe8}) // 1000 normal closure, best effort
			w.wmu.Unlock()
		}
	})
	return w.Conn.Close()
}

func wsAccept(key string) string {
	h := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

const wsUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"

// wsClientHandshake upgrades an established connection. host is the Host header, headers are extra request headers.
func wsClientHandshake(ctx context.Context, c net.Conn, host, path string, secure bool, headers map[string]string) (*wsConn, error) {
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
		defer c.SetDeadline(time.Time{})
	}
	var kb [16]byte
	crand.Read(kb[:])
	key := base64.StdEncoding.EncodeToString(kb[:])
	for k, v := range headers {
		if strings.ContainsAny(k+v, "\r\n") {
			return nil, errors.New("ws: bad header")
		}
	}
	// The request of a browser (Chrome's header set and order), so a plain-text ws tunnel does not stand out by a bare
	// header set with no User-Agent (3.0.1). A header the caller gives (-header) replaces the default of the same name.
	var sb strings.Builder
	used := map[string]bool{}
	hdr := func(k, v string) {
		for ck, cv := range headers {
			if strings.EqualFold(ck, k) {
				v, used[ck] = cv, true
			}
		}
		fmt.Fprintf(&sb, "%s: %s\r\n", k, v)
	}
	fmt.Fprintf(&sb, "GET %s HTTP/1.1\r\n", path)
	hdr("Host", host)
	hdr("Connection", "Upgrade")
	hdr("Pragma", "no-cache")
	hdr("Cache-Control", "no-cache")
	hdr("User-Agent", wsUserAgent)
	hdr("Upgrade", "websocket")
	scheme := "http" // a browser page opens ws:// from an http:// page, wss:// from https://
	if secure {
		scheme = "https"
	}
	hdr("Origin", scheme+"://"+host)
	hdr("Sec-WebSocket-Version", "13")
	hdr("Sec-WebSocket-Extensions", "permessage-deflate; client_max_window_bits")
	hdr("Accept-Encoding", "gzip, deflate, br")
	hdr("Accept-Language", "en-US,en;q=0.9")
	hdr("Sec-WebSocket-Key", key)
	for k, v := range headers {
		if !used[k] {
			fmt.Fprintf(&sb, "%s: %s\r\n", k, v)
		}
	}
	sb.WriteString("\r\n")
	if _, err := io.WriteString(c, sb.String()); err != nil {
		return nil, err
	}
	// 4 KB reader (matching wsServerUpgrade's net/http reader): poolConn.fill always passes >= 16 KB slices to Read,
	// so bufio.Reader bypasses its internal buffer and reads payload straight into the slab while saving 60 KB/conn.
	br := bufio.NewReaderSize(c, 4<<10)
	resp, err := http.ReadResponse(br, &http.Request{Method: "GET"})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 101 || resp.Header.Get("Sec-WebSocket-Accept") != wsAccept(key) {
		return nil, fmt.Errorf("ws: handshake refused (%s)", resp.Status)
	}
	// The request offers permessage-deflate like Chrome does, but frames are never compressed here: a peer that agreed
	// to it would send frames this reader cannot decode, so fail the dial instead of corrupting the stream (3.0.2).
	if resp.Header.Get("Sec-WebSocket-Extensions") != "" {
		return nil, errors.New("ws: peer negotiated a websocket extension, which is not supported")
	}
	return newWSConn(c, br, true), nil
}

// wsServerUpgrade hijacks r into a websocket; false means "not a websocket request" and nothing was written.
func wsServerUpgrade(w http.ResponseWriter, r *http.Request) (*wsConn, bool) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if r.Method != "GET" || key == "" || r.Header.Get("Sec-WebSocket-Version") != "13" ||
		!strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
		!strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") {
		return nil, false
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, false
	}
	c, rw, err := hj.Hijack()
	if err != nil {
		return nil, false
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = fmt.Fprintf(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", wsAccept(key))
	c.SetDeadline(time.Time{})
	if err != nil {
		c.Close()
		return nil, true
	}
	return newWSConn(c, rw.Reader, false), true
}
