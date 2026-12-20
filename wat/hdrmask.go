package wat

import (
	"crypto/sha256"
	"encoding/binary"
	"math/bits"
	"math/rand/v2"
	"time"
)

// Traffic shape (3.0.0). A session packet starts with its session id (constant for the whole session) and an explicit
// packet number (a counter) in clear, so a flow classifier sees 8 equal bytes in every datagram plus an increasing
// number behind them, whatever the carrier. maskHdr hides both: it XORs the 16 header bytes with a ChaCha20 keystream
// keyed from the PSK and seeded by the first 12 ciphertext bytes (like QUIC header protection), so every packet
// header looks random and differs from the last. The receiver cannot read the session id before unmasking, so the
// key is per PSK, not per session. Old peers send and expect the plain header: a receiver tries the plain header
// first (a known session id) and the masked one second, answers in the form it was addressed in, and a client that
// hears nothing flips between the two forms every few seconds until a packet authenticates (Session.timers).
//
// Padding and ping jitter change only sizes and timing: frPad is an ignorable frame placed last in packets that carry
// no stream data, and the idle keepalive interval is re-rolled around Config.PingEvery after every ping.

// hdrMaskKey derives the header-mask key from the PSK.
func hdrMaskKey(psk []byte) []byte {
	h := sha256.Sum256(append([]byte("wattun header mask v1\x00"), psk...))
	return h[:]
}

// hdrMaskWords holds the 8 little-endian uint32 words of a 32-byte header-mask key, precomputed once per session/server
// so every packet skips 8 binary.LittleEndian.Uint32 loads and key-length checks.
type hdrMaskWords [8]uint32

func newHdrMaskWords(key []byte) hdrMaskWords {
	var w hdrMaskWords
	if len(key) == 32 {
		w[0] = binary.LittleEndian.Uint32(key[0:4])
		w[1] = binary.LittleEndian.Uint32(key[4:8])
		w[2] = binary.LittleEndian.Uint32(key[8:12])
		w[3] = binary.LittleEndian.Uint32(key[12:16])
		w[4] = binary.LittleEndian.Uint32(key[16:20])
		w[5] = binary.LittleEndian.Uint32(key[20:24])
		w[6] = binary.LittleEndian.Uint32(key[24:28])
		w[7] = binary.LittleEndian.Uint32(key[28:32])
	}
	return w
}

// hdrKeystream is the mask for pkt's header, seeded by the 12 bytes after it (RFC 8439 ChaCha20 block 0, first 16 B).
// Computed directly in stack registers with no heap/cipher-struct setup per packet; wire-identical to chacha20.
func hdrKeystream(key, pkt []byte) (ks [hdrLen]byte, ok bool) {
	if len(key) != 32 || len(pkt) < hdrLen+12 {
		return ks, false
	}
	w := newHdrMaskWords(key)
	return hdrKeystreamWords(&w, pkt)
}

func hdrKeystreamU64(kw *hdrMaskWords, pkt []byte) (lo, hi uint64, ok bool) {
	if len(pkt) < hdrLen+12 {
		return 0, 0, false
	}
	nonce := pkt[hdrLen : hdrLen+12 : hdrLen+12]
	const (
		c0 = 0x61707865
		c1 = 0x3320646e
		c2 = 0x79622d32
		c3 = 0x6b206574
	)
	k0, k1, k2, k3 := kw[0], kw[1], kw[2], kw[3]
	k4, k5, k6, k7 := kw[4], kw[5], kw[6], kw[7]
	n0 := binary.LittleEndian.Uint32(nonce[0:4])
	n1 := binary.LittleEndian.Uint32(nonce[4:8])
	n2 := binary.LittleEndian.Uint32(nonce[8:12])

	x0, x1, x2, x3 := uint32(c0), uint32(c1), uint32(c2), uint32(c3)
	x4, x5, x6, x7 := k0, k1, k2, k3
	x8, x9, x10, x11 := k4, k5, k6, k7
	x12, x13, x14, x15 := uint32(0), n0, n1, n2

	for i := 0; i < 10; i++ {
		// Column rounds
		x0 += x4
		x12 = bits.RotateLeft32(x12^x0, 16)
		x8 += x12
		x4 = bits.RotateLeft32(x4^x8, 12)
		x0 += x4
		x12 = bits.RotateLeft32(x12^x0, 8)
		x8 += x12
		x4 = bits.RotateLeft32(x4^x8, 7)

		x1 += x5
		x13 = bits.RotateLeft32(x13^x1, 16)
		x9 += x13
		x5 = bits.RotateLeft32(x5^x9, 12)
		x1 += x5
		x13 = bits.RotateLeft32(x13^x1, 8)
		x9 += x13
		x5 = bits.RotateLeft32(x5^x9, 7)

		x2 += x6
		x14 = bits.RotateLeft32(x14^x2, 16)
		x10 += x14
		x6 = bits.RotateLeft32(x6^x10, 12)
		x2 += x6
		x14 = bits.RotateLeft32(x14^x2, 8)
		x10 += x14
		x6 = bits.RotateLeft32(x6^x10, 7)

		x3 += x7
		x15 = bits.RotateLeft32(x15^x3, 16)
		x11 += x15
		x7 = bits.RotateLeft32(x7^x11, 12)
		x3 += x7
		x15 = bits.RotateLeft32(x15^x3, 8)
		x11 += x15
		x7 = bits.RotateLeft32(x7^x11, 7)

		// Diagonal rounds
		x0 += x5
		x15 = bits.RotateLeft32(x15^x0, 16)
		x10 += x15
		x5 = bits.RotateLeft32(x5^x10, 12)
		x0 += x5
		x15 = bits.RotateLeft32(x15^x0, 8)
		x10 += x15
		x5 = bits.RotateLeft32(x5^x10, 7)

		x1 += x6
		x12 = bits.RotateLeft32(x12^x1, 16)
		x11 += x12
		x6 = bits.RotateLeft32(x6^x11, 12)
		x1 += x6
		x12 = bits.RotateLeft32(x12^x1, 8)
		x11 += x12
		x6 = bits.RotateLeft32(x6^x11, 7)

		x2 += x7
		x13 = bits.RotateLeft32(x13^x2, 16)
		x8 += x13
		x7 = bits.RotateLeft32(x7^x8, 12)
		x2 += x7
		x13 = bits.RotateLeft32(x13^x2, 8)
		x8 += x13
		x7 = bits.RotateLeft32(x7^x8, 7)

		x3 += x4
		x14 = bits.RotateLeft32(x14^x3, 16)
		x9 += x14
		x4 = bits.RotateLeft32(x4^x9, 12)
		x3 += x4
		x14 = bits.RotateLeft32(x14^x3, 8)
		x9 += x14
		x4 = bits.RotateLeft32(x4^x9, 7)
	}
	return uint64(x0+c0) | uint64(x1+c1)<<32, uint64(x2+c2) | uint64(x3+c3)<<32, true
}

func hdrKeystreamWords(kw *hdrMaskWords, pkt []byte) (ks [hdrLen]byte, ok bool) {
	lo, hi, ok := hdrKeystreamU64(kw, pkt)
	if !ok {
		return ks, false
	}
	binary.LittleEndian.PutUint64(ks[0:8], lo)
	binary.LittleEndian.PutUint64(ks[8:16], hi)
	return ks, true
}

// maskHdr masks or unmasks (the same operation) the first hdrLen bytes of a sealed packet in place.
func maskHdr(key, pkt []byte) {
	if len(key) != 32 {
		return
	}
	w := newHdrMaskWords(key)
	maskHdrWords(&w, pkt)
}

func maskHdrWords(kw *hdrMaskWords, pkt []byte) {
	if lo, hi, ok := hdrKeystreamU64(kw, pkt); ok {
		h := pkt[:hdrLen:hdrLen]
		binary.LittleEndian.PutUint64(h[0:8], binary.LittleEndian.Uint64(h[0:8])^lo)
		binary.LittleEndian.PutUint64(h[8:16], binary.LittleEndian.Uint64(h[8:16])^hi)
	}
}

func unmaskedHdrWords(kw *hdrMaskWords, pkt []byte) (hdr [hdrLen]byte, ok bool) {
	lo, hi, ok := hdrKeystreamU64(kw, pkt)
	if !ok {
		return hdr, false
	}
	h := pkt[:hdrLen:hdrLen]
	binary.LittleEndian.PutUint64(hdr[0:8], binary.LittleEndian.Uint64(h[0:8])^lo)
	binary.LittleEndian.PutUint64(hdr[8:16], binary.LittleEndian.Uint64(h[8:16])^hi)
	return hdr, true
}

// unmaskedHdr returns the header pkt would have if it were masked, leaving pkt alone (the server's demux reads the
// session id this way and hands the packet on untouched, for the session to unmask).
func unmaskedHdr(key, pkt []byte) (h [hdrLen]byte) {
	copy(h[:], pkt)
	if ks, ok := hdrKeystream(key, pkt); ok {
		for i := range ks {
			h[i] ^= ks[i]
		}
	}
	return h
}

const (
	padBelow = 192 // pad packets whose plaintext is shorter than this (acks, pings, key exchange)
	padMax   = 100 // at most this many pad bytes (a one-byte length), so an idle exchange spreads over ~100 sizes
)

// padCapMask is the first byte of a padding frame from a peer that reads masked headers (older peers skip padding
// whatever it holds). A client that took the plain form because nothing answered, for instance because the server
// started later, then moves to the masked form instead of staying plain for the whole session.
const padCapMask = 1

var zeroPad [padMax]byte

// pad appends a frPad frame of random length to a packet that carries no stream data. It stays inside maxPlain.
func (s *Session) pad(p []byte) []byte {
	if len(p) >= padBelow {
		return p
	}
	room := min(padMax, s.maxPlain-len(p)-2)
	if room < 1 {
		return p
	}
	n := 1 // NoShape: only the capability byte
	if !s.cfg.NoShape {
		n = 1 + rand.IntN(room)
	}
	p = append(p, frPad, byte(n))
	if s.hk != nil {
		p = append(p, padCapMask)
		n--
	}
	return append(p, zeroPad[:n]...)
}

// nextPingGap rolls the idle keepalive interval to 60-140 % of Config.PingEvery.
func (s *Session) nextPingGap() time.Duration {
	if s.cfg.NoShape {
		return s.cfg.PingEvery
	}
	return time.Duration(float64(s.cfg.PingEvery) * (0.6 + 0.8*rand.Float64()))
}
