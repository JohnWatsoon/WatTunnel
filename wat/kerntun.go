package wat

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
)

// gre-tcp and ipip-tcp (4.7.2): the tcp pool carrier inside a GRE (IP protocol 47) or IP-in-IP (protocol 4) device that
// Linux builds. The gre and ipip carriers make every packet in this program; here the kernel does, with TCP's own
// segmentation on top, so a path that lets only raw protocols through carries what the tcp carrier carries (bench
// 2026-12-23: 320 -> 803 MB/s on two cores a side). Both ends need 4.7.2 and the same carrier name.
//
// Neither device protects its content, and it needs none: the pool's bytes are the session's sealed packets. A packet
// forged into the device is an ordinary packet from a stranger, so the device accepts nothing but the pool's own port.
//
// The server does not know the client's address in advance. The client introduces itself with a small challenge-response
// over the same IP protocol, in the packets of the gre/ipip carrier under a key of its own:
//
//	client -> server  nc | mac(1, nc)
//	server -> client  ns | mac(2, nc, ns)          ns depends on the client's address, nothing is stored
//	client -> server  nc | ns | mac(3, nc, ns)     proves it receives at that address
//	server -> client  port | mac(4, nc, ns, port)  the device is up, the pool listens on port
//
// The client repeats it every few seconds, which tells the server that this client is alive and the client that the
// server was restarted (new port).

const (
	kernTunNonce = 16
	kernTunMAC   = 16
)

func kernTunSum(key []byte, label byte, parts ...[]byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte{label})
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)[:kernTunMAC]
}

func kernTunOK(key []byte, label byte, mac []byte, parts ...[]byte) bool {
	return hmac.Equal(mac, kernTunSum(key, label, parts...))
}

// kernTunCookie is the server's nonce for a client address in a time slot: a replayed introduction from another address, or
// from an earlier minute, does not match it.
func kernTunCookie(secret []byte, from netip.Addr, slot int64) []byte {
	b := from.As16()
	return kernTunSum(secret, 0, b[:], binary.BigEndian.AppendUint64(nil, uint64(slot)))
}

const kernTunSlot = 10 // seconds per cookie; the current and the previous one are accepted

// kernTunAnswer is the server's side of the introduction: the reply to m from address from, and whether the client just
// proved that it receives there (reply is nil then: the caller answers with kernTunDone once the device is up).
func kernTunAnswer(key, secret []byte, m []byte, from netip.Addr, now int64) (reply []byte, proven bool) {
	switch len(m) {
	case kernTunNonce + kernTunMAC:
		nc := m[:kernTunNonce]
		if !kernTunOK(key, 1, m[kernTunNonce:], nc) {
			return nil, false
		}
		ns := kernTunCookie(secret, from, now/kernTunSlot)
		return append(ns, kernTunSum(key, 2, nc, ns)...), false
	case 2*kernTunNonce + kernTunMAC:
		nc, ns := m[:kernTunNonce], m[kernTunNonce:2*kernTunNonce]
		if !kernTunOK(key, 3, m[2*kernTunNonce:], nc, ns) {
			return nil, false
		}
		slot := now / kernTunSlot
		return nil, hmac.Equal(ns, kernTunCookie(secret, from, slot)) || hmac.Equal(ns, kernTunCookie(secret, from, slot-1))
	}
	return nil, false
}

// kernTunDone is the server's last message.
func kernTunDone(key, proof []byte, port uint16) []byte {
	p := binary.BigEndian.AppendUint16(nil, port)
	return append(p, kernTunSum(key, 4, proof[:kernTunNonce], proof[kernTunNonce:2*kernTunNonce], p)...)
}
