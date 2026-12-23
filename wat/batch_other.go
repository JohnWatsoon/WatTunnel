//go:build !linux

package wat

import "net"

// No recvmmsg / sendmmsg here: the UDP carrier uses one system call per datagram (SendBatch loops).
type udpBatch struct{}

func newUDPBatch(*net.UDPConn) *udpBatch { return nil }

func (*udpBatch) recv() ([]byte, net.Addr, error) { return nil, nil, net.ErrClosed }

func (*udpBatch) recvBatch([]rxItem, func([]byte, net.Addr) ([]byte, int, net.Addr)) (int, error) {
	return 0, net.ErrClosed
}

func (*udpBatch) send([][]byte, net.Addr) error { return net.ErrClosed }

// hopTx: no UDP_SEGMENT here, one write per datagram.
type hopTx struct{}

func (*hopTx) write(c *net.UDPConn, ps [][]byte) error {
	var first error
	for _, p := range ps {
		if _, err := c.Write(p); err != nil && first == nil {
			first = err
		}
	}
	return first
}
