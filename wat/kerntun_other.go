//go:build !linux

package wat

import (
	"errors"
	"net/netip"
)

func NewKernTunClient(gre bool, peer, srcIP string, psk []byte, conns int) (*TCPPoolClient, error) {
	return nil, errors.New("the gre-tcp and ipip-tcp carriers need Linux")
}

func NewKernTunServer(gre bool, srcIP string, psk []byte, allow []netip.Prefix) (*TCPPoolServer, error) {
	return nil, errors.New("the gre-tcp and ipip-tcp carriers need Linux")
}
