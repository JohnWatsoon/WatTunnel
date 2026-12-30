//go:build !linux

package wat

import (
	"errors"
	"net/netip"
)

func NewKernTunClient(gre bool, peer, srcIP string, psk []byte, conns int, cc *TCPCC) (*TCPPoolClient, error) {
	return nil, errors.New("the gre-tcp and ipip-tcp carriers need Linux")
}

func NewKernTunClientUnkeyed(peer, srcIP string, psk []byte, conns int, cc *TCPCC) (*TCPPoolClient, error) {
	return nil, errors.New("the gre-tcp-plain carrier needs Linux")
}

func NewKernTunServer(gre bool, srcIP string, psk []byte, allow []netip.Prefix, cc *TCPCC) (*TCPPoolServer, error) {
	return nil, errors.New("the gre-tcp and ipip-tcp carriers need Linux")
}

func NewKernTunServerUnkeyed(srcIP string, psk []byte, allow []netip.Prefix, cc *TCPCC) (*TCPPoolServer, error) {
	return nil, errors.New("the gre-tcp-plain carrier needs Linux")
}
