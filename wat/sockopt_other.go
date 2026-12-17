//go:build !linux

package wat

import (
	"net"
	"time"
)

func setNotsentLowat(*net.TCPConn, int) {}

func setCongestion(*net.TCPConn, string) string { return "" }

func setUserTimeout(*net.TCPConn, time.Duration) {}

func tcpRTOState(*net.TCPConn) (uint32, uint8, bool) { return 0, 0, false }
