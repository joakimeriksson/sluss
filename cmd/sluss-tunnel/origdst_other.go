//go:build !linux || 386

package main

import (
	"errors"
	"net"
	"net/netip"
)

// haveOrigDst is false where the original destination of a redirected connection cannot be read: tunnel mode then
// does not open the transparent listener.
const haveOrigDst = false

func origDst(*net.TCPConn) (netip.AddrPort, error) {
	return netip.AddrPort{}, errors.New("the original destination needs Linux netfilter")
}
