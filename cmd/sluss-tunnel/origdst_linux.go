//go:build linux && !386

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"unsafe"
)

const (
	soOriginalDst   = 80 // SO_ORIGINAL_DST, level IPPROTO_IP (linux/netfilter_ipv4.h)
	ip6tSoOriginDst = 80 // IP6T_SO_ORIGINAL_DST, level IPPROTO_IPV6 (linux/netfilter_ipv6/ip6_tables.h)
)

const haveOrigDst = true

// origDst returns where the connection was going before the nat REDIRECT rule sent it to us.
func origDst(c *net.TCPConn) (netip.AddrPort, error) {
	local, ok := c.LocalAddr().(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}, errors.New("not a TCP connection")
	}
	v4 := local.IP.To4() != nil
	rc, err := c.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}
	var dst netip.AddrPort
	var serr error
	err = rc.Control(func(fd uintptr) {
		if v4 {
			// struct sockaddr_in fits in the 20 bytes of an ipv6_mreq: family [0:2], port [2:4] BE, addr [4:8].
			mreq, err := syscall.GetsockoptIPv6Mreq(int(fd), syscall.IPPROTO_IP, soOriginalDst)
			if err != nil {
				serr = err
				return
			}
			b := mreq.Multiaddr
			if binary.NativeEndian.Uint16(b[0:2]) != syscall.AF_INET {
				serr = fmt.Errorf("SO_ORIGINAL_DST: family %d", binary.NativeEndian.Uint16(b[0:2]))
				return
			}
			dst = netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[4:8])), binary.BigEndian.Uint16(b[2:4]))
			return
		}
		// struct sockaddr_in6: family [0:2], port [2:4] BE, flowinfo [4:8], addr [8:24], scope id [24:28].
		var b [28]byte
		n := uint32(len(b))
		_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.IPPROTO_IPV6, ip6tSoOriginDst,
			uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&n)), 0)
		if errno != 0 {
			serr = errno
			return
		}
		if n < 24 || binary.NativeEndian.Uint16(b[0:2]) != syscall.AF_INET6 {
			serr = fmt.Errorf("IP6T_SO_ORIGINAL_DST: %d bytes, family %d", n, binary.NativeEndian.Uint16(b[0:2]))
			return
		}
		dst = netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[8:24])), binary.BigEndian.Uint16(b[2:4]))
	})
	if err != nil {
		return netip.AddrPort{}, err
	}
	if serr != nil {
		return netip.AddrPort{}, serr
	}
	return dst, nil
}
