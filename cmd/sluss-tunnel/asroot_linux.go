//go:build linux

package main

import (
	"os"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

const (
	prCapbsetDrop     = 24
	prCapAmbient      = 47
	prCapAmbientClear = 4
	capVersion3       = 0x20080522
)

func lastCap() int {
	if b, err := os.ReadFile("/proc/sys/kernel/cap_last_cap"); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && n > 0 && n < 64 {
			return n
		}
	}
	return 63
}

// dropToKept runs on every thread of the process (capabilities are per thread), so whichever one execs the agent
// carries the reduced sets.
func dropToKept() error {
	keep := keptMask()
	// Everything but SETPCAP first (dropping from the bounding set needs it), then SETPCAP itself.
	for c := 0; c <= lastCap(); c++ {
		if keep&(1<<c) != 0 || c == capSetpcap {
			continue
		}
		if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, prCapbsetDrop, uintptr(c), 0); e != 0 && e != syscall.EINVAL {
			return e
		}
	}
	if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, prCapbsetDrop, capSetpcap, 0); e != 0 && e != syscall.EINVAL {
		return e
	}
	if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, prCapAmbient, prCapAmbientClear, 0); e != 0 && e != syscall.EINVAL {
		return e
	}
	// Permitted and effective down to what is kept, inheritable empty (lowering needs no capability).
	hdr := capHeader{version: capVersion3}
	var data [2]capData
	if _, _, e := syscall.RawSyscall(syscall.SYS_CAPGET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0); e != 0 {
		return e
	}
	for i := range data {
		k := uint32(keep >> (32 * i))
		data[i].effective &= k
		data[i].permitted &= k
		data[i].inheritable = 0
	}
	hdr.version = capVersion3
	if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0); e != 0 {
		return e
	}
	return nil
}
