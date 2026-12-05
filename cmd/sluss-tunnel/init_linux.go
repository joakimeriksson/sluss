//go:build linux

package main

import (
	"bufio"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// boxInit is `sluss-tunnel init`: configure the box network (setupNetwork), give up every capability, and stay
// alive. Any failure returns an error and the caller exits 1, so the box never runs half-configured; the ready line
// is printed only once the capabilities are verifiably gone.
//
// Why capabilities and not uid: the box runs init as root with CAP_NET_ADMIN only (--cap-drop ALL --cap-add
// NET_ADMIN), so setuid/setgid (CAP_SETUID/CAP_SETGID) are not available. What makes root dangerous here is its
// capabilities, so we clear all of them instead: effective, permitted and inheritable (which also clears ambient),
// with capset on every thread of the process (AllThreadsSyscall), and set no_new_privs first. A uid-0 process that
// execs would normally get its bounding set back as permitted; no_new_privs makes the kernel refuse that gain, and
// besides this process never execs anything after the drop. The bounding set itself cannot be shrunk without
// CAP_SETPCAP, which is why both guards matter. The process keeps uid 0 but can no longer change the network, the
// files it wrote (they are only root-owned, and the agent is uid 1000), or anything else root-only that needs a
// capability.
func boxInit() error {
	if err := setupNetwork(systemEnv()); err != nil {
		return err
	}
	if err := dropCaps(); err != nil {
		return err
	}
	if err := checkNoCaps(); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "sluss-tunnel init: network ready") // the box driver waits for exactly this line
	// Stay alive (without ever exec'ing) so the container keeps running. Waiting on a signal, rather than select{}
	// (which the runtime reports as a deadlock), also lets the box stop cleanly.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	<-sig
	os.Exit(0)
	return nil
}

const (
	prSetNoNewPrivs        = 38         // PR_SET_NO_NEW_PRIVS
	linuxCapabilityVersion = 0x20080522 // _LINUX_CAPABILITY_VERSION_3
)

// capHeader and capData are struct __user_cap_header_struct and __user_cap_data_struct (linux/capability.h).
type capHeader struct {
	version uint32
	pid     int32
}

type capData struct {
	effective, permitted, inheritable uint32
}

// dropCaps sets no_new_privs and clears every capability set, on all threads of the process.
func dropCaps() error {
	if _, _, errno := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0); errno != 0 {
		return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS): %w", errno)
	}
	hdr := capHeader{version: linuxCapabilityVersion, pid: 0}
	var data [2]capData // version 3: two 32-bit halves, all zero
	_, _, errno := syscall.AllThreadsSyscall(syscall.SYS_CAPSET,
		uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0)
	runtime.KeepAlive(&hdr)
	runtime.KeepAlive(&data)
	if errno != 0 {
		return fmt.Errorf("capset: %w", errno)
	}
	return nil
}

// checkNoCaps verifies, from /proc/self/status, that the process holds no capabilities (effective, permitted,
// inheritable, ambient) and that no_new_privs is set.
func checkNoCaps() error {
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return err
	}
	defer f.Close()
	want := map[string]bool{"CapEff": false, "CapPrm": false, "CapInh": false, "CapAmb": false, "NoNewPrivs": false}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		key, val, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		switch key {
		case "CapEff", "CapPrm", "CapInh", "CapAmb":
			n, err := strconv.ParseUint(val, 16, 64)
			if err != nil {
				return fmt.Errorf("%s: %q: %w", key, val, err)
			}
			if n != 0 {
				return fmt.Errorf("still holding capabilities after dropping them: %s %s", key, val)
			}
			want[key] = true
		case "NoNewPrivs":
			if val != "1" {
				return fmt.Errorf("no_new_privs not set (%s)", val)
			}
			want[key] = true
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	for _, k := range []string{"CapEff", "CapPrm"} { // CapAmb and NoNewPrivs are missing on very old kernels
		if !want[k] {
			return fmt.Errorf("/proc/self/status lacks %s", k)
		}
	}
	return nil
}
