package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

// `sluss-tunnel as-root -- cmd args` starts the agent of a free box: root, but with only the capabilities a package
// manager needs (keptCaps), taken away for good. Every capability not kept is dropped from the bounding set, which
// nothing started from here can raise again (not a setuid binary, not file capabilities), and the inheritable and
// ambient sets are emptied. Above all CAP_NET_ADMIN and CAP_NET_RAW go: in a VM box the network card is still there
// (switched off by init), and without them root cannot switch it on, give it an address or send raw packets. The
// agent cannot get round this through another process either: init has dropped to nobody, and a process with more
// capabilities cannot be traced or have its memory written by one with fewer.

// keptCaps are CHOWN, DAC_OVERRIDE, FOWNER, FSETID, KILL, SETGID, SETUID, NET_BIND_SERVICE (linux/capability.h),
// the same as the free box's --cap-add list.
var keptCaps = []int{0, 1, 3, 4, 5, 6, 7, 10}

const (
	capNetAdmin = 12
	capNetRaw   = 13
	capSetpcap  = 8
)

func keptMask() uint64 {
	var m uint64
	for _, c := range keptCaps {
		m |= 1 << c
	}
	return m
}

// capField reads one capability set ("CapBnd", "CapEff", …) from /proc/self/status.
func capField(status, name string) (uint64, error) {
	for _, l := range strings.Split(status, "\n") {
		k, v, ok := strings.Cut(l, ":")
		if ok && k == name {
			return strconv.ParseUint(strings.TrimSpace(v), 16, 64)
		}
	}
	return 0, fmt.Errorf("no %s in /proc/self/status", name)
}

// checkDropped confirms from the kernel's own view that nothing beyond keptCaps is left in any set.
func checkDropped(status string) error {
	for _, set := range []string{"CapBnd", "CapPrm", "CapEff", "CapInh", "CapAmb"} {
		v, err := capField(status, set)
		if err != nil {
			if set == "CapAmb" { // kernels before 4.3
				continue
			}
			return err
		}
		if extra := v &^ keptMask(); extra != 0 {
			return fmt.Errorf("%s still has %#x", set, extra)
		}
	}
	return nil
}

func runAsRoot(args []string) error {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return errors.New("usage: sluss-tunnel as-root -- command [args]")
	}
	if err := dropToKept(); err != nil {
		return fmt.Errorf("could not give up capabilities (the agent is not started): %w", err)
	}
	st, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return err
	}
	if err := checkDropped(string(st)); err != nil {
		return fmt.Errorf("capabilities left after dropping them (the agent is not started): %w", err)
	}
	bin, err := exec.LookPath(args[0])
	if err != nil {
		return err
	}
	return syscall.Exec(bin, args, os.Environ())
}
