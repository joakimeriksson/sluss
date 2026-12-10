package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/joakimeriksson/sluss/internal/procs"
)

// psMode prints what runs in the box and what it uses, as JSON (procs.Snapshot). sluss runs it every few seconds as
// the agent's user: it reads only what the kernel shows that user.
func psMode(roots procs.Roots) int {
	s, err := procs.Read(roots, os.Getpid())
	if err != nil {
		fmt.Fprintln(os.Stderr, "sluss-tunnel ps:", err)
		return 1
	}
	if err := json.NewEncoder(os.Stdout).Encode(s); err != nil {
		return 1
	}
	return 0
}

// killResult is what `sluss-tunnel kill` prints.
type killResult struct {
	Stopped int    `json:"stopped"` // ended after SIGTERM
	Killed  int    `json:"killed"`  // needed SIGKILL
	Left    int    `json:"left"`    // still there (not ours to stop)
	Error   string `json:"error,omitempty"`
}

var (
	killWait   = 3 * time.Second
	sendSignal = func(pid int, sig syscall.Signal) error { return syscall.Kill(pid, sig) }
)

// killMode stops a process and everything it started: SIGTERM, then SIGKILL for what is left after a few seconds.
// args are the pid and its start time (clock ticks after boot, from ps), so a pid used again by another process is
// never hit. The box's own processes (init, sluss-tunnel) are never stopped: asked for, it refuses; among the
// children, they are left out.
func killMode(roots procs.Roots, args []string) int {
	res := killResult{}
	defer func() { _ = json.NewEncoder(os.Stdout).Encode(res) }()
	if len(args) != 2 {
		res.Error = "usage: sluss-tunnel kill <pid> <start>"
		return 2
	}
	pid, err1 := strconv.Atoi(args[0])
	start, err2 := strconv.ParseUint(args[1], 10, 64)
	if err := errors.Join(err1, err2); err != nil || pid <= 1 {
		res.Error = "bad pid or start time"
		return 2
	}
	s, err := procs.Read(roots, os.Getpid())
	if err != nil {
		res.Error = err.Error()
		return 1
	}
	var target *procs.Proc
	for i := range s.Procs {
		if s.Procs[i].PID == pid && s.Procs[i].Start == start {
			target = &s.Procs[i]
		}
	}
	if target == nil {
		res.Error = "no such process (it has ended)"
		return 1
	}
	if procs.Own(*target) {
		res.Error = "that is the box's own machinery (init or sluss-tunnel), not the agent's"
		return 1
	}
	list := []procs.Proc{*target}
	for _, p := range procs.Descendants(s.Procs, pid) {
		if !procs.Own(p) {
			list = append(list, p)
		}
	}
	for _, p := range list {
		_ = sendSignal(p.PID, syscall.SIGTERM)
	}
	deadline := time.Now().Add(killWait)
	for {
		left := alive(roots, list)
		if len(left) == 0 || time.Now().After(deadline) {
			res.Stopped = len(list) - len(left)
			for _, p := range left {
				_ = sendSignal(p.PID, syscall.SIGKILL)
			}
			time.Sleep(200 * time.Millisecond)
			res.Left = len(alive(roots, left))
			res.Killed = len(left) - res.Left
			return 0
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// alive are the processes of list still running (same pid and start time, not a zombie waiting for its parent).
func alive(roots procs.Roots, list []procs.Proc) []procs.Proc {
	var out []procs.Proc
	page := int64(os.Getpagesize())
	for _, p := range list {
		b, err := os.ReadFile(filepath.Join(roots.Proc, strconv.Itoa(p.PID), "stat"))
		if err != nil {
			continue
		}
		q, _, err := procs.ParseStat(b, page)
		if err == nil && q.Start == p.Start && q.State != "Z" && q.State != "X" {
			out = append(out, p)
		}
	}
	return out
}
