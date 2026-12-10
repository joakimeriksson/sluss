// Package procs is what runs in a box and what it uses. Inside the box, `sluss-tunnel ps` reads the kernel's view
// (/proc, and the box's cgroup when it has one) into a Snapshot; on the host, a Tracker turns the snapshots sluss
// takes every few seconds into the box's CPU and memory over the last hours, the processes running now, the ones
// that started and ended, and warnings when the box nears a limit.
//
// The snapshot is taken by a command sluss runs in the box as the agent's user, so it has no rights the agent does
// not have, and reads only what the kernel reports: an agent that is not root cannot hide a process from it. In a
// free box the agent is root and could replace the program; there the list is what the box says.
//
// Command lines are kept in memory for the dashboard only; the audit log gets program names and numbers.
package procs

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Hz is the kernel's clock tick for process times (USER_HZ: 100 on every Linux sluss boxes run).
const Hz = 100

const (
	maxProcs = 4000 // more than any box's process limit
	maxCmd   = 300  // bytes of a command line kept
)

// Proc is one process in the box.
type Proc struct {
	PID   int    `json:"pid"`
	PPID  int    `json:"ppid"`
	UID   int    `json:"uid"`
	Start uint64 `json:"start"` // when it started: clock ticks after the box's kernel booted
	CPU   uint64 `json:"cpu"`   // CPU time used, user + system, clock ticks
	RSS   int64  `json:"rss"`   // memory in use, bytes
	State string `json:"state"` // R running, S sleeping, D disk, Z zombie, …
	Name  string `json:"name"`  // the kernel's name for it (at most 15 bytes)
	Cmd   string `json:"cmd,omitempty"`
}

// Snapshot is the box at one moment.
type Snapshot struct {
	Uptime  float64 `json:"uptime"`   // seconds since the box's kernel booted
	CPUUsec uint64  `json:"cpu_usec"` // CPU time the whole box has used, microseconds
	CPUs    float64 `json:"cpus"`     // cores it may use
	Mem     int64   `json:"mem"`      // memory in use, bytes (without the file cache it can drop)
	MemMax  int64   `json:"mem_max"`  // its limit; 0 = not known
	Pids    int     `json:"pids"`     // processes and threads
	PidsMax int     `json:"pids_max"` // its limit; 0 = not known
	From    string  `json:"from"`     // "cgroup" (a container) or "vm" (the box is a whole VM)
	Procs   []Proc  `json:"procs"`
}

// Roots are where the kernel's files are (the real ones in a box; a folder in tests).
type Roots struct {
	Proc   string // /proc
	Cgroup string // /sys/fs/cgroup
}

// Box is where they are in a box.
var Box = Roots{Proc: "/proc", Cgroup: "/sys/fs/cgroup"}

// Read takes a snapshot. self (the reading process) and kernel threads are left out.
func Read(r Roots, self int) (*Snapshot, error) {
	s := &Snapshot{}
	up, err := os.ReadFile(filepath.Join(r.Proc, "uptime"))
	if err != nil {
		return nil, err
	}
	if f := strings.Fields(string(up)); len(f) > 0 {
		s.Uptime, _ = strconv.ParseFloat(f[0], 64)
	}
	if err := readCgroup(r.Cgroup, s); err != nil {
		if err := readVM(r.Proc, s); err != nil {
			return nil, err
		}
	}
	ents, err := os.ReadDir(r.Proc)
	if err != nil {
		return nil, err
	}
	page := int64(os.Getpagesize())
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 || pid == self {
			continue
		}
		p, ok := readProc(filepath.Join(r.Proc, e.Name()), pid, page)
		if !ok {
			continue // gone meanwhile, or a kernel thread
		}
		s.Procs = append(s.Procs, p)
		if len(s.Procs) >= maxProcs {
			break
		}
	}
	sort.Slice(s.Procs, func(i, j int) bool { return s.Procs[i].PID < s.Procs[j].PID })
	if s.From == "vm" {
		s.Pids = len(s.Procs)
	}
	return s, nil
}

const pfKthread = 0x00200000 // PF_KTHREAD in the flags field

// readProc reads one process; false when it is gone or is a kernel thread.
func readProc(dir string, pid int, page int64) (Proc, bool) {
	b, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return Proc{}, false
	}
	p, flags, err := ParseStat(b, page)
	if err != nil || p.PID != pid || flags&pfKthread != 0 || pid == 2 || p.PPID == 2 {
		return Proc{}, false
	}
	if st, err := os.ReadFile(filepath.Join(dir, "status")); err == nil {
		for _, l := range strings.Split(string(st), "\n") {
			if strings.HasPrefix(l, "Uid:") {
				if f := strings.Fields(l); len(f) > 1 {
					p.UID, _ = strconv.Atoi(f[1])
				}
				break
			}
		}
	}
	if c, err := os.ReadFile(filepath.Join(dir, "cmdline")); err == nil {
		p.Cmd = cleanCmd(c)
	}
	return p, true
}

// ParseStat reads /proc/<pid>/stat: "pid (name) state ppid … flags … utime stime … starttime vsize rss …". The
// name can hold spaces and parentheses, so it is what is between the first '(' and the last ')'.
func ParseStat(b []byte, page int64) (p Proc, flags uint64, err error) {
	open, end := bytes.IndexByte(b, '('), bytes.LastIndexByte(b, ')')
	if open < 1 || end < open {
		return p, 0, errors.New("procs: bad stat")
	}
	if p.PID, err = strconv.Atoi(strings.TrimSpace(string(b[:open]))); err != nil {
		return p, 0, err
	}
	p.Name = clean(string(b[open+1:end]), 32)
	f := strings.Fields(string(b[end+1:])) // f[0] is field 3 (state)
	if len(f) < 22 {
		return p, 0, errors.New("procs: short stat")
	}
	num := func(i int) uint64 { n, _ := strconv.ParseUint(f[i-3], 10, 64); return n }
	p.State = f[0]
	p.PPID = int(num(4))
	flags = num(9)
	p.CPU = num(14) + num(15)
	p.Start = num(22)
	p.RSS = int64(num(24)) * page
	return p, flags, nil
}

// cleanCmd turns a NUL-separated command line into one line of at most maxCmd bytes.
func cleanCmd(b []byte) string {
	b = bytes.TrimRight(b, "\x00")
	return clean(string(bytes.ReplaceAll(b, []byte{0}, []byte{' '})), maxCmd)
}

// clean keeps printable text only, cut to n bytes.
func clean(s string, n int) string {
	var out strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == 0xfffd {
			r = '?'
		}
		if out.Len()+len(string(r)) > n {
			out.WriteString("…")
			break
		}
		out.WriteRune(r)
	}
	return out.String()
}

// readCgroup reads the box's own cgroup (cgroup v2, as Docker gives a container): an error when there is none.
func readCgroup(dir string, s *Snapshot) error {
	read := func(name string) (string, error) {
		b, err := os.ReadFile(filepath.Join(dir, name))
		return strings.TrimSpace(string(b)), err
	}
	cur, err := read("memory.current") // the root cgroup (a VM) has none
	if err != nil {
		return err
	}
	st, err := read("cpu.stat")
	if err != nil {
		return err
	}
	s.From = "cgroup"
	s.Mem, _ = strconv.ParseInt(cur, 10, 64)
	if ms, err := read("memory.stat"); err == nil {
		if n := field(ms, "inactive_file"); n > 0 && int64(n) < s.Mem {
			s.Mem -= int64(n) // file cache the kernel drops first, as docker stats counts it
		}
	}
	s.CPUUsec = field(st, "usage_usec")
	if v, err := read("memory.max"); err == nil && v != "max" {
		s.MemMax, _ = strconv.ParseInt(v, 10, 64)
	}
	if v, err := read("pids.current"); err == nil {
		s.Pids, _ = strconv.Atoi(v)
	}
	if v, err := read("pids.max"); err == nil && v != "max" {
		s.PidsMax, _ = strconv.Atoi(v)
	}
	if v, err := read("cpu.max"); err == nil {
		if f := strings.Fields(v); len(f) == 2 && f[0] != "max" {
			q, _ := strconv.ParseFloat(f[0], 64)
			p, _ := strconv.ParseFloat(f[1], 64)
			if p > 0 {
				s.CPUs = q / p
			}
		}
	}
	return nil
}

// field is the number after name in "name value" lines.
func field(text, name string) uint64 {
	for _, l := range strings.Split(text, "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[0] == name {
			n, _ := strconv.ParseUint(f[1], 10, 64)
			return n
		}
	}
	return 0
}

// readVM reads a box that is a whole VM (Apple's container): all of the kernel's CPU and memory are the box's.
func readVM(proc string, s *Snapshot) error {
	st, err := os.ReadFile(filepath.Join(proc, "stat"))
	if err != nil {
		return err
	}
	s.From = "vm"
	cpus := 0
	for _, l := range strings.Split(string(st), "\n") {
		f := strings.Fields(l)
		if len(f) < 5 || !strings.HasPrefix(f[0], "cpu") {
			continue
		}
		if f[0] != "cpu" {
			cpus++
			continue
		}
		var busy uint64
		for i, v := range f[1:] {
			n, _ := strconv.ParseUint(v, 10, 64)
			if i == 3 || i == 4 || i >= 7 { // idle, iowait, steal (the host's); guest time is already in user
				continue
			}
			busy += n
		}
		s.CPUUsec = busy * (1e6 / Hz)
	}
	s.CPUs = float64(cpus)
	mi, err := os.ReadFile(filepath.Join(proc, "meminfo"))
	if err != nil {
		return err
	}
	total, avail := field(colons(string(mi)), "MemTotal"), field(colons(string(mi)), "MemAvailable")
	if total == 0 {
		return fmt.Errorf("procs: no MemTotal in meminfo")
	}
	s.MemMax = int64(total) * 1024
	s.Mem = int64(total-min(avail, total)) * 1024
	return nil
}

// colons turns meminfo's "MemTotal:   2048 kB" into "MemTotal 2048".
func colons(text string) string {
	var b strings.Builder
	for _, l := range strings.Split(text, "\n") {
		if f := strings.Fields(strings.Replace(l, ":", " ", 1)); len(f) >= 2 {
			b.WriteString(f[0] + " " + f[1] + "\n")
		}
	}
	return b.String()
}
