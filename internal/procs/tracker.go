package procs

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// Bucket is how long one point of the history covers; Keep is how far back it goes.
	Bucket = 15 * time.Second
	Keep   = 6 * time.Hour

	maxEvents = 300
	// hotFor is how long a box must use (nearly) all its cores before it is warned about.
	hotFor = 5 * time.Minute
)

// TunnelPath is sluss's own program in a box: its processes are marked, never stopped from the dashboard.
const TunnelPath = "/opt/sluss/sluss-tunnel"

// Own says whether a process is the box's machinery rather than the agent's: the init process, sluss's tunnel and
// helpers.
func Own(p Proc) bool {
	switch p.Name {
	case "sluss-tunnel", "docker-init", "tini", "vminitd":
		return true
	}
	return p.PID == 1 || strings.HasPrefix(p.Cmd, TunnelPath)
}

// Sample is one point of the history: the box's average CPU over the bucket (100 = one core) and its most memory.
type Sample struct {
	At  time.Time `json:"t"`
	CPU float64   `json:"cpu"`
	Mem int64     `json:"mem"`
}

// Event is a process that started or ended.
type Event struct {
	At      time.Time `json:"at"`
	What    string    `json:"what"` // "started" or "ended"
	PID     int       `json:"pid"`
	UID     int       `json:"uid"`
	Name    string    `json:"name"`
	Cmd     string    `json:"cmd,omitempty"`
	Ran     float64   `json:"ran,omitempty"`      // ended: seconds it ran (as far as sluss saw)
	CPU     float64   `json:"cpu,omitempty"`      // ended: CPU seconds it used
	PeakRSS int64     `json:"peak_rss,omitempty"` // ended: the most memory sluss saw it use
}

// Running is a process running now, as the dashboard shows it.
type Running struct {
	Proc
	CPUPct  float64   `json:"cpu_pct"` // since the last snapshot; 100 = one core
	Started time.Time `json:"started"`
	Own     bool      `json:"own,omitempty"`
}

// View is what the dashboard is sent.
type View struct {
	At       time.Time `json:"at"`
	CPU      float64   `json:"cpu"` // now; 100 = one core
	CPUs     float64   `json:"cpus"`
	Mem      int64     `json:"mem"`
	MemMax   int64     `json:"mem_max"`
	Pids     int       `json:"pids"`
	PidsMax  int       `json:"pids_max"`
	From     string    `json:"from,omitempty"`
	PeakCPU  float64   `json:"peak_cpu"`
	PeakMem  int64     `json:"peak_mem"`
	CPUSecs  float64   `json:"cpu_secs"` // CPU time used since sluss started watching
	Seen     int       `json:"seen"`     // processes seen in all
	Warnings []string  `json:"warnings,omitempty"`
	Error    string    `json:"error,omitempty"`
	History  []Sample  `json:"history,omitempty"`
	Procs    []Running `json:"procs,omitempty"`
	Events   []Event   `json:"events,omitempty"`
}

// Warning is a limit the box came near, raised once until it is clear again.
type Warning struct {
	What string // "memory", "processes", "cpu"
	Text string
}

// Summary is what the audit log gets when the box ends: numbers and program names, never command lines.
type Summary struct {
	CPUSecs float64
	PeakCPU float64
	PeakMem int64
	MemMax  int64
	Seen    int
	Top     []string // "node 412.3s ×37": the programs that used the most CPU
}

type key struct {
	pid   int
	start uint64
}

type live struct {
	p       Proc
	cpuPct  float64
	started time.Time
	peakRSS int64
}

type program struct {
	n   int
	cpu float64
}

// Tracker keeps one box's numbers. Safe for concurrent use.
type Tracker struct {
	mu        sync.Mutex
	prev      *Snapshot
	prevAt    time.Time
	firstCPU  uint64
	view      View // the latest numbers (no history, processes or events)
	live      map[key]*live
	events    []Event
	hist      []Sample
	bStart    time.Time // the bucket being filled
	bCPU      float64
	bN        int
	bMem      int64
	warn      map[string]bool
	hotSince  time.Time
	progs     map[string]*program
	failCount int
}

func NewTracker() *Tracker {
	return &Tracker{live: map[key]*live{}, warn: map[string]bool{}, progs: map[string]*program{}}
}

// Add takes a snapshot taken at now, and returns the warnings it raised.
func (t *Tracker) Add(now time.Time, s *Snapshot) []Warning {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.failCount = 0
	t.view.Error = ""
	dt := 0.0
	if t.prev != nil {
		dt = now.Sub(t.prevAt).Seconds()
	} else {
		t.firstCPU = s.CPUUsec
	}
	cpu := 0.0
	if dt > 0 && s.CPUUsec >= t.prev.CPUUsec {
		cpu = float64(s.CPUUsec-t.prev.CPUUsec) / (dt * 1e6) * 100
	}
	boot := now.Add(-time.Duration(s.Uptime * float64(time.Second)))
	seen := map[key]bool{}
	for _, p := range s.Procs {
		k := key{p.PID, p.Start}
		seen[k] = true
		l := t.live[k]
		if l == nil {
			l = &live{started: boot.Add(time.Duration(p.Start) * time.Second / Hz)}
			t.live[k] = l
			t.view.Seen++
			if !Own(p) {
				t.prog(p.Name).n++
				t.event(Event{At: now, What: "started", PID: p.PID, UID: p.UID, Name: p.Name, Cmd: p.Cmd})
			}
		} else if dt > 0 && p.CPU >= l.p.CPU {
			l.cpuPct = float64(p.CPU-l.p.CPU) / Hz / dt * 100
		}
		l.p = p
		l.peakRSS = max(l.peakRSS, p.RSS)
	}
	for k, l := range t.live {
		if seen[k] {
			continue
		}
		delete(t.live, k)
		if Own(l.p) {
			continue
		}
		used := float64(l.p.CPU) / Hz
		t.prog(l.p.Name).cpu += used
		t.event(Event{At: now, What: "ended", PID: l.p.PID, UID: l.p.UID, Name: l.p.Name, Cmd: l.p.Cmd,
			Ran: now.Sub(l.started).Round(time.Second).Seconds(), CPU: used, PeakRSS: l.peakRSS})
	}
	t.prev, t.prevAt = s, now
	v := &t.view
	v.At, v.CPU, v.CPUs, v.Mem, v.MemMax, v.Pids, v.PidsMax, v.From = now, cpu, s.CPUs, s.Mem, s.MemMax, s.Pids, s.PidsMax, s.From
	v.PeakCPU, v.PeakMem = max(v.PeakCPU, cpu), max(v.PeakMem, s.Mem)
	if s.CPUUsec >= t.firstCPU {
		v.CPUSecs = float64(s.CPUUsec-t.firstCPU) / 1e6
	}
	t.addSample(now, cpu, s.Mem)
	return t.check(now, cpu, s)
}

// Failed notes that a snapshot could not be taken; it returns how many failed in a row.
func (t *Tracker) Failed(err error) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.failCount++
	t.view.Error = err.Error()
	return t.failCount
}

// prog is a program's totals (a process can change its name by exec'ing another program).
func (t *Tracker) prog(name string) *program {
	p := t.progs[name]
	if p == nil {
		p = &program{}
		t.progs[name] = p
	}
	return p
}

func (t *Tracker) event(e Event) {
	t.events = append(t.events, e)
	if len(t.events) > maxEvents {
		t.events = t.events[len(t.events)-maxEvents:]
	}
}

func (t *Tracker) addSample(now time.Time, cpu float64, mem int64) {
	if t.bN > 0 && now.Sub(t.bStart) >= Bucket {
		t.hist = append(t.hist, Sample{At: t.bStart, CPU: t.bCPU / float64(t.bN), Mem: t.bMem})
		cut := 0
		for cut < len(t.hist) && now.Sub(t.hist[cut].At) > Keep {
			cut++
		}
		t.hist = t.hist[cut:]
		t.bN, t.bCPU, t.bMem = 0, 0, 0
	}
	if t.bN == 0 {
		t.bStart = now
	}
	t.bN++
	t.bCPU += cpu
	t.bMem = max(t.bMem, mem)
}

// check raises a warning when a limit comes near, once until it is clear again.
func (t *Tracker) check(now time.Time, cpu float64, s *Snapshot) []Warning {
	var out []Warning
	set := func(what string, on bool, text string) {
		if on && !t.warn[what] {
			out = append(out, Warning{what, text})
		}
		t.warn[what] = on
	}
	set("memory", s.MemMax > 0 && s.Mem >= s.MemMax*9/10,
		fmt.Sprintf("memory %s of %s: near the limit, where the kernel stops its biggest process", Bytes(s.Mem), Bytes(s.MemMax)))
	set("processes", s.PidsMax > 0 && s.Pids >= s.PidsMax*9/10,
		fmt.Sprintf("%d of at most %d processes and threads: near the limit, where new ones fail", s.Pids, s.PidsMax))
	hot := s.CPUs > 0 && cpu >= s.CPUs*90
	if !hot {
		t.hotSince = time.Time{}
	} else if t.hotSince.IsZero() {
		t.hotSince = now
	}
	set("cpu", hot && now.Sub(t.hotSince) >= hotFor,
		fmt.Sprintf("all its %g cores busy for %v", s.CPUs, now.Sub(t.hotSince).Round(time.Minute)))
	return out
}

// warnings are the active ones, as text.
func (t *Tracker) warnings() []string {
	var out []string
	for _, w := range []string{"memory", "processes", "cpu"} {
		if t.warn[w] {
			switch w {
			case "memory":
				out = append(out, fmt.Sprintf("memory near the limit (%s of %s)", Bytes(t.view.Mem), Bytes(t.view.MemMax)))
			case "processes":
				out = append(out, fmt.Sprintf("processes near the limit (%d of %d)", t.view.Pids, t.view.PidsMax))
			case "cpu":
				out = append(out, fmt.Sprintf("every core busy since %s", t.hotSince.Format("15:04")))
			}
		}
	}
	return out
}

// Brief is the latest numbers and the history in points of every (for the session list).
func (t *Tracker) Brief(every time.Duration) View {
	t.mu.Lock()
	defer t.mu.Unlock()
	v := t.view
	v.Warnings = t.warnings()
	v.History = Downsample(t.hist, every)
	return v
}

// Full is everything: the history at full resolution, the processes running now (as a tree, parents first) and
// the latest events.
func (t *Tracker) Full() View {
	t.mu.Lock()
	defer t.mu.Unlock()
	v := t.view
	v.Warnings = t.warnings()
	v.History = append([]Sample(nil), t.hist...)
	v.Events = append([]Event(nil), t.events...)
	all := make([]Running, 0, len(t.live))
	for _, l := range t.live {
		all = append(all, Running{Proc: l.p, CPUPct: l.cpuPct, Started: l.started, Own: Own(l.p)})
	}
	v.Procs = Tree(all)
	return v
}

// Find is a running process by pid.
func (t *Tracker) Find(pid int) (Running, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, l := range t.live {
		if l.p.PID == pid {
			return Running{Proc: l.p, CPUPct: l.cpuPct, Started: l.started, Own: Own(l.p)}, true
		}
	}
	return Running{}, false
}

// Summary is for the audit log when the box ends.
func (t *Tracker) Summary() Summary {
	t.mu.Lock()
	defer t.mu.Unlock()
	cpu := map[string]float64{}
	for n, p := range t.progs {
		cpu[n] = p.cpu
	}
	for _, l := range t.live {
		if !Own(l.p) {
			cpu[l.p.Name] += float64(l.p.CPU) / Hz
		}
	}
	names := make([]string, 0, len(cpu))
	for n := range cpu {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool {
		if cpu[names[i]] != cpu[names[j]] {
			return cpu[names[i]] > cpu[names[j]]
		}
		return names[i] < names[j]
	})
	if len(names) > 10 {
		names = names[:10]
	}
	s := Summary{CPUSecs: t.view.CPUSecs, PeakCPU: t.view.PeakCPU, PeakMem: t.view.PeakMem, MemMax: t.view.MemMax, Seen: t.view.Seen}
	for _, n := range names {
		s.Top = append(s.Top, fmt.Sprintf("%s %.1fs ×%d", n, cpu[n], max(t.prog(n).n, 1)))
	}
	return s
}

// Downsample averages the CPU and keeps the most memory per period.
func Downsample(h []Sample, every time.Duration) []Sample {
	if every <= Bucket {
		return append([]Sample(nil), h...)
	}
	var out []Sample
	var cur Sample
	n := 0
	for _, s := range h {
		at := s.At.Truncate(every)
		if n > 0 && !at.Equal(cur.At) {
			cur.CPU /= float64(n)
			out = append(out, cur)
			n = 0
		}
		if n == 0 {
			cur = Sample{At: at}
		}
		cur.CPU += s.CPU
		cur.Mem = max(cur.Mem, s.Mem)
		n++
	}
	if n > 0 {
		cur.CPU /= float64(n)
		out = append(out, cur)
	}
	return out
}

// Tree orders processes parents first, each followed by its children (by pid); orphans are roots.
func Tree(all []Running) []Running {
	byPID := map[int]bool{}
	kids := map[int][]Running{}
	for _, p := range all {
		byPID[p.PID] = true
	}
	var roots []Running
	for _, p := range all {
		if p.PPID == 0 || !byPID[p.PPID] || p.PPID == p.PID {
			roots = append(roots, p)
		} else {
			kids[p.PPID] = append(kids[p.PPID], p)
		}
	}
	byPid := func(l []Running) { sort.Slice(l, func(i, j int) bool { return l[i].PID < l[j].PID }) }
	byPid(roots)
	out := make([]Running, 0, len(all))
	var walk func(p Running, depth int)
	done := map[int]bool{}
	walk = func(p Running, depth int) {
		if done[p.PID] || depth > 64 {
			return
		}
		done[p.PID] = true
		out = append(out, p)
		c := kids[p.PID]
		byPid(c)
		for _, k := range c {
			walk(k, depth+1)
		}
	}
	for _, r := range roots {
		walk(r, 0)
	}
	return out
}

// Descendants are pid's children, their children and so on, among procs.
func Descendants(procs []Proc, pid int) []Proc {
	kids := map[int][]Proc{}
	for _, p := range procs {
		if p.PID != p.PPID {
			kids[p.PPID] = append(kids[p.PPID], p)
		}
	}
	var out []Proc
	seen := map[int]bool{pid: true}
	queue := []int{pid}
	for len(queue) > 0 {
		q := queue[0]
		queue = queue[1:]
		for _, k := range kids[q] {
			if !seen[k.PID] {
				seen[k.PID] = true
				out = append(out, k)
				queue = append(queue, k.PID)
			}
		}
	}
	return out
}

// Bytes is a size for people: 512 MB, 1.9 GB.
func Bytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%d MB", n>>20)
	case n >= 1<<10:
		return fmt.Sprintf("%d kB", n>>10)
	}
	return fmt.Sprintf("%d B", n)
}
