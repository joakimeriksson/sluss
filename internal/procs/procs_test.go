package procs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, dir, name, text string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// stat is a /proc/<pid>/stat line: pid (name) state ppid … flags(9) … utime(14) stime(15) … start(22) vsize rss(24) …
func stat(pid int, name, state string, ppid int, flags, utime, stime, start, rss uint64) string {
	f := make([]string, 52)
	for i := range f {
		f[i] = "0"
	}
	f[0], f[1], f[2] = itoa(uint64(pid)), "("+name+")", state
	f[3], f[8], f[13], f[14], f[21], f[23] = itoa(uint64(ppid)), itoa(flags), itoa(utime), itoa(stime), itoa(start), itoa(rss)
	return strings.Join(f, " ") + "\n"
}

func itoa(n uint64) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

func proc(t *testing.T, root string, pid int, name string, ppid, uid int, cpu, start, rssPages uint64, cmd string) {
	d := filepath.Join(root, itoa(uint64(pid)))
	write(t, d, "stat", stat(pid, name, "S", ppid, 0, cpu, 0, start, rssPages))
	write(t, d, "status", "Name:\t"+name+"\nUid:\t"+itoa(uint64(uid))+"\t"+itoa(uint64(uid))+"\t0\t0\n")
	write(t, d, "cmdline", strings.ReplaceAll(cmd, " ", "\x00")+"\x00")
}

func TestReadCgroup(t *testing.T) {
	dir := t.TempDir()
	pr, cg := filepath.Join(dir, "proc"), filepath.Join(dir, "cg")
	write(t, pr, "uptime", "1000.50 3000.00\n")
	proc(t, pr, 1, "docker-init", 0, 0, 1, 10, 100, "/sbin/docker-init -- /opt/sluss/sluss-tunnel init")
	proc(t, pr, 7, "node", 0, 1000, 500, 200, 2000, "node /usr/bin/claude --mcp-config x")
	proc(t, pr, 9, "my (odd) name", 7, 1000, 3, 300, 10, "sh -c echo\x01hi")
	proc(t, pr, 11, "self", 0, 1000, 0, 400, 1, "/opt/sluss/sluss-tunnel ps")
	write(t, filepath.Join(pr, "12"), "stat", stat(12, "kworker/0:1", "I", 2, pfKthread, 0, 0, 0, 0))
	write(t, cg, "memory.current", "500000000\n")
	write(t, cg, "memory.stat", "anon 1\ninactive_file 100000000\n")
	write(t, cg, "memory.max", "2147483648\n")
	write(t, cg, "cpu.stat", "usage_usec 9000000\nuser_usec 1\n")
	write(t, cg, "cpu.max", "200000 100000\n")
	write(t, cg, "pids.current", "42\n")
	write(t, cg, "pids.max", "256\n")
	s, err := Read(Roots{pr, cg}, 11)
	if err != nil {
		t.Fatal(err)
	}
	if s.From != "cgroup" || s.Mem != 400000000 || s.MemMax != 2147483648 || s.CPUUsec != 9000000 || s.CPUs != 2 ||
		s.Pids != 42 || s.PidsMax != 256 || s.Uptime != 1000.5 {
		t.Errorf("snapshot %+v", s)
	}
	if len(s.Procs) != 3 {
		t.Fatalf("procs %+v (self and the kernel thread must be left out)", s.Procs)
	}
	n := s.Procs[1]
	if n.PID != 7 || n.UID != 1000 || n.CPU != 500 || n.Start != 200 || n.RSS != 2000*int64(os.Getpagesize()) ||
		n.Cmd != "node /usr/bin/claude --mcp-config x" || n.Name != "node" {
		t.Errorf("node %+v", n)
	}
	if o := s.Procs[2]; o.Name != "my (odd) name" || o.PPID != 7 || o.Cmd != "sh -c echo?hi" {
		t.Errorf("odd %+v", o)
	}
	if !Own(s.Procs[0]) || Own(n) {
		t.Error("own")
	}
}

func TestReadVM(t *testing.T) {
	dir := t.TempDir()
	pr := filepath.Join(dir, "proc")
	write(t, pr, "uptime", "50.0 10.0\n")
	write(t, pr, "stat", "cpu  100 5 50 1000 20 3 2 7 40 0\ncpu0 1 1 1 1 1 1 1 1 1 1\ncpu1 1 1 1 1 1 1 1 1 1 1\nintr 5\n")
	write(t, pr, "meminfo", "MemTotal:        2048000 kB\nMemFree:  100 kB\nMemAvailable:    1024000 kB\n")
	proc(t, pr, 1, "vminitd", 0, 0, 1, 1, 1, "/sbin/vminitd")
	s, err := Read(Roots{pr, filepath.Join(dir, "none")}, 0)
	if err != nil {
		t.Fatal(err)
	}
	// busy = user 100 + nice 5 + system 50 + irq 3 + softirq 2 = 160 ticks
	if s.From != "vm" || s.CPUUsec != 1600000 || s.CPUs != 2 || s.MemMax != 2048000*1024 || s.Mem != 1024000*1024 || s.Pids != 1 {
		t.Errorf("snapshot %+v", s)
	}
}

func TestTracker(t *testing.T) {
	tr := NewTracker()
	t0 := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	snap := func(cpuUsec uint64, mem int64, ps ...Proc) *Snapshot {
		return &Snapshot{Uptime: 100, CPUUsec: cpuUsec, CPUs: 2, Mem: mem, MemMax: 1000, Pids: len(ps), PidsMax: 256, From: "cgroup", Procs: ps}
	}
	initp := Proc{PID: 1, Name: "docker-init", Start: 1}
	node := Proc{PID: 7, PPID: 0, UID: 1000, Name: "node", Cmd: "node claude", Start: 5000, CPU: 100, RSS: 10}
	if w := tr.Add(t0, snap(0, 100, initp, node)); len(w) != 0 {
		t.Errorf("warnings %v", w)
	}
	npm := Proc{PID: 20, PPID: 7, UID: 1000, Name: "npm", Cmd: "npm install", Start: 9000, CPU: 0, RSS: 50}
	node.CPU = 400 // 3 s of CPU in 3 s: one core
	tr.Add(t0.Add(3*time.Second), snap(6e6, 950, initp, node, npm))
	v := tr.Full()
	if v.CPU != 200 || v.Mem != 950 || len(v.Procs) != 3 {
		t.Fatalf("view %+v", v)
	}
	if v.Procs[1].PID != 7 || v.Procs[1].CPUPct != 100 || v.Procs[2].PID != 20 {
		t.Errorf("tree %+v", v.Procs)
	}
	if want := t0.Add(-100 * time.Second).Add(50 * time.Second); !v.Procs[1].Started.Equal(want) {
		t.Errorf("started %v, want %v", v.Procs[1].Started, want)
	}
	if len(v.Warnings) != 1 || !strings.Contains(v.Warnings[0], "memory") {
		t.Errorf("warnings %v", v.Warnings)
	}
	npm.CPU, npm.RSS = 0, 80
	tr.Add(t0.Add(6*time.Second), snap(9e6, 100, initp, node, npm))
	// npm ends; a short process came and went between snapshots unseen
	w := tr.Add(t0.Add(9*time.Second), snap(9e6, 100, initp, node))
	if len(w) != 0 {
		t.Errorf("warnings %v", w)
	}
	v = tr.Full()
	var ended *Event
	for i, e := range v.Events {
		if e.What == "ended" {
			ended = &v.Events[i]
		}
		if e.Name == "docker-init" {
			t.Error("the box's own process is an event")
		}
	}
	if ended == nil || ended.PID != 20 || ended.PeakRSS != 80 || ended.Cmd != "npm install" {
		t.Fatalf("events %+v", v.Events)
	}
	if v.Seen != 3 || v.CPUSecs != 9 || v.PeakCPU != 200 || v.PeakMem != 950 || len(v.Warnings) != 0 {
		t.Errorf("view %+v", v)
	}
	sum := tr.Summary()
	if len(sum.Top) != 2 || !strings.HasPrefix(sum.Top[0], "node 4.0s ×1") {
		t.Errorf("summary %+v", sum)
	}
	if _, ok := tr.Find(7); !ok {
		t.Error("find")
	}
	if _, ok := tr.Find(20); ok {
		t.Error("found an ended process")
	}
}

func TestTrackerHotAndHistory(t *testing.T) {
	tr := NewTracker()
	t0 := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	var raised []Warning
	usec := uint64(0)
	for i := 0; i <= 120; i++ { // 6 minutes at 2 cores, every 3 s
		usec += 6e6
		raised = append(raised, tr.Add(t0.Add(time.Duration(i)*3*time.Second), &Snapshot{CPUUsec: usec, CPUs: 2, Mem: int64(i)})...)
	}
	if len(raised) != 1 || raised[0].What != "cpu" {
		t.Errorf("raised %+v", raised)
	}
	b := tr.Brief(time.Minute)
	if len(b.History) < 5 || len(b.History) > 7 || b.History[1].CPU != 200 {
		t.Errorf("history %+v", b.History)
	}
	if full := tr.Full(); len(full.History) < 20 {
		t.Errorf("full history %d points", len(full.History))
	}
	if tr.Failed(os.ErrNotExist) != 1 || tr.Failed(os.ErrNotExist) != 2 || tr.Brief(time.Minute).Error == "" {
		t.Error("failures")
	}
	tr.Add(t0.Add(time.Hour), &Snapshot{CPUs: 2})
	if tr.Brief(time.Minute).Error != "" {
		t.Error("error kept after a good snapshot")
	}
}

func TestDescendants(t *testing.T) {
	ps := []Proc{{PID: 1}, {PID: 7, PPID: 1}, {PID: 8, PPID: 7}, {PID: 9, PPID: 8}, {PID: 10, PPID: 1}, {PID: 11, PPID: 11}}
	d := Descendants(ps, 7)
	if len(d) != 2 || d[0].PID != 8 || d[1].PID != 9 {
		t.Errorf("%+v", d)
	}
}
