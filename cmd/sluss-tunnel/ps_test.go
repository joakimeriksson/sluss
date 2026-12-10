package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/joakimeriksson/sluss/internal/procs"
)

// fakeProc writes /proc/<pid>/{stat,status,cmdline} under root.
func fakeProc(t *testing.T, root string, pid, ppid int, name string, start int, cmd string) {
	t.Helper()
	d := filepath.Join(root, fmt.Sprint(pid))
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	f := make([]string, 52)
	for i := range f {
		f[i] = "0"
	}
	f[0], f[1], f[2], f[3], f[21] = fmt.Sprint(pid), "("+name+")", "S", fmt.Sprint(ppid), fmt.Sprint(start)
	for n, v := range map[string]string{"stat": strings.Join(f, " "), "status": "Uid:\t1000\t1000\t1000\t1000\n",
		"cmdline": strings.ReplaceAll(cmd, " ", "\x00")} {
		if err := os.WriteFile(filepath.Join(d, n), []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func capture(t *testing.T, f func() int) (int, killResult) {
	t.Helper()
	r, w, _ := os.Pipe()
	old := os.Stdout
	os.Stdout = w
	code := f()
	os.Stdout = old
	_ = w.Close()
	b, _ := io.ReadAll(r)
	var res killResult
	if err := json.Unmarshal(b, &res); err != nil {
		t.Fatalf("output %q: %v", b, err)
	}
	return code, res
}

func TestKill(t *testing.T) {
	root := t.TempDir()
	pr := filepath.Join(root, "proc")
	_ = os.MkdirAll(pr, 0o755)
	_ = os.WriteFile(filepath.Join(pr, "uptime"), []byte("100 100"), 0o644)
	_ = os.WriteFile(filepath.Join(pr, "stat"), []byte("cpu 1 1 1 1 1 1 1 1 1 1\ncpu0 1 1 1 1 1 1 1 1 1 1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(pr, "meminfo"), []byte("MemTotal: 1000 kB\nMemAvailable: 500 kB\n"), 0o644)
	fakeProc(t, pr, 1, 0, "docker-init", 1, "/sbin/docker-init")
	fakeProc(t, pr, 5, 1, "sluss-tunnel", 2, "/opt/sluss/sluss-tunnel init")
	fakeProc(t, pr, 7, 0, "node", 10, "node claude")
	fakeProc(t, pr, 8, 7, "npm", 20, "npm run dev")
	fakeProc(t, pr, 9, 8, "node", 30, "node server.js") // ignores SIGTERM
	fakeProc(t, pr, 10, 7, "sluss-tunnel", 40, "/opt/sluss/sluss-tunnel mcp")
	roots := procs.Roots{Proc: pr, Cgroup: filepath.Join(root, "none")}
	var sent []string
	sendSignal = func(pid int, sig syscall.Signal) error {
		sent = append(sent, fmt.Sprintf("%d %v", pid, sig))
		if sig == syscall.SIGKILL || pid != 9 {
			_ = os.RemoveAll(filepath.Join(pr, fmt.Sprint(pid)))
		}
		return nil
	}
	killWait = 300 * time.Millisecond
	defer func() {
		sendSignal = func(pid int, sig syscall.Signal) error { return syscall.Kill(pid, sig) }
		killWait = 3 * time.Second
	}()

	if code, res := capture(t, func() int { return killMode(roots, []string{"8", "20"}) }); code != 0 || res.Stopped != 1 || res.Killed != 1 || res.Left != 0 {
		t.Errorf("kill npm: %d %+v (sent %v)", code, res, sent)
	}
	if strings.Contains(strings.Join(sent, ","), "10 ") || strings.Contains(strings.Join(sent, ","), "7 ") {
		t.Errorf("signalled the agent or sluss's own: %v", sent)
	}
	sent = nil
	for _, c := range [][]string{{"5", "2"}, {"1", "1"}, {"7", "11"}, {"x", "1"}, {"7"}} {
		if code, res := capture(t, func() int { return killMode(roots, c) }); code == 0 || res.Error == "" {
			t.Errorf("kill %v: %d %+v", c, code, res)
		}
	}
	if len(sent) != 0 {
		t.Errorf("signalled %v", sent)
	}
}
