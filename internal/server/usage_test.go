package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/joakimeriksson/sluss/internal/procs"
)

func TestUsage(t *testing.T) {
	h, f := boxHarness(t)
	usageEvery = 20 * time.Millisecond
	defer func() { usageEvery = 3 * time.Second }()
	var mu sync.Mutex
	var cpu uint64
	mem := int64(100 << 20)
	var calls []string
	node := procs.Proc{PID: 7, UID: 1000, Name: "node", Start: 500, Cmd: "node claude --token-is-not-for-the-log"}
	h.sv.BoxExec = func(_ context.Context, driver, box, user string, argv []string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, driver+" "+box+" "+user+" "+strings.Join(argv, " "))
		if argv[1] == "kill" {
			return []byte(`{"stopped":2,"killed":0,"left":0}` + "\n"), nil
		}
		cpu += 60000 // 3% of a core every 20 ms
		node.CPU += 1
		s := procs.Snapshot{Uptime: 100, CPUUsec: cpu, CPUs: 2, Mem: mem, MemMax: 1 << 30, Pids: 3, PidsMax: 256, From: "cgroup",
			Procs: []procs.Proc{{PID: 1, Name: "docker-init", Start: 1}, node, {PID: 9, PPID: 7, UID: 1000, Name: "npm", Start: 900, Cmd: "npm install"}}}
		return json.Marshal(s)
	}
	first, _, done := h.open("claude-dev", h.proj)
	id, _ := first["session"].(string)

	get := func() map[string]any {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/dash/api/cc/"+id+"/usage", nil)
		r.SetPathValue("id", id)
		h.sv.dashUsage(w, r)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		u, _ := get()["usage"].(map[string]any)
		if ps, _ := u["procs"].([]any); len(ps) == 3 && u["cpu"].(float64) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no usage: %v", get())
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	if !strings.HasPrefix(calls[0], "docker sluss-box-test 1000:1000 /opt/sluss/sluss-tunnel ps") {
		t.Errorf("ps ran as %q", calls[0])
	}
	mu.Unlock()

	// the session list gets the brief view
	w := httptest.NewRecorder()
	h.sv.dashCC(w, httptest.NewRequest("GET", "/dash/api/cc", nil))
	if !strings.Contains(w.Body.String(), `"usage":{`) || !strings.Contains(w.Body.String(), `"mem_max":1073741824`) {
		t.Errorf("dashCC: %s", w.Body)
	}

	kill := func(pid int) (int, string) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/dash/api/cc/"+id+"/kill", strings.NewReader(`{"pid":`+itoa(pid)+`}`))
		r.SetPathValue("id", id)
		h.sv.dashKill(w, r)
		return w.Code, w.Body.String()
	}
	if code, body := kill(1); code != 400 {
		t.Errorf("killing init: %d %s", code, body)
	}
	if code, body := kill(4242); code != 404 {
		t.Errorf("killing a pid that is not there: %d %s", code, body)
	}
	if code, body := kill(9); code != 200 || !strings.Contains(body, `"stopped":2`) {
		t.Errorf("kill npm: %d %s", code, body)
	}
	mu.Lock()
	found := false
	for _, c := range calls {
		found = found || c == "docker sluss-box-test 1000:1000 /opt/sluss/sluss-tunnel kill 9 900"
	}
	mu.Unlock()
	if !found {
		t.Errorf("kill not run with pid and start time: %v", calls)
	}

	// near the memory limit: warned once, in the audit log and the trace
	mu.Lock()
	mem = 1000 << 20
	mu.Unlock()
	deadline = time.Now().Add(3 * time.Second)
	for !strings.Contains(readFile(t, h.audit), `"cc_usage_warning"`) {
		if time.Now().After(deadline) {
			t.Fatal("no memory warning")
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if n := strings.Count(readFile(t, h.audit), `"cc_usage_warning"`); n != 1 {
		t.Errorf("%d warnings, want 1", n)
	}

	done()
	<-f.stopped
	deadline = time.Now().Add(3 * time.Second)
	for !strings.Contains(readFile(t, h.audit), `"event":"cc_usage"`) {
		if time.Now().After(deadline) {
			t.Fatal("no summary at the end")
		}
		time.Sleep(10 * time.Millisecond)
	}
	log := readFile(t, h.audit)
	if !strings.Contains(log, `"cc_kill"`) || !strings.Contains(log, `"program":"npm"`) || !strings.Contains(log, `node `) {
		t.Errorf("audit: %s", log)
	}
	if strings.Contains(log, "token-is-not-for-the-log") || strings.Contains(log, "npm install") {
		t.Error("a command line reached the audit log")
	}
	if u, _ := get()["usage"].(map[string]any); u == nil || u["procs"] != nil {
		t.Errorf("after the end: history kept, no process list: %v", u)
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }
