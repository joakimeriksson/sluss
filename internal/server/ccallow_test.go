package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// dash runs a dashboard handler with a JSON body and an {id} path value.
func dash(t *testing.T, h *ccHarness, fn string, id string, body any) (int, string) {
	t.Helper()
	b, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", "/x", bytes.NewReader(b))
	if id != "" {
		req.SetPathValue("id", id)
	}
	w := httptest.NewRecorder()
	switch fn {
	case "package":
		h.sv.dashCCPackage(w, req)
	case "grant":
		h.sv.dashCCGrant(w, req)
	case "answer":
		h.sv.dashCCAnswer(w, req)
	case "freeze":
		h.sv.dashCCFreeze(w, req)
	default:
		t.Fatalf("unknown handler %s", fn)
	}
	return w.Code, w.Body.String()
}

func TestAllowPackages(t *testing.T) {
	h, f := boxHarness(t)
	h.sv.cfg.AllowPackages = map[string][]string{"lab": {"192.168.1.7:1883", "10.0.0.5:22"}}

	// made in the dashboard: validated, saved in the data folder, never this computer
	if code, body := dash(t, h, "package", "", map[string]any{"name": "maven", "entries": []string{"repo.maven.apache.org", "repo1.maven.org"}}); code != 200 {
		t.Fatalf("make a package: %d %s", code, body)
	}
	if code, _ := dash(t, h, "package", "", map[string]any{"name": "bad", "entries": []string{"127.0.0.1:11434"}}); code != 400 {
		t.Fatalf("a package may not hold this computer: %d", code)
	}
	if code, _ := dash(t, h, "package", "", map[string]any{"name": "Bad Name", "entries": []string{"example.org"}}); code != 400 {
		t.Fatalf("package names are a-z, 0-9 and -: %d", code)
	}
	if code, _ := dash(t, h, "package", "", map[string]any{"name": "lab", "entries": []string{"example.org"}}); code != 400 {
		t.Fatalf("gate.json's packages are changed in gate.json: %d", code)
	}
	raw, err := os.ReadFile(filepath.Join(h.data, "allow-packages.json"))
	if err != nil || !strings.Contains(string(raw), "repo1.maven.org:443") || strings.Contains(string(raw), "192.168.1.7") {
		t.Fatalf("saved file (only the dashboard's packages): %s %v", raw, err)
	}
	if st, _ := os.Stat(filepath.Join(h.data, "allow-packages.json")); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}

	// -pkg at start
	if _, code, done := h.open2("claude-dev", h.proj, nil, []string{"nope"}); code != 400 {
		t.Fatalf("an unknown package: HTTP %d", code)
	} else {
		done()
	}
	first, code, done := h.open2("claude-dev", h.proj, nil, []string{"lab"})
	defer done()
	if code != 200 {
		t.Fatalf("HTTP %d %v", code, first)
	}
	id, _ := first["session"].(string)
	if got := strings.Join(f.grants.List(), " "); got != "10.0.0.5:22 192.168.1.7:1883" {
		t.Fatalf("grants from -pkg lab: %q", got)
	}
	// and from the dashboard, a package at once; removing it takes all of its entries back
	if code, body := dash(t, h, "grant", id, map[string]any{"package": "maven"}); code != 200 || !strings.Contains(body, "repo.maven.apache.org:443") {
		t.Fatalf("grant a package: %d %s", code, body)
	}
	if code, _ := dash(t, h, "grant", id, map[string]any{"package": "lab", "remove": true}); code != 200 {
		t.Fatal("remove a package")
	}
	if got := strings.Join(f.grants.List(), " "); got != "repo.maven.apache.org:443 repo1.maven.org:443" {
		t.Fatalf("after: %q", got)
	}
	// deleted in the dashboard
	if code, _ := dash(t, h, "package", "", map[string]any{"name": "maven"}); code != 200 {
		t.Fatal("delete a package")
	}
	raw, _ = os.ReadFile(h.audit)
	for _, want := range []string{`"event":"cc_package"`, `"package":"lab"`, `"by":"sluss claude -pkg"`, `"package":"maven"`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("audit log lacks %s", want)
		}
	}
}

func TestAskAllowRefuseAndTimeout(t *testing.T) {
	h, f := boxHarness(t)
	var mu sync.Mutex
	var notes []string
	h.sv.Prompt = func(ctx context.Context, title, text string) string { // a dialog nobody clicks
		mu.Lock()
		notes = append(notes, text)
		mu.Unlock()
		<-ctx.Done()
		return ""
	}
	first, _, done := h.open("claude-dev", h.proj)
	defer done()
	id, _ := first["session"].(string)

	waitAsk := func(target string) string {
		t.Helper()
		for i := 0; i < 200; i++ {
			h.sv.ccMu.Lock()
			for _, a := range h.sv.pendingAsks() {
				if a.Target == target {
					h.sv.ccMu.Unlock()
					return a.ID
				}
			}
			h.sv.ccMu.Unlock()
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("no question about %s", target)
		return ""
	}

	// allow: the waiting connection goes through, and the grant stays for the session
	res := make(chan bool, 2)
	go func() { res <- f.grants.Ask("10.0.0.9:22") }()
	go func() { res <- f.grants.Ask("10.0.0.9:22") }() // a second attempt waits for the same question
	ask := waitAsk("10.0.0.9:22")
	if code, body := dash(t, h, "answer", ask, map[string]bool{"allow": true}); code != 200 {
		t.Fatalf("answer: %d %s", code, body)
	}
	if !<-res || !<-res {
		t.Fatal("both waiting connections must be allowed")
	}
	if !strings.Contains(strings.Join(f.grants.List(), " "), "10.0.0.9:22") {
		t.Fatal("an allowed question is a grant for the session")
	}
	h.sv.ccMu.Lock()
	n := len(h.sv.asks)
	h.sv.ccMu.Unlock()
	if n != 0 {
		t.Fatalf("one question per target: %d left", n)
	}

	// refuse: refused now and not asked again in this session
	go func() { res <- f.grants.Ask("evil.example.org:443") }()
	ask = waitAsk("evil.example.org:443")
	dash(t, h, "answer", ask, map[string]bool{"allow": false})
	if <-res {
		t.Fatal("refused")
	}
	if f.grants.Ask("evil.example.org:443") {
		t.Fatal("a refused target is not asked about again")
	}
	// right after a refusal, every new question in the session is refused at once (airlock's cooldown)
	h.sv.ccMu.Lock()
	before := len(h.sv.asks)
	h.sv.ccMu.Unlock()
	if f.grants.Ask("other.example.org:443") {
		t.Fatal("refused during the cooldown")
	}
	h.sv.ccMu.Lock()
	after := len(h.sv.asks)
	h.sv.ccMu.Unlock()
	if after != before {
		t.Fatal("no question is asked during the cooldown")
	}
	oldCool := askCooldown
	askCooldown = 0
	defer func() { askCooldown = oldCool }()

	// no answer: refused after askWait, quiet for askQuiet
	old := askWait
	askWait = 50 * time.Millisecond
	defer func() { askWait = old }()
	if f.grants.Ask("slow.example.org:443") {
		t.Fatal("no answer is a refusal")
	}

	// frozen while the question waited: an allow does not let it through
	askWait = 5 * time.Second
	go func() { res <- f.grants.Ask("10.0.0.10:22") }()
	ask = waitAsk("10.0.0.10:22")
	dash(t, h, "freeze", id, map[string]bool{"frozen": true})
	dash(t, h, "answer", ask, map[string]bool{"allow": true})
	if <-res {
		t.Fatal("a frozen session gets no connection, whatever the answer")
	}
	if f.grants.Ask("10.0.0.11:22") {
		t.Fatal("a frozen session is not asked about anything")
	}

	time.Sleep(20 * time.Millisecond) // notifications run in their own goroutines
	mu.Lock()
	if len(notes) < 3 {
		t.Fatalf("each question notifies: %v", notes)
	}
	mu.Unlock()
	raw, _ := os.ReadFile(h.audit)
	for _, want := range []string{`"event":"cc_ask"`, `"what":"asked"`, `"what":"answered"`, `"what":"no answer"`, `"target":"evil.example.org:443"`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("audit log lacks %s", want)
		}
	}
}

func TestAnswerInTheDialog(t *testing.T) {
	h, f := boxHarness(t)
	oldCool := askCooldown
	askCooldown = 0
	defer func() { askCooldown = oldCool }()
	h.sv.EnableDashboard("127.0.0.1:47840", h.audit)
	var mu sync.Mutex
	reply := map[string]string{"10.0.0.9:22": "allow", "evil.example.org:443": "deny", "docs.example.org:443": "open"}
	var opened []string
	h.sv.Prompt = func(ctx context.Context, title, text string) string {
		for target, r := range reply {
			if strings.Contains(text, target) {
				return r // "open": the dashboard opens, and the question waits there
			}
		}
		return ""
	}
	h.sv.Open = func(u string) { mu.Lock(); opened = append(opened, u); mu.Unlock() }
	_, _, done := h.open("claude-dev", h.proj)
	defer done()

	if !f.grants.Ask("10.0.0.9:22") {
		t.Fatal("allowed in the dialog")
	}
	if !strings.Contains(strings.Join(f.grants.List(), " "), "10.0.0.9:22") {
		t.Fatal("a dialog's allow is a grant for the session")
	}
	if f.grants.Ask("evil.example.org:443") || f.grants.Ask("evil.example.org:443") {
		t.Fatal("refused in the dialog, and not asked again")
	}

	old := askWait
	askWait = 200 * time.Millisecond
	defer func() { askWait = old }()
	if f.grants.Ask("docs.example.org:443") {
		t.Fatal("opening the dashboard is no answer")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(opened) != 1 || !strings.Contains(opened[0], "/#t=") || !strings.HasSuffix(opened[0], "&v=claude") {
		t.Fatalf("open: a one-time link to the Claude Code view: %v", opened)
	}
	raw, _ := os.ReadFile(h.audit)
	if !strings.Contains(string(raw), `"by":"dialog"`) {
		t.Fatal("a dialog's answer is in the audit log")
	}
}
