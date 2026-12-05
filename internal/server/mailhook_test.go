package server

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/joakimeriksson/sluss/internal/agents"
)

// The mail hook hands a box session its own unread messages (and only its own), at most a budget's worth at a time.
func TestMailHook(t *testing.T) {
	h, f := boxHarness(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() { _ = (&http.Server{Handler: h.sv.Handler()}).Serve(ln) }()

	_, _, done := h.open("claude-dev", h.proj)
	defer done()
	bc, err := f.mcp()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bc.Close() })
	_, boxName := newMCP(t, bc, bufio.NewReader(bc))
	codex, _ := hostMail(t, ln.Addr().String(), "codex", "/Users/x/work/site")

	take := func() (msgs []map[string]any, more bool) {
		t.Helper()
		c, err := f.route(agents.MailHookTarget)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(c, "POST /take HTTP/1.1\r\nHost: mailhook.sluss.internal\r\nContent-Length: 0\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("take: %v %v", resp, err)
		}
		var v struct {
			You      []string         `json:"you"`
			Messages []map[string]any `json:"messages"`
			More     bool             `json:"more"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&v)
		if len(v.You) != 1 || v.You[0] != boxName {
			t.Fatalf("you: %v (box %s)", v.You, boxName)
		}
		return v.Messages, v.More
	}

	if msgs, _ := take(); len(msgs) != 0 {
		t.Fatalf("no mail yet: %v", msgs)
	}
	codex.tool("send", map[string]any{"to": boxName, "text": "hej från codex"})
	msgs, more := take()
	if len(msgs) != 1 || msgs[0]["text"] != "hej från codex" || more {
		t.Fatalf("take: %v more=%v", msgs, more)
	}
	if msgs, _ := take(); len(msgs) != 0 {
		t.Fatalf("taken twice: %v", msgs)
	}
	// more than one budget: the rest waits
	big := strings.Repeat("x", mailHookBudget-3)
	codex.tool("send", map[string]any{"to": boxName, "text": big})
	codex.tool("send", map[string]any{"to": boxName, "text": "second"})
	if msgs, more := take(); len(msgs) != 1 || !more {
		t.Fatalf("budget: %d messages, more=%v", len(msgs), more)
	}
	if msgs, more := take(); len(msgs) != 1 || msgs[0]["text"] != "second" || more {
		t.Fatalf("the rest: %v more=%v", msgs, more)
	}
	if b := readFile(t, h.audit); !strings.Contains(b, `"by":"hook"`) || !strings.Contains(b, `"what":"delivered"`) {
		t.Error("deliveries are not in the audit log")
	}
	// other requests are refused
	c, _ := f.route(agents.MailHookTarget)
	fmt.Fprintf(c, "GET /take HTTP/1.1\r\nHost: x\r\n\r\n")
	if resp, err := http.ReadResponse(bufio.NewReader(c), nil); err != nil || resp.StatusCode != 404 {
		t.Errorf("GET: %v %v", resp, err)
	}
	c.Close()
}
