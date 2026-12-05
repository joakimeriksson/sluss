package server

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// mcpClient speaks sluss-mail's MCP over a connection.
type mcpClient struct {
	t  *testing.T
	c  net.Conn
	r  *bufio.Reader
	id int
}

func (m *mcpClient) call(method string, params any) map[string]any {
	m.t.Helper()
	m.id++
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": m.id, "method": method, "params": params})
	_ = m.c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := m.c.Write(append(b, '\n')); err != nil {
		m.t.Fatal(err)
	}
	for {
		line, err := m.r.ReadBytes('\n')
		if err != nil {
			m.t.Fatalf("%s: %v", method, err)
		}
		var resp map[string]any
		_ = json.Unmarshal(line, &resp)
		if id, _ := resp["id"].(float64); int(id) == m.id {
			return resp
		}
	}
}

// tool calls a tool and returns its text and whether it is an error.
func (m *mcpClient) tool(name string, args map[string]any) (string, bool) {
	m.t.Helper()
	res, _ := m.call("tools/call", map[string]any{"name": name, "arguments": args})["result"].(map[string]any)
	content, _ := res["content"].([]any)
	if len(content) == 0 {
		m.t.Fatalf("%s: no content: %v", name, res)
	}
	text, _ := content[0].(map[string]any)["text"].(string)
	isErr, _ := res["isError"].(bool)
	return text, isErr
}

func newMCP(t *testing.T, c net.Conn, r *bufio.Reader) (*mcpClient, string) {
	m := &mcpClient{t: t, c: c, r: r}
	init, _ := m.call("initialize", map[string]any{"protocolVersion": "2025-06-18"})["result"].(map[string]any)
	instr, _ := init["instructions"].(string)
	i := strings.LastIndex(instr, "You are ")
	if i < 0 {
		t.Fatalf("no name in the instructions: %q", instr)
	}
	return m, strings.TrimSuffix(instr[i+len("You are "):], ".")
}

// hostMail connects like `sluss mail` does, over a real connection (TCP here: the gate's is a Unix socket).
func hostMail(t *testing.T, addr, as, cwd string) (*mcpClient, string) {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	q := url.Values{"as": {as}, "cwd": {cwd}}
	fmt.Fprintf(c, "GET /v1/mail/connect?%s HTTP/1.1\r\nHost: gate\r\n\r\n", q.Encode())
	r := bufio.NewReader(c)
	resp, err := http.ReadResponse(r, nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("connect: %v %v", resp, err)
	}
	return newMCP(t, c, r)
}

func TestMailBetweenAgents(t *testing.T) {
	h, f := boxHarness(t)
	if err := h.sv.Use(&refuser{}); err != nil { // an extension that refuses messages containing "nej"
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	sock := ln.Addr().String()
	go func() { _ = (&http.Server{Handler: h.sv.Handler()}).Serve(ln) }()

	first, _, done := h.open("claude-dev", h.proj)
	defer done()
	id, _ := first["session"].(string)
	if f.mcp == nil {
		t.Fatal("a container session gets sluss-mail through its tunnel")
	}
	bc, err := f.mcp()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bc.Close() })
	box, boxName := newMCP(t, bc, bufio.NewReader(bc))
	host, hostName := hostMail(t, sock, "claude", "/Users/x/work/sluss")
	codex, codexName := hostMail(t, sock, "codex", "/Users/x/work/site")
	if hostName != "claude:sluss" || codexName != "codex:site" || !strings.HasPrefix(boxName, "claude-box:") {
		t.Fatalf("names: %s %s %s", hostName, codexName, boxName)
	}

	peers, _ := codex.tool("peers", nil)
	if !strings.Contains(peers, boxName) || !strings.Contains(peers, `"verified": true`) || !strings.Contains(peers, hostName) {
		t.Fatalf("peers: %s", peers)
	}

	// codex asks the container; the container waits for it, answers, and codex waits for the answer
	waiting := make(chan string, 1)
	go func() { txt, _ := box.tool("inbox", map[string]any{"wait_seconds": 5}); waiting <- txt }()
	time.Sleep(50 * time.Millisecond)
	if txt, isErr := codex.tool("send", map[string]any{"to": boxName, "text": "vilken Go-version har du?"}); isErr {
		t.Fatalf("send: %s", txt)
	}
	got := <-waiting
	if !strings.Contains(got, "vilken Go-version") || !strings.Contains(got, `"from_verified": false`) || !strings.Contains(got, "not from your person") {
		t.Fatalf("the container's inbox: %s", got)
	}
	box.tool("send", map[string]any{"to": codexName, "text": "go1.27", "reply_to": "m1"})
	if txt, _ := codex.tool("inbox", map[string]any{"wait_seconds": 2}); !strings.Contains(txt, "go1.27") || !strings.Contains(txt, `"from_verified": true`) {
		t.Fatalf("codex's inbox: %s", txt)
	}

	// what an extension refuses is refused; a frozen box can neither send nor read
	if txt, isErr := host.tool("send", map[string]any{"to": codexName, "text": "svaret är nej 19121212"}); !isErr || !strings.Contains(txt, "nej tack") {
		t.Fatalf("extension refusal: %s", txt)
	}
	dash(t, h, "freeze", id, map[string]bool{"frozen": true})
	if txt, isErr := box.tool("send", map[string]any{"to": codexName, "text": "hej"}); !isErr || !strings.Contains(txt, "frozen") {
		t.Fatalf("frozen: %s", txt)
	}

	raw, _ := os.ReadFile(h.audit)
	for _, want := range []string{`"event":"mail"`, `"what":"join"`, `"what":"send"`, `"what":"refused"`, `"to":"` + codexName + `"`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("audit log lacks %s", want)
		}
	}
	for _, never := range []string{"vilken Go-version", "go1.27", "19121212"} {
		if strings.Contains(string(raw), never) {
			t.Fatalf("a message's text is in the audit log: %s", never)
		}
	}
}
