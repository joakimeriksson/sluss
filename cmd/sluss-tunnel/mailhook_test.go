package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestMailHookOutput(t *testing.T) {
	msgs := []hookMail{{ID: "m1", From: "codex-box:csim", Verified: true, At: time.Unix(0, 0), Text: "build nrf54?"},
		{ID: "m2", From: "codex:site", Text: "hi", ReplyTo: "m0"}}
	txt := mailText(msgs, []string{"claude-box:contiki-ng"}, false)
	for _, want := range []string{"2 new messages", "claude-box:contiki-ng", "not from your person", "message m1 from codex-box:csim",
		"build nrf54?", "codex:site, unverified", "replying to m0", "end of sluss mail"} {
		if !strings.Contains(txt, want) {
			t.Errorf("text lacks %q:\n%s", want, txt)
		}
	}
	if !strings.Contains(mailText(msgs[:1], nil, true), "more messages are waiting") {
		t.Error("more not said")
	}
	stop, _ := json.Marshal(hookOutput("Stop", "x"))
	post, _ := json.Marshal(hookOutput("PostToolUse", "x"))
	if string(stop) != `{"decision":"block","reason":"x"}` ||
		string(post) != `{"hookSpecificOutput":{"additionalContext":"x","hookEventName":"PostToolUse"}}` {
		t.Errorf("outputs: %s %s", stop, post)
	}
}

// takeMail goes through the tunnel's proxy (CONNECT) to the reserved mail target.
func TestTakeMail(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil || req.Method != "CONNECT" || req.Host != mailHookTarget {
			fmt.Fprintf(c, "HTTP/1.1 403 Forbidden\r\n\r\n")
			return
		}
		fmt.Fprintf(c, "HTTP/1.1 200 OK\r\n\r\n")
		req, err = http.ReadRequest(br)
		if err != nil || req.Method != "POST" || req.URL.Path != "/take" {
			return
		}
		body := `{"you":["claude-box:x"],"messages":[{"id":"m1","from":"codex:y","text":"hej"}],"more":true}`
		fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	}()
	msgs, you, more, err := takeMail(ln.Addr().String(), 2*time.Second)
	if err != nil || len(msgs) != 1 || msgs[0].Text != "hej" || you[0] != "claude-box:x" || !more {
		t.Fatalf("%v %v %v %v", msgs, you, more, err)
	}
	if _, _, _, err := takeMail("127.0.0.1:1", time.Second); err == nil {
		t.Error("no tunnel: no error")
	}
}
