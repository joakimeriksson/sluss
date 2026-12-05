package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
)

// fakeGate answers /v1/cc/hook with decision and records what it was sent. Loopback TCP stands in for the Unix
// socket (the transport is the only difference).
func fakeGate(t *testing.T, decision string) (dial func(context.Context) (net.Conn, error), got *[]string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bodies := []string{}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		_ = json.NewEncoder(w).Encode(map[string]string{"decision": decision, "reason": "sluss: no"})
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { srv.Close() })
	addr := ln.Addr().String()
	return func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}, &bodies
}

func unreachableGate(ctx context.Context) (net.Conn, error) {
	return nil, &net.OpError{Op: "dial", Net: "unix", Err: io.ErrClosedPipe}
}

const writeCall = `{"session_id":"s1","cwd":"/w","hook_event_name":"PreToolUse","tool_name":"Write",
  "tool_input":{"file_path":"/w/a.txt","content":"TOPSECRET FILE CONTENT"}}`

func decisionOf(t *testing.T, out string) string {
	if strings.TrimSpace(out) == "" {
		return ""
	}
	var o struct {
		H struct {
			Event    string `json:"hookEventName"`
			Decision string `json:"permissionDecision"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal([]byte(out), &o); err != nil {
		t.Fatalf("hook output is not JSON: %q", out)
	}
	if o.H.Event != "PreToolUse" {
		t.Fatalf("hookEventName %q", o.H.Event)
	}
	return o.H.Decision
}

func TestHookDeniesWhatTheGateRefusesAndNeverAllows(t *testing.T) {
	dial, got := fakeGate(t, "deny")
	var out bytes.Buffer
	runHook(dial, false, strings.NewReader(writeCall), &out)
	if d := decisionOf(t, out.String()); d != "deny" {
		t.Fatalf("decision %q, want deny", d)
	}
	if strings.Contains((*got)[0], "TOPSECRET") || !strings.Contains((*got)[0], "/w/a.txt") {
		t.Fatalf("the hook must send the path and never the file's content: %s", (*got)[0])
	}

	dial, _ = fakeGate(t, "")
	out.Reset()
	runHook(dial, false, strings.NewReader(writeCall), &out)
	if out.Len() != 0 {
		t.Fatalf("a call the gate does not refuse must get no decision from the hook (never allow): %q", out.String())
	}
}

func TestHookFailsClosedForToolsOnly(t *testing.T) {
	var out bytes.Buffer
	runHook(unreachableGate, false, strings.NewReader(writeCall), &out)
	if d := decisionOf(t, out.String()); d != "deny" {
		t.Fatalf("gate unreachable: decision %q, want deny", d)
	}
	out.Reset()
	runHook(unreachableGate, true, strings.NewReader(writeCall), &out)
	if out.Len() != 0 {
		t.Fatalf("-fail-open must let it through: %q", out.String())
	}
	out.Reset()
	runHook(unreachableGate, false, strings.NewReader(`{"session_id":"s1","hook_event_name":"SessionStart","cwd":"/w"}`), &out)
	if out.Len() != 0 {
		t.Fatalf("a session start must never be blocked: %q", out.String())
	}
}
