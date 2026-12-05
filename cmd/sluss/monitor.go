package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/joakimeriksson/sluss/internal/config"
)

// monitor follows sluss in the terminal: every decision as it is written to the audit log (connections, refusals,
// questions, sessions, mail metadata), and the open questions, answered by typing "a 1" (allow) or "d 1" (deny).
// It reads the audit log directly (it runs as the person, like sluss) and answers over sluss's socket.
func monitor(path string) int {
	cfg, err := config.Load(path)
	if err != nil {
		fail(err)
	}
	f, err := os.Open(filepath.Join(cfg.DataDir, "audit.jsonl"))
	if err != nil {
		fail(err)
	}
	defer f.Close()
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		fail(err)
	}
	c := socketClient(cfg.Socket, 10*time.Second)
	fmt.Println("sluss monitor: following decisions. Questions appear as [n]; answer with  a n  (allow) or  d n  (deny).")

	type ask struct {
		ID, Session, Target, Reason, Cwd string
	}
	shown := map[string]int{}
	byNum := map[int]string{}
	next := 1
	go func() {
		for {
			resp, err := c.Get("http://sluss/v1/asks")
			if err == nil {
				var out struct{ Asks []ask }
				_ = json.NewDecoder(resp.Body).Decode(&out)
				resp.Body.Close()
				live := map[string]bool{}
				for _, a := range out.Asks {
					live[a.ID] = true
					if _, ok := shown[a.ID]; ok {
						continue
					}
					shown[a.ID] = next
					byNum[next] = a.ID
					line := fmt.Sprintf("\a[%d] QUESTION %s (%s) wants %s", next, a.Session, filepath.Base(a.Cwd), a.Target)
					if a.Reason != "" {
						line += " — the agent says: " + a.Reason
					}
					fmt.Println(line)
					next++
				}
				for id, n := range shown {
					if !live[id] {
						delete(shown, id)
						delete(byNum, n)
					}
				}
			}
			time.Sleep(time.Second)
		}
	}()
	go func() {
		in := bufio.NewScanner(os.Stdin)
		for in.Scan() {
			fields := strings.Fields(in.Text())
			if len(fields) != 2 || fields[0] != "a" && fields[0] != "d" {
				fmt.Println("answer with  a n  or  d n")
				continue
			}
			n, _ := strconv.Atoi(fields[1])
			id, ok := byNum[n]
			if !ok {
				fmt.Println("no open question", fields[1])
				continue
			}
			body := `{"allow":` + strconv.FormatBool(fields[0] == "a") + `}`
			resp, err := c.Post("http://sluss/v1/asks/"+id+"/answer", "application/json", strings.NewReader(body))
			if err != nil {
				fmt.Println("sluss:", err)
				continue
			}
			var out struct {
				Allowed bool   `json:"allowed"`
				Error   string `json:"error"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&out)
			resp.Body.Close()
			if out.Error != "" {
				fmt.Println("sluss:", out.Error)
			} else {
				fmt.Printf("[%d] %s\n", n, map[bool]string{true: "allowed for the session", false: "refused for the session"}[out.Allowed])
			}
		}
	}()
	r := bufio.NewReader(f)
	var partial []byte
	for {
		line, err := r.ReadBytes('\n')
		partial = append(partial, line...)
		if err != nil {
			time.Sleep(300 * time.Millisecond)
			continue
		}
		if s := describe(partial); s != "" {
			fmt.Println(s)
		}
		partial = partial[:0]
	}
}

// describe turns one audit entry into a line, or "" for entries not worth a line.
func describe(raw []byte) string {
	var e map[string]any
	if json.Unmarshal(raw, &e) != nil {
		return ""
	}
	str := func(k string) string {
		if v, ok := e[k]; ok && v != nil {
			return fmt.Sprint(v)
		}
		return ""
	}
	ts := str("ts")
	if len(ts) >= 19 {
		ts = ts[11:19]
	}
	verdict := "ok  "
	if a, ok := e["allowed"].(bool); ok && !a {
		verdict = "NO  "
	}
	switch str("event") {
	case "egress":
		if e["ended"] == true {
			return ""
		}
		return fmt.Sprintf("%s %s net   %s:%s  %s  [%s]", ts, verdict, str("host"), str("port"), str("why"), str("session"))
	case "intercept", "service":
		return fmt.Sprintf("%s      %-9s %s %s%s → %s %s", ts, str("event"), str("method"), str("host"), str("path"), str("status"), str("note"))
	case "cc_tool":
		if e["allowed"] == false {
			return fmt.Sprintf("%s NO   tool  %s %s  %s", ts, str("tool"), str("target"), str("why"))
		}
		return ""
	case "cc_ask":
		return fmt.Sprintf("%s      ask   %s %s %s", ts, str("target"), str("what"), str("by"))
	case "cc_grant":
		return fmt.Sprintf("%s      grant %s (%s)", ts, str("target"), str("by"))
	case "cc_session":
		return fmt.Sprintf("%s      session %s %s %s %s", ts, str("cc_session"), str("what"), str("kind"), str("cwd"))
	case "cc_box":
		return fmt.Sprintf("%s %s box   %s %s", ts, verdict, str("cwd"), str("why"))
	case "mail":
		return fmt.Sprintf("%s      mail  %s %s → %s (%s bytes)", ts, str("what"), str("peer"), str("to"), str("bytes"))
	}
	return ""
}

var _ = http.MethodGet
