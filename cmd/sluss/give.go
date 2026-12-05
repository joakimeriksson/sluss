package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// give copies files into a running box's /inbox for a while: `sluss give [-s session] [-for 1h] file...`. Only the
// files, never their folder; each is a copy. The box is picked as the dashboard would: -s, else the only box for
// this folder, else the only box running.
func give(sock, session, dur string, files []string) int {
	if len(files) == 0 {
		fmt.Fprintln(os.Stderr, "usage: sluss give [-s session] [-for 1h|30m|session] file...")
		return 2
	}
	cwd := here()
	failed := 0
	for _, f := range files {
		path := expandHome(f)
		fi, err := os.Stat(path)
		switch {
		case err != nil:
			fmt.Fprintf(os.Stderr, "sluss give: %s: %v\n", f, err)
			failed++
			continue
		case !fi.Mode().IsRegular():
			fmt.Fprintf(os.Stderr, "sluss give: %s: not a plain file (give the files, not a folder: sluss give dir/*)\n", f)
			failed++
			continue
		}
		abs, err := filepath.Abs(path)
		if err == nil {
			abs, err = filepath.EvalSymlinks(abs) // the file a link points to, never the link
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "sluss give: %s: %v\n", f, err)
			failed++
			continue
		}
		// sluss reads the file itself, so that it can clone it (APFS: no disk used) instead of receiving a copy.
		q := url.Values{"session": {session}, "cwd": {cwd}, "name": {filepath.Base(path)}, "for": {dur}, "path": {abs}}
		resp, err := socketClient(sock, 10*time.Minute).Post("http://sluss/v1/cc/give?"+q.Encode(), "application/octet-stream", nil)
		if err != nil {
			fail(fmt.Errorf("is sluss running? %w", err))
		}
		var out struct {
			Session string    `json:"session"`
			Path    string    `json:"path"`
			Bytes   int64     `json:"bytes"`
			Until   time.Time `json:"until"`
			How     string    `json:"how"`
			Error   string    `json:"error"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			fmt.Fprintf(os.Stderr, "sluss give: %s: %s\n", f, out.Error)
			failed++
			if strings.Contains(out.Error, "several boxes") || strings.Contains(out.Error, "no box") {
				return 1
			}
			continue
		}
		until := "until the session ends"
		if !out.Until.IsZero() {
			until = "until " + out.Until.Local().Format("15:04")
		}
		how := "copied"
		if out.How == "clone" {
			how = "a clone: no extra disk"
		}
		fmt.Printf("%s → %s in session %s (%d bytes, %s, read-only, %s)\n", f, out.Path, out.Session[:min(8, len(out.Session))], out.Bytes, how, until)
	}
	if failed > 0 {
		return 1
	}
	return 0
}

// take removes given files from a box's /inbox before their time is up: `sluss take [-s session] name...`.
func take(sock, session string, names []string) int {
	if len(names) == 0 {
		fmt.Fprintln(os.Stderr, "usage: sluss take [-s session] name...")
		return 2
	}
	cwd := here()
	failed := 0
	for _, n := range names {
		body, _ := json.Marshal(map[string]string{"session": session, "cwd": cwd, "name": filepath.Base(n)})
		resp, err := socketClient(sock, 30*time.Second).Post("http://sluss/v1/cc/take", "application/json", strings.NewReader(string(body)))
		if err != nil {
			fail(fmt.Errorf("is sluss running? %w", err))
		}
		var out struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			fmt.Fprintf(os.Stderr, "sluss take: %s: %s\n", n, out.Error)
			failed++
			continue
		}
		fmt.Printf("%s taken back\n", n)
	}
	if failed > 0 {
		return 1
	}
	return 0
}

// here is this terminal's folder with links resolved, as sluss records a box's project.
func here() string {
	cwd, _ := os.Getwd()
	if r, err := filepath.EvalSymlinks(cwd); err == nil {
		return r
	}
	return cwd
}
