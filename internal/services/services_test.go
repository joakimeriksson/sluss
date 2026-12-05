package services

import (
	"bufio"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/joakimeriksson/sluss/internal/secrets"
)

const fakeReal = "sk-ant-oat01-FAKErealTOKENforTESTSonly0123456789abcdef"

type fixture struct {
	t       *testing.T
	svc     *Service
	release chan struct{}

	mu    sync.Mutex
	seen  []*http.Request
	audit []string
	serve sync.WaitGroup
}

func newFixture(t *testing.T) *fixture {
	f := &fixture{t: t, release: make(chan struct{})}
	up := httptest.NewUnstartedServer(http.HandlerFunc(f.upstream))
	up.EnableHTTP2 = true
	up.StartTLS()
	t.Cleanup(up.Close)
	roots := x509.NewCertPool()
	roots.AddCert(up.Certificate())
	f.svc = &Service{
		Name:      "anthropic",
		Upstream:  "example.com", // httptest's certificate covers it
		Surrogate: secrets.NewSurrogate("sk-ant-oat01-sluss-", 40),
		Token:     func() (string, error) { return fakeReal, nil },
		Dial: func(ctx context.Context, addr string) (net.Conn, error) {
			if addr != "example.com:443" {
				return nil, errors.New("unexpected upstream address")
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", up.Listener.Addr().String())
		},
		RootCAs: roots,
		OnRequest: func(method, path string, status int, note string) {
			f.mu.Lock()
			f.audit = append(f.audit, strings.Join([]string{method, path, http.StatusText(status), note}, "|"))
			f.mu.Unlock()
		},
	}
	t.Cleanup(f.serve.Wait)
	return f
}

func (f *fixture) upstream(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	r2 := r.Clone(context.Background())
	r2.Body = io.NopCloser(strings.NewReader(string(body)))
	f.mu.Lock()
	f.seen = append(f.seen, r2)
	f.mu.Unlock()
	fl := w.(http.Flusher)
	switch r.URL.Path {
	case "/v1/messages":
		w.Header().Set("X-Seen-Auth", r.Header.Get("Authorization"))
		w.Header().Set("X-Seen-Key", r.Header.Get("X-Api-Key"))
		w.Header().Set("X-Seen-Host", r.Host)
		w.Header().Set("X-Seen-Accept-Encoding", r.Header.Get("Accept-Encoding"))
		w.Header().Set("X-Seen-Body", string(body))
		out := "you sent " + fakeReal + " ok"
		for i := 0; i < len(out); i += 4 {
			w.Write([]byte(out[i:min(i+4, len(out))]))
			fl.Flush()
		}
	case "/sse":
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "event: one\ndata: {}\n\n")
		fl.Flush()
		select {
		case <-f.release:
		case <-time.After(5 * time.Second):
		}
		io.WriteString(w, "event: two\ndata: {}\n\n")
	case "/gzip":
		w.Header().Set("Content-Encoding", "gzip")
		w.Write([]byte{0x1f, 0x8b})
	}
}

// client talks plain HTTP to Service.Serve over in-memory pipes, as the
// box's loopback port would.
func (f *fixture) client() *http.Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			f.serve.Add(1)
			go func() {
				defer f.serve.Done()
				f.svc.Serve(c2)
			}()
			return c1, nil
		},
	}
	f.t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func (f *fixture) do(c *http.Client, path string, hdr map[string]string) *http.Response {
	f.t.Helper()
	req, _ := http.NewRequest("POST", "http://127.0.0.1:3130"+path, strings.NewReader(`{"model":"x","sur":"`+f.svc.Surrogate+`"}`))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	return resp
}

func (f *fixture) upstreamHits() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.seen)
}

func TestUnauthorised(t *testing.T) {
	f := newFixture(t)
	c := f.client()
	other := secrets.NewSurrogate("sk-ant-oat01-sluss-", 40)
	for name, hdr := range map[string]map[string]string{
		"none":         {},
		"other bearer": {"Authorization": "Bearer " + other},
		"other key":    {"X-Api-Key": other},
		"basic":        {"Authorization": "Basic " + f.svc.Surrogate},
		"good+bad":     {"Authorization": "Bearer " + f.svc.Surrogate, "X-Api-Key": other},
	} {
		resp := f.do(c, "/v1/messages", hdr)
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(body), `"authentication_error"`) {
			t.Errorf("%s: status %d", name, resp.StatusCode)
		}
	}
	if n := f.upstreamHits(); n != 0 {
		t.Errorf("upstream contacted %d times", n)
	}
}

func TestSwap(t *testing.T) {
	f := newFixture(t)
	c := f.client()
	sur := f.svc.Surrogate
	for _, tc := range []struct {
		hdr      map[string]string
		seenAuth string
		seenKey  string
		echoAuth string
		echoKey  string
	}{
		{map[string]string{"Authorization": "Bearer " + sur, "Accept-Encoding": "gzip"}, "Bearer " + fakeReal, "", "Bearer " + sur, ""},
		{map[string]string{"X-Api-Key": sur}, "", fakeReal, "", sur},
	} {
		f.mu.Lock()
		f.seen = nil
		f.mu.Unlock()
		resp := f.do(c, "/v1/messages?beta=true", tc.hdr)
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("status %d err %v", resp.StatusCode, err)
		}
		f.mu.Lock()
		seen := f.seen[0]
		f.mu.Unlock()
		if seen.Header.Get("Authorization") != tc.seenAuth || seen.Header.Get("X-Api-Key") != tc.seenKey {
			t.Error("upstream did not get the real token in the same header form")
		}
		if seen.URL.RawQuery != "beta=true" || seen.URL.Path != "/v1/messages" {
			t.Errorf("path/query changed: %s?%s", seen.URL.Path, seen.URL.RawQuery)
		}
		if seen.Host != "example.com" {
			t.Errorf("upstream Host %s", seen.Host)
		}
		if seen.Header.Get("Accept-Encoding") != "identity" {
			t.Error("Accept-Encoding not identity")
		}
		// Body is forwarded unchanged (the surrogate in it stays).
		if b, _ := io.ReadAll(seen.Body); !strings.Contains(string(b), sur) || strings.Contains(string(b), fakeReal) {
			t.Error("request body was changed")
		}
		// Echoed real token comes back as the surrogate.
		if resp.Header.Get("X-Seen-Auth") != tc.echoAuth || resp.Header.Get("X-Seen-Key") != tc.echoKey {
			t.Error("echoed header not swapped back")
		}
		if string(body) != "you sent "+sur+" ok" {
			t.Error("echoed body not swapped back")
		}
	}
	c.CloseIdleConnections()
	f.serve.Wait()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.audit) != 2 {
		t.Fatalf("audit %d calls", len(f.audit))
	}
	for _, a := range f.audit {
		if !strings.HasPrefix(a, "POST|/v1/messages|OK|") || !strings.Contains(a, "real token in response") || strings.Contains(a, "beta") || strings.Contains(a, fakeReal) {
			t.Errorf("audit %q", a)
		}
	}
}

func TestCompressedRefused(t *testing.T) {
	f := newFixture(t)
	resp := f.do(f.client(), "/gzip", map[string]string{"X-Api-Key": f.svc.Surrogate})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status %d", resp.StatusCode)
	}
}

func TestTokenError(t *testing.T) {
	f := newFixture(t)
	f.svc.Token = func() (string, error) { return "", errors.New("expired") }
	resp := f.do(f.client(), "/v1/messages", map[string]string{"X-Api-Key": f.svc.Surrogate})
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || f.upstreamHits() != 0 {
		t.Errorf("status %d hits %d", resp.StatusCode, f.upstreamHits())
	}
}

func TestStreaming(t *testing.T) {
	f := newFixture(t)
	resp := f.do(f.client(), "/sse", map[string]string{"Authorization": "Bearer " + f.svc.Surrogate})
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	got := make(chan string, 1)
	go func() {
		var ev strings.Builder
		for {
			line, err := br.ReadString('\n')
			ev.WriteString(line)
			if err != nil || line == "\n" {
				break
			}
		}
		got <- ev.String()
	}()
	select {
	case ev := <-got:
		if ev != "event: one\ndata: {}\n\n" {
			t.Errorf("first event %q", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("first event not delivered before upstream finished: response is buffered")
	}
	close(f.release)
	rest, _ := io.ReadAll(br)
	if string(rest) != "event: two\ndata: {}\n\n" {
		t.Errorf("rest %q", rest)
	}
}

func TestKnown(t *testing.T) {
	if u, ok := Known("anthropic"); !ok || u != "api.anthropic.com" {
		t.Error("anthropic")
	}
	if u, ok := Known("openai"); !ok || u != "api.openai.com" {
		t.Error("openai")
	}
	if _, ok := Known("other"); ok {
		t.Error("other")
	}
}
