package intercept

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/joakimeriksson/sluss/internal/secrets"
)

func TestCA(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca")
	ca, err := LoadOrCreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Errorf("dir mode %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(filepath.Join(dir, "ca.key")); fi.Mode().Perm() != 0o600 {
		t.Errorf("key mode %v", fi.Mode().Perm())
	}
	c := ca.Certificate()
	if c.Subject.CommonName != "sluss sandbox CA" || !c.IsCA || !c.MaxPathLenZero || c.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Errorf("bad CA cert: %+v", c.Subject)
	}
	if d := c.NotAfter.Sub(c.NotBefore); d < 9*365*24*time.Hour {
		t.Errorf("validity %v", d)
	}
	ca2, err := LoadOrCreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ca.CertPEM(), ca2.CertPEM()) {
		t.Error("reload made a new CA")
	}
	os.Remove(filepath.Join(dir, "ca.key"))
	if _, err := LoadOrCreateCA(dir); err == nil {
		t.Error("cert without key: want error")
	}

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.CertPEM())
	for _, h := range []string{"api.github.com", "127.0.0.1", "::1"} {
		leaf, err := ca.Leaf(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := leaf.Leaf.Verify(x509.VerifyOptions{DNSName: h, Roots: pool}); err != nil {
			t.Errorf("%s: %v", h, err)
		}
		if again, _ := ca.Leaf(strings.ToUpper(h)); again != leaf {
			t.Errorf("%s: not cached", h)
		}
		if leaf.Leaf.NotAfter.After(time.Now().Add(31*24*time.Hour)) || leaf.Leaf.NotBefore.After(time.Now().Add(-23*time.Hour)) {
			t.Errorf("%s: validity", h)
		}
	}
}

const (
	testHost = "example.com" // httptest's certificate covers it
	fakeReal = "ghp_FAKErealVALUEforTESTSonly0123456789"
)

type fixture struct {
	t         *testing.T
	ca        *CA
	pool      *x509.CertPool
	upstream  *httptest.Server
	proxy     *Proxy
	surrogate string

	mu      sync.Mutex
	seen    []http.Header // request headers seen upstream
	upProto []string
	audit   []string
	serves  sync.WaitGroup
}

func newFixture(t *testing.T) *fixture {
	f := &fixture{t: t, surrogate: secrets.Surrogate(fakeReal)}
	ca, err := LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f.ca = ca
	f.pool = x509.NewCertPool()
	f.pool.AppendCertsFromPEM(ca.CertPEM())

	up := httptest.NewUnstartedServer(http.HandlerFunc(f.upstreamHandler))
	up.EnableHTTP2 = true
	up.StartTLS()
	t.Cleanup(up.Close)
	f.upstream = up
	roots := x509.NewCertPool()
	roots.AddCert(up.Certificate())

	f.proxy = &Proxy{
		CA: ca,
		Dial: func(ctx context.Context, addr string) (net.Conn, error) {
			if addr != testHost+":443" {
				return nil, errors.New("unexpected upstream address")
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", up.Listener.Addr().String())
		},
		Swaps:   []Swap{{Surrogate: f.surrogate, Real: fakeReal}},
		RootCAs: roots,
		OnRequest: func(host, method, path string, status int, note string) {
			f.mu.Lock()
			f.audit = append(f.audit, strings.Join([]string{host, method, path, http.StatusText(status), note}, "|"))
			f.mu.Unlock()
		},
	}
	t.Cleanup(f.serves.Wait) // every Serve returns once its client is gone
	return f
}

func (f *fixture) upstreamHandler(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.seen = append(f.seen, r.Header.Clone())
	f.upProto = append(f.upProto, r.Proto)
	f.mu.Unlock()
	switch r.URL.Path {
	case "/echo":
		w.Header().Set("X-Echo", r.Header.Get("Authorization"))
		w.Header().Set("X-Accept-Encoding", r.Header.Get("Accept-Encoding"))
		body := "token=" + fakeReal + " and again " + fakeReal + "\n"
		fl := w.(http.Flusher)
		for i := 0; i < len(body); i += 3 {
			w.Write([]byte(body[i:min(i+3, len(body))]))
			fl.Flush()
		}
	case "/gzip":
		w.Header().Set("Content-Encoding", "gzip")
		w.Write([]byte{0x1f, 0x8b})
	default:
		w.Write([]byte("ok"))
	}
}

// client returns an HTTP client whose connections go through Proxy.Serve
// over in-memory pipes.
func (f *fixture) client(h2 bool) *http.Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			f.serves.Add(1)
			go func() {
				defer f.serves.Done()
				f.proxy.Serve(c2, testHost, 443)
			}()
			return c1, nil
		},
		TLSClientConfig:   &tls.Config{RootCAs: f.pool},
		ForceAttemptHTTP2: h2,
	}
	if !h2 {
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	f.t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func TestProxySwapsBothWays(t *testing.T) {
	for _, h2 := range []bool{true, false} {
		name := "http1"
		if h2 {
			name = "h2"
		}
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			c := f.client(h2)
			req, _ := http.NewRequest("GET", "https://"+testHost+"/echo?q="+f.surrogate, strings.NewReader(""))
			req.Header.Set("Authorization", "Bearer "+f.surrogate)
			req.Header.Set("Accept-Encoding", "gzip")
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			wantProto := "HTTP/1.1"
			if h2 {
				wantProto = "HTTP/2.0"
			}
			if resp.Proto != wantProto {
				t.Errorf("box side proto %s, want %s", resp.Proto, wantProto)
			}
			// (a) upstream saw the real value, never the surrogate.
			f.mu.Lock()
			seen := f.seen[0]
			upProto := f.upProto[0]
			f.mu.Unlock()
			if seen.Get("Authorization") != "Bearer "+fakeReal {
				t.Error("upstream did not get the real value in Authorization")
			}
			for k, vs := range seen {
				for _, v := range vs {
					if strings.Contains(v, f.surrogate) {
						t.Errorf("upstream saw the surrogate in %s", k)
					}
				}
				if strings.Contains(strings.ToLower(k), "sluss") || strings.HasPrefix(k, "X-Forwarded") || k == "Via" || k == "Forwarded" {
					t.Errorf("revealing header %s", k)
				}
			}
			if upProto != "HTTP/2.0" {
				t.Errorf("upstream proto %s, want HTTP/2.0", upProto)
			}
			if resp.Header.Get("X-Accept-Encoding") != "identity" {
				t.Error("Accept-Encoding not forced to identity")
			}
			// (b) the box sees the surrogate where upstream echoed the real value.
			if resp.Header.Get("X-Echo") != "Bearer "+f.surrogate {
				t.Error("echoed header not swapped back to the surrogate")
			}
			if want := "token=" + f.surrogate + " and again " + f.surrogate + "\n"; string(body) != want {
				t.Error("body not swapped back to the surrogate")
			}
			if bytes.Contains(body, []byte(fakeReal)) {
				t.Error("real value reached the box")
			}
			// (f) audit: method, path, status, no query.
			c.CloseIdleConnections()
			f.serves.Wait()
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.audit) != 1 {
				t.Fatalf("audit calls: %d", len(f.audit))
			}
			a := f.audit[0]
			if !strings.HasPrefix(a, testHost+"|GET|/echo|OK|") || strings.Contains(a, "q=") || strings.Contains(a, f.surrogate) || strings.Contains(a, fakeReal) {
				t.Errorf("audit line %q", a)
			}
			if !strings.Contains(a, "secret in response body replaced") {
				t.Errorf("audit line lacks the body note: %q", a)
			}
		})
	}
}

func TestProxyRefusesCompressed(t *testing.T) {
	f := newFixture(t)
	c := f.client(true)
	resp, err := c.Get("https://" + testHost + "/gzip")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status %d, want 502", resp.StatusCode)
	}
	c.CloseIdleConnections()
	f.serves.Wait()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.audit) != 1 || !strings.Contains(f.audit[0], "|/gzip|Bad Gateway|compressed response refused") {
		t.Errorf("audit %q", f.audit)
	}
}

func TestProxyRefusesSNIMismatch(t *testing.T) {
	f := newFixture(t)
	c1, c2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		f.proxy.Serve(c2, testHost, 443)
		close(done)
	}()
	tc := tls.Client(c1, &tls.Config{ServerName: "other.example", RootCAs: f.pool})
	if err := tc.Handshake(); err == nil {
		t.Error("handshake with a different SNI succeeded")
	}
	tc.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.audit) != 1 || !strings.Contains(f.audit[0], "SNI other.example differs") {
		t.Errorf("audit %q", f.audit)
	}
	if len(f.seen) != 0 {
		t.Error("upstream contacted")
	}
}

func TestProxyNoSNIUsesHost(t *testing.T) {
	f := newFixture(t)
	c1, c2 := net.Pipe()
	go f.proxy.Serve(c2, testHost, 443)
	// No ServerName: verify the presented leaf by hand.
	tc := tls.Client(c1, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	leaf := tc.ConnectionState().PeerCertificates[0]
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: testHost, Roots: f.pool}); err != nil {
		t.Error(err)
	}
	tc.Close()
}

// A refused request is answered 403 with the reason and never reaches the upstream; an allowed one goes through.
func TestProxyCheck(t *testing.T) {
	f := newFixture(t)
	f.proxy.Check = func(r *http.Request) (bool, string) {
		if strings.HasPrefix(r.URL.Path, "/ok/") {
			return true, "git read " + testHost + "/ok/*"
		}
		return false, "not in the git read list"
	}
	c := f.client(true)
	resp, err := c.Get("https://" + testHost + "/evil/repo.git/info/refs?service=git-upload-pack")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "not in the git read list") {
		t.Errorf("refused: %d %q", resp.StatusCode, body)
	}
	f.mu.Lock()
	n := len(f.seen)
	f.mu.Unlock()
	if n != 0 {
		t.Errorf("a refused request reached the upstream")
	}
	resp, err = c.Get("https://" + testHost + "/ok/repo")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("allowed: %d", resp.StatusCode)
	}
	c.CloseIdleConnections()
	f.serves.Wait()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.audit) != 2 || !strings.Contains(f.audit[0], "Forbidden|not in the git read list") || strings.Contains(f.audit[0], "service=") {
		t.Errorf("audit %q", f.audit)
	}
}
