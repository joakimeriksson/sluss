package intercept

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/joakimeriksson/sluss/internal/secrets"
)

// Swap pairs a surrogate held by the box with the real value it stands for.
type Swap struct {
	Surrogate, Real string
}

// Proxy serves intercepted TLS connections from boxes.
type Proxy struct {
	CA *CA
	// Dial opens the upstream TCP connection to host:port. Production
	// passes the firewall's checked dial.
	Dial  func(ctx context.Context, addr string) (net.Conn, error)
	Swaps []Swap
	// RootCAs verifies upstream certificates; nil means the system roots.
	RootCAs *x509.CertPool
	// OnRequest is called once per request for the audit log. It never
	// gets headers, bodies or query strings. A refused TLS handshake is
	// reported with an empty method and path and status 0.
	OnRequest func(host, method, path string, status int, note string)
	// Check, if set, decides each request before it goes upstream (e.g. which git repository it touches); a
	// refused one is answered 403 with the reason and never sent. why goes to the audit note.
	Check func(r *http.Request) (allowed bool, why string)
}

const handshakeTimeout = 30 * time.Second

var (
	errCompressed = errors.New("compressed response refused")
	errNoDial     = errors.New("no upstream dialer")
	discardLog    = log.New(io.Discard, "", 0)
)

type infoKey struct{}

// reqInfo collects what the audit call reports for one request.
type reqInfo struct {
	mu     sync.Mutex
	status int
	notes  []string
}

func (i *reqInfo) note(s string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	for _, n := range i.notes {
		if n == s {
			return
		}
	}
	i.notes = append(i.notes, s)
}

func (i *reqInfo) setStatus(s int) {
	i.mu.Lock()
	i.status = s
	i.mu.Unlock()
}

func (i *reqInfo) result() (int, string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.status, strings.Join(i.notes, "; ")
}

func infoFrom(ctx context.Context) *reqInfo {
	if i, ok := ctx.Value(infoKey{}).(*reqInfo); ok {
		return i
	}
	return &reqInfo{}
}

// Serve terminates TLS from box for host:port and proxies the HTTP requests
// on it (HTTP/2 or HTTP/1.1) to the real host. It blocks until the
// connection is done and always closes box.
func (p *Proxy) Serve(box net.Conn, host string, port int) {
	host = normHost(host)
	raw := newNotifyConn(box)
	defer raw.Close()

	var sniErr error
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if sni := normHost(hi.ServerName); sni != "" && sni != host {
				sniErr = fmt.Errorf("refused: SNI %s differs from target", sni)
				return nil, sniErr
			}
			return p.CA.Leaf(host)
		},
	}
	tc := tls.Server(raw, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	err := tc.HandshakeContext(ctx)
	cancel()
	if err != nil {
		if sniErr != nil && p.OnRequest != nil {
			p.OnRequest(host, "", "", 0, sniErr.Error())
		}
		return
	}

	tr := p.transport(host)
	defer tr.CloseIdleConnections()
	var inflight sync.WaitGroup
	srv := &http.Server{
		Handler:           p.handler(host, port, tr, &inflight),
		ErrorLog:          discardLog,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       5 * time.Minute,
	}
	var protos http.Protocols
	protos.SetHTTP1(true)
	protos.SetHTTP2(true)
	srv.Protocols = &protos

	ln := newOneListener(tc)
	served := make(chan struct{})
	go func() {
		srv.Serve(ln)
		close(served)
	}()
	<-raw.done
	ln.Close()
	srv.Close()
	<-served
	inflight.Wait()
}

func (p *Proxy) transport(host string) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			if p.Dial == nil {
				return nil, errNoDial
			}
			return p.Dial(ctx, addr)
		},
		TLSClientConfig: &tls.Config{
			ServerName: strings.Trim(host, "[]"),
			RootCAs:    p.RootCAs,
			MinVersion: tls.VersionTLS12,
		},
		ForceAttemptHTTP2:   true,
		DisableCompression:  true,
		TLSHandshakeTimeout: 15 * time.Second,
		IdleConnTimeout:     90 * time.Second,
		MaxIdleConnsPerHost: 4,
	}
}

func authority(host string, port int) string {
	h := host
	if strings.Contains(h, ":") && !strings.HasPrefix(h, "[") {
		h = "[" + h + "]"
	}
	if port == 443 || port == 0 {
		return h
	}
	return net.JoinHostPort(strings.Trim(h, "[]"), strconv.Itoa(port))
}

func (p *Proxy) replacers() (out, in *secrets.Replacer) {
	var o, i []string
	for _, s := range p.Swaps {
		if s.Surrogate == "" || s.Real == "" {
			continue
		}
		o = append(o, s.Surrogate, s.Real)
		i = append(i, s.Real, s.Surrogate)
	}
	return secrets.NewReplacer(o...), secrets.NewReplacer(i...)
}

func (p *Proxy) handler(host string, port int, tr http.RoundTripper, inflight *sync.WaitGroup) http.Handler {
	toReal, toSurrogate := p.replacers()
	auth := authority(host, port)
	rp := &httputil.ReverseProxy{
		Transport:     tr,
		FlushInterval: -1,
		ErrorLog:      discardLog,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "https"
			pr.Out.URL.Host = auth
			// The Host header always names the target: no domain fronting
			// past the policy that allowed host.
			pr.Out.Host = ""
			if h, _, err := net.SplitHostPort(pr.In.Host); (err == nil && normHost(h) != host) || (err != nil && normHost(pr.In.Host) != host) {
				infoFrom(pr.In.Context()).note("Host header replaced by target")
			}
			toReal.Header(pr.Out.Header)
			pr.Out.Header.Set("Accept-Encoding", "identity")
		},
		ModifyResponse: func(resp *http.Response) error {
			info := infoFrom(resp.Request.Context())
			for _, ce := range resp.Header.Values("Content-Encoding") {
				if ce != "" && !strings.EqualFold(strings.TrimSpace(ce), "identity") {
					return errCompressed
				}
			}
			if toSurrogate.Header(resp.Header) {
				info.note("secret in response headers replaced")
			}
			info.setStatus(resp.StatusCode)
			if resp.StatusCode == http.StatusSwitchingProtocols {
				// The body is the upgraded connection; leave it alone.
				info.note(fmt.Sprintf("upgrade to %s: frames not checked", resp.Header.Get("Upgrade")))
				return nil
			}
			if !toSurrogate.Empty() {
				resp.Body = toSurrogate.Reader(&trailerSwap{rc: resp.Body, resp: resp, r: toSurrogate, info: info},
					func() { info.note("secret in response body replaced") })
				if !toSurrogate.SameLength() {
					resp.Header.Del("Content-Length")
					resp.ContentLength = -1
				}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			info := infoFrom(r.Context())
			info.setStatus(http.StatusBadGateway)
			switch {
			case errors.Is(err, errCompressed):
				info.note(errCompressed.Error())
			case errors.Is(err, context.Canceled):
				info.note("request canceled")
			default:
				var ue *url.Error
				if errors.As(err, &ue) {
					err = ue.Err // the URL may carry a query string
				}
				info.note("upstream error: " + err.Error())
			}
			http.Error(w, "sluss: bad gateway", http.StatusBadGateway)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inflight.Add(1)
		defer inflight.Done()
		info := &reqInfo{}
		r = r.WithContext(context.WithValue(r.Context(), infoKey{}, info))
		defer func() {
			v := recover()
			if v != nil {
				info.note("aborted while streaming the response")
			}
			if p.OnRequest != nil {
				status, note := info.result()
				p.OnRequest(host, r.Method, r.URL.Path, status, note)
			}
			if v != nil {
				panic(v)
			}
		}()
		if p.Check != nil {
			ok, why := p.Check(r)
			if why != "" {
				info.note(why)
			}
			if !ok {
				info.setStatus(http.StatusForbidden)
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.Header().Set("X-Sluss-Refused", "1")
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, "sluss: refused: "+why+"\n")
				return
			}
		}
		rp.ServeHTTP(w, r)
	})
}

// trailerSwap replaces secrets in the response trailers once the body has
// been read to the end, before ReverseProxy copies them.
type trailerSwap struct {
	rc   io.ReadCloser
	resp *http.Response
	r    *secrets.Replacer
	info *reqInfo
	done bool
}

func (t *trailerSwap) Read(b []byte) (int, error) {
	n, err := t.rc.Read(b)
	if err == io.EOF && !t.done {
		t.done = true
		if t.r.Header(t.resp.Trailer) {
			t.info.note("secret in response trailers replaced")
		}
	}
	return n, err
}

func (t *trailerSwap) Close() error { return t.rc.Close() }
