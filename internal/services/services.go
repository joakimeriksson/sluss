// Package services serves the model APIs to a box over plain HTTP: the box
// holds a surrogate credential, the host swaps in the real one and forwards
// to the provider over TLS.
package services

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/joakimeriksson/sluss/internal/secrets"
)

// Service is one model API offered to a box.
type Service struct {
	Name      string // "anthropic", "openai"
	Upstream  string // "api.anthropic.com" (port 443, TLS); "host:port" also works
	Surrogate string // what the box holds
	// Token returns the real credential; it is asked per request because
	// its owner may refresh it.
	Token     func() (string, error)
	Dial      func(ctx context.Context, addr string) (net.Conn, error)
	RootCAs   *x509.CertPool // nil = system roots
	OnRequest func(method, path string, status int, note string)
	// Paths, if set, are the only URL path prefixes forwarded; anything else gets 403 (e.g. only Codex's part of
	// chatgpt.com, never the rest of the account).
	Paths []string
	// ReadOnly are path prefixes (within Paths) served for GET and HEAD only.
	ReadOnly []string
	// Local answers these exact paths on the host itself, before the credential check (e.g. Codex's token refresh).
	Local map[string]http.HandlerFunc
	// Header, if set, adjusts each outgoing request's headers after the credential is swapped in.
	Header func(h http.Header)
}

var known = map[string]string{
	"anthropic": "api.anthropic.com",
	"openai":    "api.openai.com",
	"chatgpt":   "chatgpt.com",
}

// Known returns the upstream host of a known service name.
func Known(name string) (upstream string, ok bool) {
	upstream, ok = known[name]
	return
}

var (
	errCompressed = errors.New("compressed response refused")
	errNoDial     = errors.New("no upstream dialer")
	discardLog    = log.New(io.Discard, "", 0)
)

type infoKey struct{}

type reqInfo struct {
	mu     sync.Mutex
	real   string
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

// upstreamAddr returns the URL authority and the dial address.
func (s *Service) upstreamAddr() (authority, dial string) {
	if _, port, err := net.SplitHostPort(s.Upstream); err == nil {
		if port == "443" {
			h, _, _ := net.SplitHostPort(s.Upstream)
			return h, s.Upstream
		}
		return s.Upstream, s.Upstream
	}
	return s.Upstream, net.JoinHostPort(s.Upstream, "443")
}

func (s *Service) upstreamHost() string {
	if h, _, err := net.SplitHostPort(s.Upstream); err == nil {
		return h
	}
	return s.Upstream
}

// Serve speaks plain HTTP/1.1 with the box (keep-alive, streamed
// responses) and proxies each authorised request upstream. It blocks until
// the connection is done and always closes box.
func (s *Service) Serve(box net.Conn) {
	raw := newNotifyConn(box)
	defer raw.Close()

	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			if s.Dial == nil {
				return nil, errNoDial
			}
			return s.Dial(ctx, addr)
		},
		TLSClientConfig: &tls.Config{
			ServerName: s.upstreamHost(),
			RootCAs:    s.RootCAs,
			MinVersion: tls.VersionTLS12,
		},
		ForceAttemptHTTP2:   true,
		DisableCompression:  true,
		TLSHandshakeTimeout: 15 * time.Second,
		IdleConnTimeout:     90 * time.Second,
		MaxIdleConnsPerHost: 4,
	}
	defer tr.CloseIdleConnections()

	var inflight sync.WaitGroup
	srv := &http.Server{
		Handler:           s.handler(tr, &inflight),
		ErrorLog:          discardLog,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       10 * time.Minute,
	}
	var protos http.Protocols
	protos.SetHTTP1(true)
	srv.Protocols = &protos

	ln := newOneListener(raw)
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

// authorised checks that every credential header present carries exactly
// the surrogate, and that there is at least one.
func (s *Service) authorised(h http.Header) bool {
	if s.Surrogate == "" {
		return false
	}
	eq := func(a string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(s.Surrogate)) == 1 }
	auth, key := h.Values("Authorization"), h.Values("X-Api-Key")
	if len(auth) == 0 && len(key) == 0 || len(auth) > 1 || len(key) > 1 {
		return false
	}
	if len(auth) == 1 {
		scheme, tok, ok := strings.Cut(auth[0], " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || !eq(strings.TrimSpace(tok)) {
			return false
		}
	}
	if len(key) == 1 && !eq(key[0]) {
		return false
	}
	return true
}

func writeJSONError(w http.ResponseWriter, status int, typ, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	io.WriteString(w, `{"type":"error","error":{"type":"`+typ+`","message":"`+msg+`"}}`+"\n")
}

func (s *Service) handler(tr http.RoundTripper, inflight *sync.WaitGroup) http.Handler {
	authority, _ := s.upstreamAddr()
	rp := &httputil.ReverseProxy{
		Transport:     tr,
		FlushInterval: -1,
		ErrorLog:      discardLog,
		Rewrite: func(pr *httputil.ProxyRequest) {
			info := infoFrom(pr.In.Context())
			pr.Out.URL.Scheme = "https"
			pr.Out.URL.Host = authority
			pr.Out.Host = "" // Host header = the upstream
			if len(s.Paths) > 0 {
				pr.Out.URL.RawPath = "" // forward exactly the path that was checked
			}
			if pr.Out.Header.Get("Authorization") != "" {
				pr.Out.Header.Set("Authorization", "Bearer "+info.real)
			}
			if pr.Out.Header.Get("X-Api-Key") != "" {
				pr.Out.Header.Set("X-Api-Key", info.real)
			}
			pr.Out.Header.Set("Accept-Encoding", "identity")
			if s.Header != nil {
				s.Header(pr.Out.Header)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			info := infoFrom(resp.Request.Context())
			for _, ce := range resp.Header.Values("Content-Encoding") {
				if ce != "" && !strings.EqualFold(strings.TrimSpace(ce), "identity") {
					return errCompressed
				}
			}
			info.setStatus(resp.StatusCode)
			r := secrets.NewReplacer(info.real, s.Surrogate)
			if r.Header(resp.Header) {
				info.note("real token in response")
			}
			if resp.StatusCode == http.StatusSwitchingProtocols {
				info.note("upgrade: frames not checked")
				return nil
			}
			resp.Body = r.Reader(resp.Body, func() { info.note("real token in response") })
			if !r.SameLength() {
				resp.Header.Del("Content-Length")
				resp.ContentLength = -1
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
					err = ue.Err
				}
				info.note("upstream error: " + err.Error())
			}
			writeJSONError(w, http.StatusBadGateway, "api_error", "sluss: bad gateway")
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inflight.Add(1)
		defer inflight.Done()
		info := &reqInfo{}
		defer func() {
			v := recover()
			if v != nil {
				info.note("aborted while streaming the response")
			}
			if s.OnRequest != nil {
				status, note := info.result()
				s.OnRequest(r.Method, r.URL.Path, status, note)
			}
			if v != nil {
				panic(v)
			}
		}()
		if h, ok := s.Local[r.URL.Path]; ok {
			sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
			h(sw, r)
			info.setStatus(sw.status)
			info.note("answered by sluss")
			return
		}
		if !s.pathAllowed(r.URL.Path) || !s.methodAllowed(r.Method, r.URL.Path) {
			info.setStatus(http.StatusForbidden)
			info.note("path not served")
			writeJSONError(w, http.StatusForbidden, "permission_error", "sluss: this path is not served to boxes")
			return
		}
		if !s.authorised(r.Header) {
			info.setStatus(http.StatusUnauthorized)
			info.note("missing or unknown credential")
			writeJSONError(w, http.StatusUnauthorized, "authentication_error", "sluss: missing or unknown credential")
			return
		}
		real, err := s.Token()
		if err == nil && real == "" {
			err = errors.New("empty token")
		}
		if err != nil {
			info.setStatus(http.StatusServiceUnavailable)
			info.note("credential unavailable: " + err.Error())
			writeJSONError(w, http.StatusServiceUnavailable, "api_error", "sluss: credential unavailable on the host")
			return
		}
		info.real = real
		rp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), infoKey{}, info)))
	})
}

// pathAllowed reports whether p is under one of s.Paths (all paths when there are none). A path with dot segments
// or escapes that change it is refused, so a prefix cannot be climbed out of.
func (s *Service) pathAllowed(p string) bool {
	if len(s.Paths) == 0 {
		return true
	}
	if strings.Contains(p, "/../") || strings.HasSuffix(p, "/..") || strings.Contains(p, "/./") || strings.Contains(p, "//") {
		return false
	}
	for _, pre := range s.Paths {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

// methodAllowed refuses anything but GET and HEAD under a ReadOnly prefix.
func (s *Service) methodAllowed(method, p string) bool {
	for _, pre := range s.ReadOnly {
		if strings.HasPrefix(p, pre) {
			return method == http.MethodGet || method == http.MethodHead
		}
	}
	return true
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}
