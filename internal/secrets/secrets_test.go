package secrets

import (
	"bytes"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

// fakeSecurity installs a fake security binary that prints out (on stdout)
// and exits with code.
func fakeSecurity(t *testing.T, out string, code int) string {
	t.Helper()
	dir := t.TempDir()
	data := filepath.Join(dir, "out")
	if err := os.WriteFile(data, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	args := filepath.Join(dir, "args")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + args + "'\ncat '" + data + "'\nexit " + strconv.Itoa(code) + "\n"
	bin := filepath.Join(dir, "security")
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	old := SecurityPath
	SecurityPath = bin
	t.Cleanup(func() { SecurityPath = old })
	return args
}

const fakeValue = "ghp_FAKEtestVALUEnotAsecret0123456789"

func TestKeychainGet(t *testing.T) {
	args := fakeSecurity(t, fakeValue+"\n", 0)
	v, err := Keychain{Service: "sluss"}.Get("github")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if v != fakeValue {
		t.Error("Get returned a different value (newline not trimmed?)")
	}
	a, _ := os.ReadFile(args)
	if got, want := string(a), "find-generic-password\n-s\nsluss\n-a\ngithub\n-w\n"; got != want {
		t.Errorf("args = %q, want %q", got, want)
	}
}

func TestKeychainErrorsCarryNoValue(t *testing.T) {
	fakeSecurity(t, fakeValue, 44)
	_, err := Keychain{Service: "sluss"}.Get("github")
	if err == nil || strings.Contains(err.Error(), "FAKEtest") {
		t.Fatalf("want a not-found error without the value, got err=%v", err != nil)
	}
	if !strings.Contains(err.Error(), "not found") {
		t.Errorf("err = %v", err)
	}
	fakeSecurity(t, fakeValue, 1)
	if err := (Keychain{Service: "sluss"}).Delete("github"); err == nil || strings.Contains(err.Error(), "FAKEtest") {
		t.Fatal("Delete: want an error without the value")
	}
}

func TestClaudeCodeLogin(t *testing.T) {
	now = func() time.Time { return time.UnixMilli(1_000_000) }
	defer func() { now = time.Now }()

	args := fakeSecurity(t, `{"claudeAiOauth":{"accessToken":"sk-ant-oat01-FAKE","expiresAt":2000000}}`+"\n", 0)
	v, err := ClaudeCodeLogin{}.Get("")
	if err != nil || v != "sk-ant-oat01-FAKE" {
		t.Fatalf("Get: ok=%v err=%v", v == "sk-ant-oat01-FAKE", err)
	}
	a, _ := os.ReadFile(args)
	if got, want := string(a), "find-generic-password\n-s\nClaude Code-credentials\n-w\n"; got != want {
		t.Errorf("args = %q, want %q", got, want)
	}

	fakeSecurity(t, `{"claudeAiOauth":{"accessToken":"sk-ant-oat01-FAKE","expiresAt":999999}}`, 0)
	if _, err := (ClaudeCodeLogin{}).Get(""); err == nil || !strings.Contains(err.Error(), "expired") || strings.Contains(err.Error(), "FAKE") {
		t.Errorf("expired: err=%v", err)
	}
	fakeSecurity(t, `{"other":{}}`, 0)
	if _, err := (ClaudeCodeLogin{}).Get(""); err == nil {
		t.Error("missing: want error")
	}
	fakeSecurity(t, `xFAKEsecret`, 0)
	if _, err := (ClaudeCodeLogin{}).Get(""); err == nil || strings.Contains(err.Error(), "'x'") || strings.Contains(err.Error(), "FAKE") {
		t.Error("bad JSON: want an error without content")
	}
}

func TestEnvChain(t *testing.T) {
	t.Setenv("SLUSS_TEST_SECRET", "")
	if _, err := (Env{}).Get("SLUSS_TEST_SECRET"); err == nil {
		t.Error("empty env: want error")
	}
	t.Setenv("SLUSS_TEST_SECRET", "value-from-env")
	c := Chain{failStore{}, Env{}}
	if v, err := c.Get("SLUSS_TEST_SECRET"); err != nil || v != "value-from-env" {
		t.Errorf("chain: err=%v", err)
	}
	if _, err := (Chain{failStore{}, failStore{}}).Get("x"); err == nil {
		t.Error("all fail: want error")
	}
}

type failStore struct{}

func (failStore) Get(string) (string, error) { return "", errors.New("nope") }

type countStore struct{ n int }

func (c *countStore) Get(name string) (string, error) {
	c.n++
	return name + "-v" + strconv.Itoa(c.n), nil
}

func TestCached(t *testing.T) {
	t0 := time.Unix(1000, 0)
	cur := t0
	now = func() time.Time { return cur }
	defer func() { now = time.Now }()
	cs := &countStore{}
	c := Cached(cs, time.Minute)
	a, _ := c.Get("a")
	b, _ := c.Get("a")
	if a != b || cs.n != 1 {
		t.Fatalf("not cached: n=%d", cs.n)
	}
	c.Get("b")
	if cs.n != 2 {
		t.Fatalf("per-name: n=%d", cs.n)
	}
	cur = t0.Add(2 * time.Minute)
	if v, _ := c.Get("a"); v == a || cs.n != 3 {
		t.Fatalf("not refreshed after ttl: n=%d", cs.n)
	}
}

func TestSurrogate(t *testing.T) {
	cases := []struct{ real, prefix string }{
		{"ghp_" + strings.Repeat("a", 36), "ghp_"},
		{"sk-ant-oat01-" + strings.Repeat("b", 80), "sk-ant-oat01-"},
		{"npm_" + strings.Repeat("c", 36), "npm_"},
		{"sk-proj-" + strings.Repeat("d", 40), "sk-proj-"},
		{strings.Repeat("e", 40), ""},
		{"abc_defgh", ""}, // 5 random would be too few: prefix dropped
		{"12345678", ""},
		{"a_b_c_d_e_f_g_h_i_jklmnopqrstuvwxyz", "a_b_c_d_e_f_g_"},
	}
	for _, c := range cases {
		s := Surrogate(c.real)
		if len(s) != len(c.real) {
			t.Errorf("len %d, want %d", len(s), len(c.real))
		}
		if s == c.real {
			t.Error("surrogate equals real")
		}
		if !strings.HasPrefix(s, c.prefix) {
			t.Errorf("prefix: want %q, got %q", c.prefix, s[:len(c.prefix)])
		}
		for _, ch := range s[len(c.prefix):] {
			if !strings.ContainsRune(alnum, ch) {
				t.Errorf("non-alnum %q", ch)
			}
		}
	}
	if Surrogate("1234567") != "" {
		t.Error("short value: want refusal")
	}
	if s := NewSurrogate("sk-ant-oat01-sluss-", 40); len(s) != 59 || !strings.HasPrefix(s, "sk-ant-oat01-sluss-") {
		t.Errorf("NewSurrogate = %q", s)
	}
	if NewSurrogate("x", 20) == NewSurrogate("x", 20) {
		t.Error("NewSurrogate is not random")
	}
}

func TestReplacerString(t *testing.T) {
	r := NewReplacer("SURR", "REAL", "SURRX", "LONGER")
	if s, ok := r.String("a SURRX b SURR c"); !ok || s != "a LONGER b REAL c" {
		t.Errorf("got %q %v", s, ok)
	}
	if _, ok := r.String("nothing"); ok {
		t.Error("hit on nothing")
	}
	h := http.Header{"Authorization": {"Bearer SURR"}, "Surr": {"x"}}
	if !r.Header(h) || h.Get("Authorization") != "Bearer REAL" || h.Get("Surr") != "x" {
		t.Errorf("header: %v", h)
	}
}

// naive is the reference: replace on the whole string at once.
func naive(r *Replacer, s string) string { v, _ := r.String(s); return v }

func TestReplacerReaderChunked(t *testing.T) {
	r := NewReplacer("abcab", "XXXXX", "token123", "TOKEN!!!", "ab", "QQ")
	rng := rand.New(rand.NewPCG(1, 2))
	alphabet := "abc123tokenx"
	for iter := 0; iter < 2000; iter++ {
		n := rng.IntN(80)
		var b strings.Builder
		for i := 0; i < n; i++ {
			if rng.IntN(10) == 0 {
				b.WriteString("token123")
			} else {
				b.WriteByte(alphabet[rng.IntN(len(alphabet))])
			}
		}
		in := b.String()
		want := naive(r, in)
		// Random chunking.
		src := &chunker{data: []byte(in), rng: rng}
		got, err := io.ReadAll(r.Reader(io.NopCloser(src), nil))
		if err != nil || string(got) != want {
			t.Fatalf("chunked: in=%q got=%q want=%q", in, got, want)
		}
		got, _ = io.ReadAll(r.Reader(io.NopCloser(iotest.OneByteReader(strings.NewReader(in))), nil))
		if string(got) != want {
			t.Fatalf("one byte: in=%q got=%q want=%q", in, got, want)
		}
		got, _ = io.ReadAll(iotest.OneByteReader(r.Reader(io.NopCloser(iotest.DataErrReader(strings.NewReader(in))), nil)))
		if string(got) != want {
			t.Fatalf("data+err: in=%q got=%q want=%q", in, got, want)
		}
	}
}

type chunker struct {
	data []byte
	rng  *rand.Rand
}

func (c *chunker) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, io.EOF
	}
	n := min(1+c.rng.IntN(7), len(c.data), len(p))
	copy(p, c.data[:n])
	c.data = c.data[n:]
	return n, nil
}

// The reader must not hold back data that cannot start a match: an SSE
// event's trailing "\n\n" has to go out before the next event arrives.
func TestReplacerReaderStreams(t *testing.T) {
	r := NewReplacer("sk-ant-REAL0123456789", "sk-ant-SURR0123456789")
	pr, pw := io.Pipe()
	rd := r.Reader(pr, nil)
	go pw.Write([]byte("data: hello\n\n"))
	buf := make([]byte, 100)
	n, err := rd.Read(buf)
	if err != nil || string(buf[:n]) != "data: hello\n\n" {
		t.Fatalf("got %q err=%v", buf[:n], err)
	}
	// A partial prefix is held back, then completed.
	go pw.Write([]byte("x sk-ant-RE"))
	n, _ = rd.Read(buf)
	if string(buf[:n]) != "x " {
		t.Fatalf("got %q", buf[:n])
	}
	hits := 0
	rd = r.Reader(io.NopCloser(io.MultiReader(strings.NewReader("x sk-ant-RE"), strings.NewReader("AL0123456789 y"))), func() { hits++ })
	all, _ := io.ReadAll(rd)
	if !bytes.Equal(all, []byte("x sk-ant-SURR0123456789 y")) || hits != 1 {
		t.Fatalf("got %q hits=%d", all, hits)
	}
	pw.Close()
}
