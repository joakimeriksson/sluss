package secrets

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fakeJWT(claims map[string]any) string {
	b, _ := json.Marshal(claims)
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(`{"alg":"RS256"}`)) + "." + enc.EncodeToString(b) + ".REALSIGNATURE"
}

func writeAuth(t *testing.T, v any) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "auth.json")
	b, _ := json.Marshal(v)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReadCodexLogin(t *testing.T) {
	exp := time.Now().Add(time.Hour).Unix()
	access := fakeJWT(map[string]any{"exp": exp, "https://api.openai.com/auth": map[string]any{"chatgpt_account_id": "acct-1"}})
	p := writeAuth(t, map[string]any{"auth_mode": "chatgpt", "OPENAI_API_KEY": nil,
		"tokens": map[string]any{"id_token": "id", "access_token": access, "refresh_token": "REALREFRESH", "account_id": "acct-1"}})
	l, err := ReadCodexLogin(p)
	if err != nil || l.AccessToken != access || l.AccountID != "acct-1" || l.Expires.Unix() != exp {
		t.Fatalf("%+v %v", l, err)
	}

	expired := fakeJWT(map[string]any{"exp": time.Now().Add(-time.Minute).Unix()})
	p = writeAuth(t, map[string]any{"auth_mode": "chatgpt", "tokens": map[string]any{"access_token": expired}})
	if _, err := ReadCodexLogin(p); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired: %v", err)
	}
	p = writeAuth(t, map[string]any{"auth_mode": "apikey", "OPENAI_API_KEY": "sk-REAL", "tokens": map[string]any{"access_token": "x"}})
	if _, err := ReadCodexLogin(p); err == nil || strings.Contains(err.Error(), "sk-REAL") {
		t.Fatalf("api key login: %v", err)
	}
	p = writeAuth(t, map[string]any{"OPENAI_API_KEY": "sk-REAL"})
	if _, err := ReadCodexLogin(p); err == nil || !strings.Contains(err.Error(), "codex login") {
		t.Fatalf("no tokens: %v", err)
	}
	if _, err := ReadCodexLogin(filepath.Join(t.TempDir(), "none.json")); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("missing: %v", err)
	}
	bad := filepath.Join(t.TempDir(), "auth.json")
	os.WriteFile(bad, []byte(`{"tokens": SECRETVALUE`), 0o600)
	if _, err := ReadCodexLogin(bad); err == nil || strings.Contains(err.Error(), "SECRETVALUE") {
		t.Fatalf("a parse error never quotes the file: %v", err)
	}
}

func TestSurrogateJWT(t *testing.T) {
	real := fakeJWT(map[string]any{"exp": 1, "email": "a@b.c", "https://api.openai.com/auth": map[string]any{"chatgpt_plan_type": "pro"}})
	s1, s2 := SurrogateJWT(real, time.Hour), SurrogateJWT(real, time.Hour)
	if s1 == s2 || s1 == real || strings.Contains(s1, "REALSIGNATURE") {
		t.Fatal("a surrogate is random and never carries the real signature")
	}
	c, err := JWTClaims(s1)
	if err != nil || c["email"] != "a@b.c" || c["https://api.openai.com/auth"].(map[string]any)["chatgpt_plan_type"] != "pro" {
		t.Fatalf("claims kept: %v %v", c, err)
	}
	if exp := int64(c["exp"].(float64)); exp < time.Now().Add(50*time.Minute).Unix() {
		t.Fatalf("exp: %d", exp)
	}
	if c, err := JWTClaims(SurrogateJWT("not-a-jwt", time.Hour)); err != nil || c["exp"] == nil {
		t.Fatalf("from a non-JWT: %v %v", c, err)
	}
}
