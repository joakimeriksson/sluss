package secrets

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// CodexLogin is the ChatGPT sign-in of Codex on this computer (`codex login`), read from its auth.json. sluss only
// reads it: Codex on the host keeps it fresh.
type CodexLogin struct {
	AccessToken string
	AccountID   string
	IDToken     string
	Expires     time.Time // from the access token; zero if it has none
}

// CodexAuthPath is where Codex keeps its sign-in: $CODEX_HOME/auth.json, or ~/.codex/auth.json.
func CodexAuthPath() string {
	if h := os.Getenv("CODEX_HOME"); h != "" {
		return filepath.Join(h, "auth.json")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".codex", "auth.json")
}

// ReadCodexLogin reads a ChatGPT sign-in from Codex's auth.json. It refuses an API-key login (use the openai
// service for that) and an expired access token. Errors never quote the file's content.
func ReadCodexLogin(path string) (CodexLogin, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return CodexLogin{}, errors.New("codex login: " + path + " not found (sign in with `codex login`; sluss needs cli_auth_credentials_store = \"file\", the default)")
		}
		return CodexLogin{}, fmt.Errorf("codex login: %w", err)
	}
	var v struct {
		AuthMode string `json:"auth_mode"`
		Tokens   *struct {
			IDToken     string `json:"id_token"`
			AccessToken string `json:"access_token"`
			AccountID   string `json:"account_id"`
		} `json:"tokens"`
	}
	if json.Unmarshal(b, &v) != nil {
		return CodexLogin{}, errors.New("codex login: " + path + " is not valid JSON")
	}
	if v.Tokens == nil || v.Tokens.AccessToken == "" {
		return CodexLogin{}, errors.New("codex login: no ChatGPT sign-in in " + path + " (sign in with `codex login`)")
	}
	if v.AuthMode != "" && !strings.EqualFold(v.AuthMode, "chatgpt") {
		return CodexLogin{}, fmt.Errorf("codex login: %s holds a %q login, not ChatGPT", path, v.AuthMode)
	}
	l := CodexLogin{AccessToken: v.Tokens.AccessToken, AccountID: v.Tokens.AccountID, IDToken: v.Tokens.IDToken}
	if claims, err := JWTClaims(l.AccessToken); err == nil {
		if exp, ok := claims["exp"].(float64); ok && exp > 0 {
			l.Expires = time.Unix(int64(exp), 0)
		}
		if l.AccountID == "" {
			if auth, ok := claims["https://api.openai.com/auth"].(map[string]any); ok {
				l.AccountID, _ = auth["chatgpt_account_id"].(string)
			}
		}
	}
	if !l.Expires.IsZero() && !now().Before(l.Expires) {
		return CodexLogin{}, fmt.Errorf("codex login: the access token expired at %s (run codex on this computer once to refresh it)",
			l.Expires.UTC().Format(time.RFC3339))
	}
	return l, nil
}

// JWTClaims decodes a JWT's payload without checking its signature (sluss only reads its own login's claims).
func JWTClaims(tok string) (map[string]any, error) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a JWT")
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil, errors.New("not a JWT")
	}
	var c map[string]any
	if json.Unmarshal(b, &c) != nil {
		return nil, errors.New("not a JWT")
	}
	return c, nil
}

// SurrogateJWT returns a JWT-shaped stand-in: the claims of real (if it is a JWT; its identity, not a credential),
// with exp set to valid, an issuer saying what it is, and a random signature, so it is worthless outside sluss and
// unique per box. Codex reads the claims (plan, account) and the expiry; nobody can verify the signature.
func SurrogateJWT(real string, valid time.Duration) string {
	claims, err := JWTClaims(real)
	if err != nil {
		claims = map[string]any{}
	}
	t := now()
	claims["iat"] = t.Unix()
	claims["exp"] = t.Add(valid).Unix()
	claims["sluss"] = "surrogate: the real token stays on the host"
	head, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "sluss"})
	body, _ := json.Marshal(claims)
	sig := make([]byte, 64)
	rand.Read(sig)
	enc := base64.RawURLEncoding
	return enc.EncodeToString(head) + "." + enc.EncodeToString(body) + "." + enc.EncodeToString(sig)
}
