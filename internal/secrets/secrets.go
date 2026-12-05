// Package secrets fetches the real credentials that stay on the host and
// makes the surrogates that boxes hold instead.
//
// No function in this package puts a secret value into an error, a log line
// or a command line.
package secrets

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Store returns the real value of a named secret.
type Store interface {
	Get(name string) (string, error)
}

// SecurityPath is the macOS security(1) binary. Tests point it at a fake.
var SecurityPath = "/usr/bin/security"

// Keychain reads generic passwords from the login keychain: service Service,
// account name.
type Keychain struct {
	Service string
}

// errNotFound is security's exit status for errSecItemNotFound.
const errNotFound = 44

func runSecurity(what string, args ...string) (string, error) {
	cmd := exec.Command(SecurityPath, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	// stderr is not captured into errors: it is not needed and keeps the
	// promise that nothing security prints ends up in an error string.
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			if ee.ExitCode() == errNotFound {
				return "", fmt.Errorf("%s: not found in keychain", what)
			}
			return "", fmt.Errorf("%s: security exited with status %d", what, ee.ExitCode())
		}
		return "", fmt.Errorf("%s: cannot run security: %w", what, err)
	}
	return out.String(), nil
}

// Get returns the password of the item (Service, name).
func (k Keychain) Get(name string) (string, error) {
	out, err := runSecurity(fmt.Sprintf("keychain %s/%s", k.Service, name),
		"find-generic-password", "-s", k.Service, "-a", name, "-w")
	if err != nil {
		return "", err
	}
	v := strings.TrimSuffix(strings.TrimSuffix(out, "\n"), "\r")
	if v == "" {
		return "", fmt.Errorf("keychain %s/%s: empty value", k.Service, name)
	}
	return v, nil
}

// Set stores a value for (Service, name), creating or updating the item.
// security prompts on the terminal for the value itself, so it is never on
// the command line.
func (k Keychain) Set(name string) error {
	cmd := exec.Command(SecurityPath, "add-generic-password", "-U", "-s", k.Service, "-a", name, "-w")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("keychain %s/%s: set: %w", k.Service, name, err)
	}
	return nil
}

// Delete removes the item (Service, name).
func (k Keychain) Delete(name string) error {
	_, err := runSecurity(fmt.Sprintf("keychain %s/%s: delete", k.Service, name),
		"delete-generic-password", "-s", k.Service, "-a", name)
	return err
}

// ClaudeCodeService is the keychain service under which Claude Code keeps
// its login.
const ClaudeCodeService = "Claude Code-credentials"

// ClaudeCodeLogin returns the OAuth access token of the Claude Code login on
// this Mac. The name passed to Get is ignored.
type ClaudeCodeLogin struct{}

// now is replaced in tests.
var now = time.Now

// Get returns the current access token, or an error when there is none or
// it has expired.
func (ClaudeCodeLogin) Get(string) (string, error) {
	out, err := runSecurity("claude code login", "find-generic-password", "-s", ClaudeCodeService, "-w")
	if err != nil {
		return "", err
	}
	var v struct {
		ClaudeAiOauth *struct {
			AccessToken string `json:"accessToken"`
			ExpiresAt   int64  `json:"expiresAt"`
		} `json:"claudeAiOauth"`
	}
	// The parse error is not wrapped: a syntax error quotes the offending
	// character of the secret.
	if json.Unmarshal([]byte(out), &v) != nil {
		return "", errors.New("claude code login: keychain item is not valid JSON")
	}
	if v.ClaudeAiOauth == nil || v.ClaudeAiOauth.AccessToken == "" {
		return "", errors.New("claude code login: no access token (log in with claude first)")
	}
	if exp := v.ClaudeAiOauth.ExpiresAt; exp != 0 && !now().Before(time.UnixMilli(exp)) {
		return "", fmt.Errorf("claude code login: access token expired at %s (run claude to refresh it)",
			time.UnixMilli(exp).UTC().Format(time.RFC3339))
	}
	return v.ClaudeAiOauth.AccessToken, nil
}

// Env reads secrets from environment variables.
type Env struct{}

// Get returns os.Getenv(name), or an error when it is empty.
func (Env) Get(name string) (string, error) {
	if v := os.Getenv(name); v != "" {
		return v, nil
	}
	return "", fmt.Errorf("environment variable %s is not set", name)
}

// Chain asks each store in turn and returns the first value found.
type Chain []Store

// Get returns the first successful Get, or all errors joined.
func (c Chain) Get(name string) (string, error) {
	if len(c) == 0 {
		return "", fmt.Errorf("secret %s: no stores", name)
	}
	var errs []error
	for _, s := range c {
		v, err := s.Get(name)
		if err == nil {
			return v, nil
		}
		errs = append(errs, err)
	}
	return "", errors.Join(errs...)
}

type cached struct {
	s   Store
	ttl time.Duration
	mu  sync.Mutex
	m   map[string]cacheEntry
}

type cacheEntry struct {
	v  string
	at time.Time
}

// Cached remembers each successful Get for ttl. Errors are not cached.
func Cached(s Store, ttl time.Duration) Store {
	return &cached{s: s, ttl: ttl, m: map[string]cacheEntry{}}
}

func (c *cached) Get(name string) (string, error) {
	c.mu.Lock()
	e, ok := c.m[name]
	c.mu.Unlock()
	if ok && now().Sub(e.at) < c.ttl {
		return e.v, nil
	}
	v, err := c.s.Get(name)
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	c.m[name] = cacheEntry{v: v, at: now()}
	c.mu.Unlock()
	return v, nil
}
