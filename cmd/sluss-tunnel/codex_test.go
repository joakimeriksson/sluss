package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCodexArgs(t *testing.T) {
	env := map[string]string{"SLUSS_CODEX_BASE_URL": "http://127.0.0.1:3132/backend-api/codex",
		"SLUSS_CODEX_LOGIN": "chatgpt"}
	got := strings.Join(codexArgs(func(k string) string { return env[k] }, []string{"--resume"}), " ")
	for _, want := range []string{
		`-c model_provider="sluss"`,
		`-c model_providers.sluss.base_url="http://127.0.0.1:3132/backend-api/codex"`,
		`-c model_providers.sluss.requires_openai_auth=true`,
		`-c model_providers.sluss.wire_api="responses"`,
		`-c forced_login_method="chatgpt"`,
		`-c cli_auth_credentials_store="file"`,
		`-c mcp_servers.sluss.args=["mcp"]`,
		`-c analytics.enabled=false`,
		`-c sandbox_mode="danger-full-access"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
	if strings.Contains(got, "chatgpt_base_url") {
		t.Errorf("Codex's workspace backend stays https://chatgpt.com (sluss answers it): %s", got)
	}
	if !strings.HasSuffix(got, " --resume") {
		t.Errorf("the person's arguments come last: %s", got)
	}
	if got := strings.Join(codexArgs(func(string) string { return "" }, nil), " "); strings.Contains(got, "model_provider") {
		t.Errorf("no service, no provider: %s", got)
	}
}

func TestWriteCodexAuth(t *testing.T) {
	home := filepath.Join(t.TempDir(), ".codex")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(home, "auth.json"), []byte("old"), 0o644)
	if err := writeCodexAuth(home, `{"auth_mode":"chatgpt"}`); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(home, "auth.json"))
	fi, _ := os.Stat(filepath.Join(home, "auth.json"))
	if string(b) != `{"auth_mode":"chatgpt"}` || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%q %v", b, fi.Mode())
	}
	if m, _ := filepath.Glob(filepath.Join(home, ".auth.json.sluss-*")); len(m) != 0 {
		t.Fatalf("temporary files left: %v", m)
	}
}
