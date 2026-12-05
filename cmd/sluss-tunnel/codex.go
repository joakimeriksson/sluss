package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// `sluss-tunnel codex [args]` starts Codex in the box, signed in through sluss: it writes the auth.json sluss gave
// it (SLUSS_CODEX_AUTH: surrogates only, worthless outside this box's session) into Codex's home, then replaces
// itself with codex, pointed at sluss's service (SLUSS_CODEX_BASE_URL) and given sluss's MCP server. The real
// sign-in stays on the host.

const codexProvider = "sluss"

// codexArgs returns the config overrides that point Codex at sluss, followed by the person's own arguments.
func codexArgs(env func(string) string, args []string) []string {
	q := strconv.Quote // a TOML basic string
	var out []string
	set := func(k, v string) { out = append(out, "-c", k+"="+v) }
	if base := env("SLUSS_CODEX_BASE_URL"); base != "" {
		p := "model_providers." + codexProvider + "."
		set(p+"name", q("sluss"))
		set(p+"base_url", q(base))
		set(p+"wire_api", q("responses"))
		set(p+"requires_openai_auth", "true")
		set("model_provider", q(codexProvider))
	}
	if env("SLUSS_CODEX_LOGIN") == "chatgpt" {
		set("forced_login_method", q("chatgpt"))
	}
	set("cli_auth_credentials_store", q("file"))
	// Codex's own sandbox (bwrap) needs user namespaces, which the box does not give (they are a large kernel attack
	// surface): every command would fail. The box is the sandbox (only the project, no network but sluss), as for
	// Claude Code. Approvals are unchanged; a --sandbox flag of the person's own still wins over this.
	set("sandbox_mode", q("danger-full-access"))
	// No metrics to ab.chatgpt.com and no update check: they would only be refused (and asked about).
	set("analytics.enabled", "false")
	set("check_for_update_on_startup", "false")
	set("mcp_servers.sluss.command", q(tunnelPath()))
	set("mcp_servers.sluss.args", `["mcp"]`)
	return append(out, args...)
}

func tunnelPath() string {
	if p, err := os.Executable(); err == nil {
		return p
	}
	return "/opt/sluss/sluss-tunnel"
}

// writeCodexAuth writes auth (JSON) to <codex home>/auth.json, readable by this user only, replacing what was there.
func writeCodexAuth(home, auth string) error {
	if err := os.MkdirAll(home, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(home, ".auth.json.sluss-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(auth); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(home, "auth.json"))
}

func codexHome() (string, error) {
	if h := os.Getenv("CODEX_HOME"); h != "" {
		return h, nil
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(h, ".codex"), nil
}

func runCodex(args []string) error {
	if auth := os.Getenv("SLUSS_CODEX_AUTH"); auth != "" {
		home, err := codexHome()
		if err != nil {
			return err
		}
		if err := writeCodexAuth(home, auth); err != nil {
			return errors.New("writing Codex's sign-in: " + err.Error())
		}
	}
	bin, err := exec.LookPath("codex")
	if err != nil {
		return errors.New("codex is not installed in this box")
	}
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "SLUSS_CODEX_AUTH=") {
			env = append(env, kv)
		}
	}
	return syscall.Exec(bin, append([]string{"codex"}, codexArgs(os.Getenv, args)...), env)
}
