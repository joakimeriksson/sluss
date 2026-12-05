# sluss — architecture

A sandbox for AI coding agents (Claude Code, Codex) on a Mac, in the style of airlock: each agent in its own
lightweight VM with no network of its own, every TCP connection decided on the host, credentials never inside — plus
what airlock does not have: one control plane for every agent session on the computer (also those not in a box),
questions to the person, a verifiable audit log, messages between agents, and extensions (e.g. an organisation's own data-classification checks).

Working name: sluss (a canal lock: a chamber with a gate at each end; nothing passes unless you open it).
Origin: the generic core of an earlier, private gate; anything organisation-specific stays out, as an extension.

## Status (2026-12-01)

Built, with unit and end-to-end tests (fakes; `go test -race ./...` green), not yet run against a real box:

- M0 the generic core, nothing organisation-specific. M1 per-project state volumes; model API on the host (surrogate token,
  401 for other credentials, real token swapped back out of responses, 503 without a credential); keychain secrets.
- M2 apple-container driver (flags from its command reference) and the box init: cards down, every address local,
  iptables REDIRECT, then all capabilities cleared (capset) with no_new_privs before "network ready".
- M3 transparent TCP (`SO_ORIGINAL_DST`), DNS stub with synthetic addresses, airlock's rule language.
- M4 TLS interception with a per-project CA, masked secrets per rule (headers out, headers/body/trailers back),
  502 on compressed responses.
- M5 (part) questions: cooldown, queue of 4, `request_access` with a cleaned reason, `sluss monitor`.
- Codex with its ChatGPT sign-in (`sluss codex`): the host reads `~/.codex/auth.json` (never writes it); the box
  gets an auth.json of surrogates (JWT-shaped, real claims, random signature); the `chatgpt` service swaps in the
  real access token and account id for `chatgpt.com/backend-api/codex/` and `/wham/usage` only (403 elsewhere), and
  answers Codex's token refresh itself (`CODEX_REFRESH_TOKEN_URL_OVERRIDE`). Codex is pointed at it with a custom
  provider (`-c model_providers.sluss…`, `requires_openai_auth`). Its workspace backend must be https, so the box
  reaches `chatgpt.com:443` by name and sluss answers it itself (TLS ended with the project CA, which Codex trusts
  through `CODEX_CA_CERTIFICATE`; same paths and swap; never the firewall). Codex on the host keeps the real sign-in
  fresh.
- The dashboard is in English, and shows which agent each session is.
- Files in the project that host tools run are read-only in a box: `.git/config`, `.git/hooks`, `.git/modules`,
  `.claude`, `.codex`, `.mcp.json`, `.vscode`, `.idea`, `.envrc`, `.pre-commit-config.yaml`, an in-project
  `core.hooksPath`, plus `protect_in_project`. Existing ones are read-only bind mounts (mount points cannot be
  written, removed or renamed); `.git` is a read-write mount of its own so it cannot be swapped. Missing ones are
  watched every 2 s and moved to `<data>/quarantine/<session>/` if created (a short window, not a barrier). A symlink
  on any of these paths refuses the box.

Open: per-command grants, port publishing, packs as data, the Linux VM driver, THREAT-MODEL.md and SECURITY.md. Real-box checks: `scripts/test-box.sh`; host-side checks: `scripts/verify.sh`.

## Principles

- The zero value of anything security-relevant means "no". Fail closed.
- Nothing inside the box decides anything: policy, credentials and logs live on the host, out of every agent's reach.
- Standard library only in the Go code (shell out to `container` / `docker`; no Virtualization.framework bindings).
- Every decision in the hash-chained audit log; never content.

## 1. The box: a VM per project

Driver interface (`internal/sandbox`): `apple-container` (default on macOS 26+, Apple silicon) and `docker` (Linux,
older Macs, today's colima setup).

- **apple-container** (github.com/apple/container, Apache-2.0): one lightweight VM per container, own kernel. Flags
  we rely on: `--read-only`, `--cap-drop`, `--user`, `--cpus`, `--memory`, `--mount … readonly`, `--rm`, `-d`,
  `--name`, `exec -i`.
- Image built locally from our Containerfile; never pulled (check it exists before `run`; refuse otherwise).
- Mounts: the project at its own host path (so each project's Claude history is its own); a **per-project** state
  volume (`~/.claude/projects`, `~/.codex/sessions`, history); a shared cache volume (Go, npm, uv). No home folder,
  keys, git credentials or Docker socket.
- **Network: none.** Apple's `container` has no `--network none`; the closest is an `--internal` (host-only)
  network and `--no-dns`. Must be verified before use (M2): the box must not reach the host's services on the
  vmnet interface (anything listening on 0.0.0.0: AirPlay 5000/7000, Ollama if exposed, dev servers), other boxes,
  or the internet. If it can, add a host pf rule for the vmnet bridge, or remove the interface in the init (below).

## 2. Every TCP connection through the host, transparently

Today programs must honour `HTTPS_PROXY` (ssh via `nc -X connect`). Target: like airlock, every TCP connection is
caught without the program knowing.

- The box starts with an init (`sluss-init`, root, `NET_ADMIN` only during setup): a dummy default route,
  `iptables -t nat -A OUTPUT -p tcp -j REDIRECT --to-ports 3129` (except the tunnel's own listener), a DNS stub on
  127.0.0.53 answering every name with a synthetic address from 198.18.0.0/15 and remembering name ↔ address. Then
  it sleeps; the agent is started with `exec` as uid 1000, no capabilities, no-new-privileges.
- `sluss-tunnel` accepts on 3129, reads `SO_ORIGINAL_DST`, maps the synthetic address back to
  the name, and opens a stream over the exec stdio mux to the host, which decides with today's firewall (agent list,
  per-session grants, packages, questions) and dials. UDP: refused (DNS answered locally).
- `HTTPS_PROXY` stays as a fallback for kernels without netfilter.

## 3. Credentials stay on the host

Model APIs are reserved names served by the host, like the MCP name today:

- In the box: `ANTHROPIC_BASE_URL=http://anthropic.sluss.internal`, `CLAUDE_CODE_OAUTH_TOKEN=<surrogate>`. The host
  replaces the surrogate with the real token (macOS Keychain) and forwards over TLS to api.anthropic.com. Same for
  Codex (`OPENAI_BASE_URL`, `openai.sluss.internal`).
- Login happens on the host (`sluss login claude|codex`), never in the box. The box holds nothing worth stealing.
- A request to a model API with any other credential gets 401; a response that contains the real token gets 502
  (airlock does both).
- Other secrets (GitHub, npm, …): TLS interception on the host (§6), surrogates of the same length in the box,
  swapped in request headers only towards the hosts a rule names.

## 4. The control plane

- Sessions: every Claude Code session on the computer reports through hooks (deny paths, protected settings, freeze,
  stop all); boxes are sessions too. herdr pane per session.
- Network decisions: agent list, per-session grants (host, IP, LAN only by grant, never loopback/link-local/own
  addresses), packages, questions (dialog + dashboard; allow for the session, refuse for the session, no answer =
  refused and quiet).
- Dashboard (loopback, one-time link, CSRF, strict CSP), hash-chained audit log, `verify-audit`.
- Mail between agents (peers / send / inbox), host and box, Claude and Codex.
- Extensions (package `gate`): hook, box, mail and path checks that can only add refusals.

## 5. Packs

`claude`, `codex` (agent, its API service, its state paths), `go`, `node`, `python`, `rust`, `git` (GitHub read
over HTTPS; push from outside), `lan` (named grants). A pack is data in the host config, never in the project folder.

## 6. Parity with airlock (the bar for "a strong sandbox")

Source: airlock's README and manual (milankinen.github.io/airlock), read 2026-12-01. Everything airlock does for
security, sluss does too, unless the last column says why not.

| airlock | sluss | when |
|---|---|---|
| A VM per sandbox, own kernel (Apple Virtualization / Cloud Hypervisor) | apple-container (a VM per box); Linux: docker now, a VM driver later | M2, M7 |
| No network card in the VM; a TCP/IP stack in the supervisor, every connection over vsock | The VM has a card (vmnet), so three layers: the init removes its address and route after setup and the agent runs without `NET_ADMIN`; an `--internal` network; a host pf rule for the vmnet bridge. All traffic goes over the exec stdio tunnel, never the card | M2 (verify 4a, 4d) |
| Synthetic DNS (a fake address per name, resolved on the host) | Same: DNS stub on 127.0.0.53, 198.18.0.0/15 | M3 |
| Transparent TCP, all protocols | iptables REDIRECT + `SO_ORIGINAL_DST` (needs netfilter in Apple's kernel: verify 4f) | M3 |
| Policy modes (`deny-by-default`, `allow-by-default`, `allow-always`, `deny-always`); deny before allow; ports; `*.` wildcards; CIDR; a denied address also blocks names that resolve to it; IPv4-mapped IPv6 counts as IPv4 | Same rules in `egress`, plus what the gate has today: never loopback, link-local (169.254.169.254) or the host's own addresses; LAN only by grant | M3 |
| Per-project CA, TLS terminated on the host, same ALPN (HTTP/2 kept) | Same, standard library (`crypto/tls`, `crypto/x509`, `net/http`); only for hosts a rule names, raw TCP otherwise | M4 |
| Masked secrets: same-length surrogate, swapped in request headers for a rule's hosts, swapped back in responses; `Accept-Encoding: identity`; 502 on compressed | Same, with the same limits written in THREAT-MODEL.md (no bodies, no encodings, no WebSocket frames) | M4 |
| Agent sign-ins on the host, surrogates in the box, 401 for other credentials, 502 if a real token comes back | Same (Keychain on macOS) | M1 |
| Vault: Keychain / encrypted file / file / off | Keychain; an encrypted file for Linux without a keyring | M1, M7 |
| Temporary grants per command (own network namespace and source address, ended with the command) | Today: per session. Add per command: the init gives each `exec` its own namespace | M5 |
| Agent asks through MCP; desktop dialog, osascript fallback, TUI; 120 s timeout = deny; 30 s cooldown after a deny; at most 4 waiting; misclick delay; agent text stripped of control characters | Today: asked when a connection is made (dialog + dashboard). Add: `request_access(hosts, reason)` in the gate's MCP, cooldown, queue limit, misclick delay, sanitising | M5 |
| Monitor TUI (live traffic, change policy) | Dashboard today; add `sluss monitor` (terminal) | M5 |
| Port publishing (box → host 127.0.0.1), exposing host ports and sockets | Same, off by default; exposing the Docker socket refused | M5 |
| Overlay root on OCI image layers; persistent ext4 state disk | Read-only root; per-project state volume; shared cache volume | M1 |
| Host file I/O through checked paths (no symlinks, no `..`, re-checked per operation) | VirtioFS mounts by apple-container; the gate's own file access uses `openat`-style checks | M2 |
| Packs: alpine, debian, claude-code, codex, copilot, docker, git, mise, nodejs, python, rust, private-network | Same list, as data in the host config | M4 |
| Lua middleware per rule | **No.** Standard library only; header injection covers the uses airlock documents. Revisit if a real need shows up | — |
| `airlock.toml` in the project folder (committed), approved rule changes written back into it | **No.** Policy lives on the host, outside every box: the agent can write its project folder, so it must never hold policy | — |

Beyond airlock: one control plane for every agent session on the computer (hooks for sessions outside a box too),
a hash-chained audit log, messages between agents, extensions (e.g. data classification).

## Milestones

- **M0 skeleton.** The generic core (`gate/`, `internal/{sandbox,tunnel,egress,agents,audit,mail}`, the
  server's hooks/boxes/questions/mail/dashboard parts, `cmd/sluss-tunnel`), module `github.com/<owner>/sluss`,
  `cmd/sluss`. Tests green. Nothing organisation-specific.
- **M1 the holes first (docker driver).** Per-project state volumes; agent sign-ins on the host with surrogates
  (401 / 502 rules); Keychain vault.
- **M2 apple-container driver**: the init (no address or route left for the agent, no capabilities, read-only
  root), host pf rule, and an isolation test suite run against a real box: no route to the internet, the host's
  services, other boxes.
- **M3 transparent TCP, DNS stub, and airlock's rule language** (policy modes, deny first, CIDR, wildcards).
- **M4 TLS interception, masked secrets, packs.**
- **M5 approvals parity** (agent asks via MCP, per-command grants, cooldown, queue, misclick delay), `sluss
  monitor`, ports and sockets.
- **M6 release:** README (what is different from airlock, OpenShell, Docker Sandboxes), THREAT-MODEL.md,
  SECURITY.md, LICENSE (Apache-2.0).
- **M7 Linux VM driver** (Cloud Hypervisor or Firecracker), encrypted-file vault.

## To verify before relying on it

1. Claude Code with `ANTHROPIC_BASE_URL` and an OAuth token (subscription), and Codex with `OPENAI_BASE_URL`.
2. Apple container: whether a box can run with no network at all; what an `--internal` network can reach; whether
   the guest kernel has netfilter (iptables REDIRECT); exec stdio throughput for the tunnel. If there is no
   netfilter: either a custom kernel (`container` accepts one) or airlock's way, a user-space TCP/IP stack in the
   init (gVisor's netstack: a dependency, inside the box only).
3. Startup time and memory per box (a VM each).

## Known risks (for THREAT-MODEL.md)

- An allowed host is only as safe as what it serves: a package proxy or GitHub can carry data out (GitLab's sandbox
  escape went through a package proxy on its allowlist).
- Hooks for sessions outside a box only see tool calls, not what a shell command does inside: there Claude Code's own
  sandbox holds the command.
- Anything running as the person on the host (not in a box) can talk to the gate's socket.
