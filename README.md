# sluss

> **Experimental.** Not reviewed yet. The design is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md); read the
> "Not tested yet" list below before trusting it with anything.

A sandbox for AI coding agents (Claude Code and Codex) on a Mac, in the style of
[airlock](https://github.com/milankinen/airlock): each agent runs in a box with only its project folder, no network
of its own and no credentials. Every TCP connection is decided on the host, credentials are swapped in on the host,
and everything is in a hash-chained audit log. Plus what airlock does not have: one control plane for **every**
agent session on the computer (Claude Code's hooks report sessions outside a box too), messages between agents, and
extensions.

*Sluss* is Swedish for a canal lock: a chamber with a gate at each end; nothing passes unless you open it.

## What a box is

| | |
|---|---|
| Isolation | Docker (`--network none`, read-only root, `--cap-drop ALL`, no-new-privileges, uid 1000, limits) or Apple's `container` (a VM per box with its own kernel) |
| Files | the project at `/work`; a **per-project** state volume at `/home/node` (settings, history); a shared cache volume; `/inbox` (read-only: single files you give it for a while, `sluss give`); `/shared` (between agents); more repositories at `/projects/<name>` if you say so. Never the home folder, keys, the Docker socket or the keychain |
| Network | none. `sluss-tunnel init` switches every network card off, routes every address to loopback and sends all TCP to the tunnel (iptables REDIRECT, `SO_ORIGINAL_DST`); DNS is answered inside the box with synthetic addresses, so no query leaves it. The tunnel is the `exec` pipe to the host: one stream per connection |
| Decisions | on the host: the agent's list, airlock-style rules (`deny-by-default`, deny before allow, wildcards, CIDR, ports), grants for the session, questions to the person; never loopback, link-local (cloud metadata) or this computer. Into the traffic too: a TLS connection must name the host that was allowed (no domain fronting), and on git hosts every request is checked against the repositories you list (read, push) |
| Credentials | the box holds surrogates. Claude Code gets `ANTHROPIC_BASE_URL=http://127.0.0.1:3130` and a surrogate token; the host swaps in the real one (your Claude Code login, or a `claude setup-token` token in the keychain), refuses any other credential (401) and swaps the real token back out of responses. Other secrets (e.g. a GitHub token) are swapped into request headers only for the hosts a rule names, through TLS interception with a per-project CA |
| Questions | a dialog (and the dashboard, and `sluss monitor`): allow for the session, or deny. No answer in a minute = deny. After a deny, 30 s of automatic denies; at most 4 questions waiting. The agent can ask itself (`request_access`, with a reason, shown as the agent's words) |
| Afterwards | the dashboard and the audit log: every connection, question, grant, intercepted request (method, host, path, status; never content) |

## Quick start

```bash
sh install.sh                            # checks, builds sluss, runs it under launchd, builds the box image(s)
sh install.sh -test                      # the same, then checks a real box from the inside
cd ~/work/some-project && sluss claude   # Claude Code in a box
```

`install.sh` needs Go 1.24+, Claude Code (the box gets the same version) and a box runtime: colima/Docker, Apple's
`container`, or both (it builds the image for each, and sets up `container`'s internal network). Run it again to
update; it keeps `~/.sluss`, your sign-ins and the agents' volumes. `sh install.sh uninstall` stops sluss.

Claude Code's login stays on this computer. sluss uses the token in your Claude Code login (macOS may ask once
whether `security` may read the "Claude Code-credentials" item: Always Allow), or, better because it does not expire
in hours, a long-lived token:

```bash
claude setup-token                       # prints a token
sluss secret set anthropic               # the keychain asks for it (never on a command line)
```

Codex, with your ChatGPT sign-in (sign in on this computer first: `codex login`):

```bash
cd ~/work/some-project && sluss codex    # Codex in a box
```

sluss reads Codex's sign-in from `~/.codex/auth.json` and never writes it. The box gets an auth.json of surrogates
(same claims, so Codex knows your plan; a random signature, so they are worthless anywhere else). The host swaps in
the real token, only for Codex's part of chatgpt.com (`/backend-api/codex/`, usage limits), never the rest of your
account, and answers Codex's token refresh itself. If the real token has expired, run `codex` on this computer once
to refresh it. Codex's own sandbox is off in the box (`sandbox_mode = "danger-full-access"`): it needs user
namespaces, which the box does not give, and the box is the sandbox. Its approvals are unchanged. An OpenAI API key works too: `"services": ["openai"]` and `sluss secret set openai`.

Other commands:

```bash
sluss claude -allow 192.168.1.7:1883 -pkg maven   # more for this session only
sluss run -agent shell                            # a shell in a box
sluss run -- python3 /work/scripts/probe.py       # any command in the agent's box
sluss monitor                                     # live decisions; answer questions with "a 1" / "d 1"
sluss dashboard                                   # the web dashboard (one-time login link)
sluss status
sluss verify-audit
sh scripts/test-box.sh                            # check a real box from the inside, then run Claude Code in it
```

Apple's `container` (macOS 26+, Apple silicon): install it from github.com/apple/container/releases, then

```bash
sh install.sh -runtime container -test   # starts it, creates the internal network, builds the image, checks a box
sluss claude -agent claude-vm            # or: sluss codex -agent codex-vm
```

To make the VMs what plain `sluss claude` and `sluss codex` start, add to `~/.sluss/sluss.json`
`"default_agents": {"claude": "claude-vm", "codex": "codex-vm"}` (and restart sluss). `-agent claude` still gives the
Docker box, and free agents (`-agent claude-free`) stay in Docker: in a VM, root could switch its network card back on.

## Files the host runs stay out of the agent's reach

The project folder is shared with this computer, and some files in it are run by tools here: git's config
(`core.fsmonitor` runs a command on a plain `git status`) and hooks, Claude Code's and Codex's project settings
(hooks, MCP servers), `.mcp.json`, `.vscode`, `.idea`, `.envrc`, `.pre-commit-config.yaml`, and a `core.hooksPath`
inside the project (e.g. `.husky`). In a box they are read-only: one that exists is mounted again read-only (it
cannot be written, removed or renamed; `.git` itself is a mount too, so it cannot be swapped for another, and git
works as usual); one that does not exist is watched, and if the agent creates it, sluss moves it to
`~/.sluss/quarantine/<session>/` within two seconds and logs it. A symbolic link at any of these paths refuses the box.
More paths: `protect_in_project` in the config. Not covered: code you run yourself afterwards (a Makefile, `npm`
scripts, the program itself): read what the agent changed before you run it here.

## Projects made of several repositories

A box can have more folders than its project: other repositories the work needs, each at `/projects/<name>`
(`/work` stays the project). Read-write ones get the same protection as the project (git's config and hooks, agent
settings, …); `:ro` ones are read-only entirely. Per project in the config, or for one session:

```json
"projects": {
  "~/work/contiki-ng": {"with": ["~/work/csim", "~/work/nrf-sdk:ro"]}
}
```

```bash
cd ~/work/contiki-ng && sluss claude -with ~/work/tools:ro
```

The folders follow the project rules (inside the home folder, not hidden, not denied), none inside another, at most
16. Claude Code is told where they are (`--append-system-prompt`); every agent has them in `SLUSS_PROJECTS`. Paths
relative to `/work` (`../csim`) do not reach them: use `/projects/csim`. Two boxes may have the same folder: they
then share it (and its files), as two people on one disk would.

## /shared: files between agents

Every box has `/shared`: one folder on this computer (`~/sluss-shared`, created the first time), read-write in every
box, for handing files between agents (a build, a log, a patch). Every agent can read what is put there, so it is
not for secrets or personal data, and not for anything from a project another agent may not see: give such an agent
`"shared": "ro"` or `"off"` in its config. Another folder: `"shared": {"dir": "~/elsewhere"}`; none at all:
`"shared": {"dir": "off"}`. A project inside the shared folder gets no `/shared` (it is told why).

## Git: which repositories a box may read and push to

A host on the network list is a whole host: `github.com` allowed means every repository on it, to read from and,
with a token, to push to. Name repositories, and sluss looks into each request to that host (TLS ended on the host,
with the project's CA, as for secret swapping) and lets through only those:

```json
"git": {
  "read":  ["github.com/contiki-ng/*", "github.com/joakimeriksson/*"],
  "write": ["github.com/joakimeriksson/sluss"]
}
```

at the top of `~/.sluss/sluss.json` (every box), in an agent (`agents.<id>.git`) or in a project
(`projects."~/work/contiki-ng".git`); they add up. A pattern is a host and leading path segments, each a glob:
`github.com/owner/repo`, `github.com/owner/*`, `gitlab.com/group/*` (nested groups too). A clone URL can be pasted
(`https://…/repo.git`). Write (push, and anything that changes something: POST, PUT, PATCH, DELETE) implies read.

- **What is checked.** git over HTTPS (`info/refs`, `git-upload-pack` = fetch, `git-receive-pack` = push), the
  web pages of a repository, GitHub's API (`api.github.com/repos/<owner>/<repo>/…`), archives
  (`codeload.github.com`) and files (`raw.githubusercontent.com`), all as the repository they belong to. Release and
  LFS downloads (`objects.githubusercontent.com`, signed links handed out for an allowed repository) are let through
  for reading. A page that is no repository (`/login`, the API's `/user`, `/graphql`) is refused.
- **Another repository** is asked about, like a host: the dialog says "wants to read (clone, fetch)" or "wants to
  PUSH TO" and the repository. Allow lasts the session; the dashboard lists it among the session's grants (remove it
  there). The agent can ask itself: `request_access` with `git-read github.com/owner/repo` or `git-write …`. A
  refusal is git's HTTP 403, and sluss tells the agent why in a message (once per repository).
- **ssh and git://** cannot be looked into, so a host with repository lists is reachable on port 443 only, whatever
  the network rules say. Use `https://` remotes in boxes.
- **With a token.** The `github-push` rule in the example config swaps a GitHub token into requests to github.com
  (`sluss secret set GH_TOKEN`, then `"enabled": true`). With write lists, the token pushes only to those
  repositories: an agent cannot push your code to a repository of its own choosing.
- **On the dashboard:** each session shows its lists, and refused repositories in its trace with an "allow" button.
  Every checked request is in the audit log (method, host, path, status, which list allowed it; never the query or
  the content).

## Giving a box single files: sluss give

A box sees its project, not your Downloads. To let it read one file for a while:

```bash
sluss give ~/Downloads/plan.md                      # the box for this folder (or the only box), for an hour
sluss give -for 15m spec.pdf data.csv               # several files; 30m, 4h, 24h … or -for session
sluss give -s 3f9a2c notes.txt                      # a given session (its first characters), when several run
sluss take plan.md                                  # take it back before its time is up
```

or in the dashboard (a session's "Files given": pick files, pick how long, Give; "take back"). Each file goes into
the session's inbox, which the box has read-only at `/inbox`, as a file of its own: never the folder, never a link,
and changing the original changes nothing. `sluss give` makes it an **APFS clone** (`cp -c`): it shares the
original's blocks, so it takes no disk space until one of them is changed. From another disk, or uploaded in the
dashboard, it is copied (up to 1 GB). The agent gets a message from sluss saying where the file is and until when.
The file is removed when its time is up, when you take it back, and when the session ends (and anything left over
when sluss starts). 64 files at a time; hidden files (`.env`, …), folders and links are not given. The audit log has
each file's name, size, clone or copy and SHA-256 (up to 1 GB), never its content. To get files back from an agent, use `/shared`.

## Free boxes: the agent may install anything

An agent with `"free": true` is root in its box: the system files are writable and it has what apt, dpkg, `npm -g`
and pip need, so it installs what it needs itself (`apt-get install openjdk-17-jdk`). It is started through
`sluss-tunnel as-root`, which takes every other capability away for good (the bounding set, which nothing can raise
again), network administration above all: root cannot switch on, address or route a network card, nor send raw
packets. The walls stay: everything through sluss, which asks; no credentials; only the project folder (and its
`-with` folders and `/shared`); the protected files read-only (root cannot unmount them: no `CAP_SYS_ADMIN`); the
limits. In Docker there is no network card at all, plus no-new-privileges and Docker's seccomp profile; what root
adds there is attack surface towards the kernel of Docker's VM, which every box shares. In Apple's `container`
(`claude-vm-free`, `codex-vm-free`) the box has a VM and kernel of its own, so that is the better place for it: its
network card (on the internal network) is switched off by init, and root cannot switch it on.
`scripts/test-free.sh <agent>` (and `install.sh -test`) checks this from the inside.

What the agent changed is saved when the session ends (`docker commit` or `container commit`, per project and agent:
`sluss-saved/<agent>-<project hash>`), and the next session starts from it; `-fresh` starts from the image again
(after `install.sh` has built a new one, say). The dashboard shows, per session, the image it started from and, when
it ends, the packages installed or removed, how many files changed and where, and the saved image's size; the audit
log has the same (`cc_save`). Apple's tool has no `diff`, so for a VM box the dashboard shows the packages, not a
file count; `container commit` is new in Apple's container (an older one reports "not saved"). The example config has
`claude-free`, `codex-free` (Docker) and `claude-vm-free`, `codex-vm-free` (Debian's mirrors allowed):

```bash
cd ~/work/contiki-ng && sluss claude -agent claude-vm-free
sluss codex -agent codex-free -fresh
```

## Messages between agents

Every box has sluss's MCP server (`peers`, `send`, `inbox`, `request_access`). Claude Code in a box also gets new
messages without looking: a hook (`sluss-tunnel mail-hook`, given with `--settings`) adds them to the conversation
when the session starts, with each prompt, after each tool call, and before it stops (then a message keeps it going,
so it can answer). At most 24 KB of messages at a time; the rest comes with the next tool call. The messages are
marked as coming from other agents, not from the person. An agent idle at its prompt sees them with your next
prompt; Codex has no hooks, so it still has to call `inbox`. Claude Code and Codex outside a box reach it too:

```bash
claude mcp add --scope user sluss -- ~/.local/bin/sluss mail
```

```toml
# ~/.codex/config.toml
[mcp_servers.sluss]
command = "/Users/<you>/.local/bin/sluss"
args = ["mail", "-as", "codex"]
tool_timeout_sec = 660
```

## What runs in a box, and what it uses

Every 3 seconds sluss runs `sluss-tunnel ps` in each box, as the agent's user, and keeps what the kernel reports
(`/proc`, and the box's cgroup in Docker; the whole VM's numbers in Apple's container). Click a session in the
dashboard to see:

- CPU and memory over the last 6 hours (a point every 15 s), each against the box's limit; the session list has a
  small CPU line and the numbers now for every box;
- the processes running now, as a tree, with CPU, memory, how long they have run and the command line, and a
  **stop** button: SIGTERM to it and everything it started, SIGKILL after 3 seconds. Never the box's own processes
  (init, sluss-tunnel), and only what the agent's user may stop;
- which processes started and ended, with how long they ran, CPU time and the most memory they used;
- warnings near a limit: memory at 90 %, processes at 90 %, every core busy for 5 minutes.

A process shorter than the 3 seconds between two looks can be missed; the firewall still sees every connection,
and Claude Code's own commands come through its hooks. Seeing every single exec would need kernel features (eBPF,
fanotify) the box is deliberately not given. In a free box the agent is root and could change what `ps` reports.

The dashboard holds command lines in memory only. The audit log gets `cc_usage_warning`, `cc_kill` (pid and program
name) and, when the box ends, `cc_usage`: CPU seconds, the highest CPU and memory, how many processes ran, and the
ten programs that used the most CPU ("node 412.3s ×37"). The history is lost when sluss restarts.

## Every Claude Code session on this computer

`sluss hook` is a Claude Code hook (SessionStart, SessionEnd, PreToolUse): sessions appear in the dashboard, tools
are refused in denied folders (sluss's own data always), settings files are protected, and a session can be frozen
or every session stopped. Add it to `~/.claude/settings.json` yourself (no agent may edit that file):

```json
{"hooks": {
  "SessionStart": [{"hooks": [{"type": "command", "command": "~/.local/bin/sluss hook"}]}],
  "SessionEnd":   [{"hooks": [{"type": "command", "command": "~/.local/bin/sluss hook"}]}],
  "PreToolUse":   [{"matcher": "*", "hooks": [{"type": "command", "command": "~/.local/bin/sluss hook"}]}]
}}
```

It fails closed: when sluss is down, tool calls are refused (`-fail-open` to change that).

## Configuration

`~/.sluss/sluss.json` (see [sluss.example.json](sluss.example.json)). It lives on the host only: a box can write its
project folder, so policy never lives there (unlike airlock's `airlock.toml`).

- `agents`: kind (`claude-code`, `codex`, `shell`), driver (`docker`, `apple-container`), image, `egress` (host names; no
  port = 443), `services` (`anthropic`, `openai`, `chatgpt` for Codex's ChatGPT sign-in), `secrets`, `state_volume` (prefix; one volume per project),
  `cache_volume`, limits, `transparent` (default true), `network` (Apple: the internal network).
- `default_agents`: which agent `sluss claude`, `sluss codex` and `sluss run` start without `-agent`, e.g.
  `{"claude": "claude-vm", "codex": "codex-vm"}` (else the agent named like the command; `run`: `shell`).
- `git.read` / `git.write` (also in an agent and a project): repositories boxes may read and push to; see "Git".
- `projects.<folder>`: `with` (more folders), `git` (its repositories).
- `network.policy`: `deny-by-default` (ask), `allow-by-default`, `allow-always`, `deny-always`.
- `network.rules.<name>`: `allow`, `deny` (patterns: `host`, `*.host`, `*`, `IP`, `CIDR`, each with `:port` or
  `:*`; no port = every port), `inject` (secrets swapped in for the hosts this rule allows), `enabled`.
- `secrets.<ENV_NAME>`: `keychain` (account under service `sluss`: `sluss secret set <account>`) or `env`.
- `allow_packages`, `claude_code.deny_paths` / `protect_paths`, `approvals.dialogs` (`system` or `dashboard`),
  `dashboard.addr` (loopback).

## Looking into the traffic

Beyond host and address rules, sluss reads what a box sends where that matters:

- **TLS server name.** For every connection by name, sluss reads the box's ClientHello before passing anything on
  and refuses it if its server name (SNI) is not the host that was allowed: otherwise an allowed host behind a CDN
  (pypi.org on Fastly, say) would reach any site on the same CDN ("domain fronting"). Connections that are not TLS
  pass unchanged; Encrypted Client Hello is refused (its outer name is the provider's).
- **HTTP, where sluss ends TLS** (hosts with secrets to swap, git hosts with repository lists): the Host header is
  always the allowed host, compressed responses are refused, each request is in the audit log, and git requests are
  checked against the repository lists.
- **DNS** never leaves the box: names are answered inside with synthetic addresses and resolved on the host only
  after the connection is allowed.

## Code

Go, standard library only. `cmd/sluss` (the host), `cmd/sluss-tunnel` (inside the box: init, proxy, transparent
listener, DNS), `internal/{egress,tunnel,boxnet,sandbox,agents,services,intercept,gitrule,procs,secrets,server,mail,audit,config}`,
`gate` (the extension interface: checks can only add refusals). `go vet ./... && go test -race ./...`.

## Not tested yet

Unit tests cover the decisions, the tunnel, DNS, interception, swapping and the server end to end with fakes. Not yet
run against a real box:

- `sluss-tunnel init` in Docker (iptables nat REDIRECT, `SO_ORIGINAL_DST`, the capability drop): `scripts/test-box.sh`.
- Apple's `container`: whether its VM kernel has netfilter nat; whether uid 1000 can write the bind-mounted project
  and a new volume; `--ulimit nproc` instead of a pids limit; no no-new-privileges (the image has no setuid files).
- Claude Code with `ANTHROPIC_BASE_URL` and an OAuth token (`scripts/verify.sh` checks it on the host).
- Codex in an Apple `container` box (tested in Docker: ChatGPT sign-in, model calls, usage).
- Repository lists with real git and GitHub (unit-tested with real HTTPS through the proxy, not against github.com):
  `git clone`, `git push` with a swapped token, LFS, `gh`.
- `/inbox` in a real box (Docker on colima and Apple's `container`): whether a file sluss adds on the host shows in
  a running box at once.
- The process list and usage in a real box: whether Docker on colima gives each container its own cgroup at
  `/sys/fs/cgroup` (cgroup v2, private namespace), and what Apple's `container exec` costs every 3 seconds.

## Differences from airlock

No Lua middleware (header injection and the repository lists cover the uses airlock documents); policy on the host, never in the project; no
per-command network namespaces yet (grants last for the session); Linux runs boxes as containers, not VMs, so far.
Beyond airlock: git repository lists checked per request (read and push apart), the SNI check, single files given
for a while (`sluss give`), hooks for sessions outside a box, the hash-chained audit log, messages between agents,
free boxes that keep what they install, extensions.
