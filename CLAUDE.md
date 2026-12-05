# sluss

A sandbox for AI coding agents on a Mac, in the style of airlock, plus a control plane for every agent session.
The design and the milestones are in docs/ARCHITECTURE.md: read it first, and work milestone by milestone (M0 → M7).
Section 6 is the bar: everything airlock does for security, sluss does too, unless that table says why not.

## Origin

The core was taken from an earlier, private gate. Only its generic core belongs here: no organisation-specific
code, names, hosts, paths or data-classification schemes. Anything of that kind is an extension, added outside
this repository through package `gate`. Local notes on the upstream, if any, go in CLAUDE.local.md (not committed).

- Module `github.com/joakimeriksson/sluss`, binaries `cmd/sluss` and `cmd/sluss-tunnel`. sluss names everywhere
  (socket `~/.sluss/sluss.sock`, launchd label `org.sluss`, MCP server name `sluss-mail`, reserved names
  `*.sluss.internal`).

## Rules

- Go, standard library only. Shell out to `container` and `docker`; no Virtualization.framework bindings.
- Fail closed: the zero value of anything security-relevant means "no". An error or a panic in a check is a refusal.
- Policy, credentials and logs live on the host, never in the project folder or anywhere a box can write.
- Every decision goes in the hash-chained audit log; never content (no message text, no tokens, no request bodies).
- Each milestone ends with `gofmt -l .` empty, `go vet ./...` and `go test -race ./...` green, and the README updated.
- Tests that need a real box (apple-container, docker) are behind a build tag or an env var and skip otherwise; the
  person runs them (Claude Code's own sandbox cannot run `container` or reach the Docker socket).
- Never give a box the Docker socket, the home folder, SSH keys, git credentials or the Keychain.
- Never print, log or commit a token. Test tokens are made up in the test.
- Don't commit or push unless asked.

## Open questions (answered by scripts/verify.sh, run by the person)

The report lands in verify-report.txt. Until it exists, M2's network design and M3's iptables path are assumptions:
build M0, M1 and the host side of M3/M4 (rules, DNS mapping, TLS interception, secret swapping) first.
