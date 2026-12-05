#!/bin/sh
# Installs sluss on this Mac, or updates it: checks what it needs, builds sluss and runs it under launchd, and builds
# the box image for every box runtime that is here (Docker through colima or Docker Desktop, Apple's container).
# Safe to run again: it keeps ~/.sluss/sluss.json, the audit log, your sign-ins and the agents' volumes.
#
#   sh install.sh                      install or update, for every runtime found
#   sh install.sh -runtime docker      only Docker (or: -runtime container)
#   sh install.sh -test                then start a real box and check it from the inside
#   sh install.sh uninstall            stop sluss and remove it from launchd (keeps ~/.sluss, the image, the volumes)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
cd "$here"

say()  { printf '\n== %s\n' "$*"; }
ok()   { printf '   ok    %s\n' "$*"; }
note() { printf '   note  %s\n' "$*"; }
die()  { printf '\nsluss install: %s\n' "$*" >&2; exit 1; }

want=all
test_box=no
while [ $# -gt 0 ]; do
  case "$1" in
    uninstall) exec sh "$here/scripts/install-launchd.sh" uninstall ;;
    -runtime|--runtime) [ $# -ge 2 ] || die "-runtime needs docker or container"; want=$2; shift 2 ;;
    -test|--test) test_box=yes; shift ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) die "unknown argument $1 (see: sh install.sh -h)" ;;
  esac
done
case "$want" in all|docker|container) ;; *) die "-runtime is docker or container, not $want" ;; esac

say "What sluss needs"
[ "$(uname -s)" = Darwin ] || die "sluss runs on macOS"
ok "macOS $(sw_vers -productVersion), $(uname -m)"

command -v go >/dev/null 2>&1 || die "Go is not installed: brew install go (sluss needs Go 1.24 or newer to build)"
gov=$(go env GOVERSION | sed 's/^go//')
major=${gov%%.*}; rest=${gov#*.}; minor=${rest%%.*}; minor=${minor%%[!0-9]*}
if [ "$major" -lt 1 ] || { [ "$major" -eq 1 ] && [ "${minor:-0}" -lt 24 ]; }; then
  die "Go $gov is too old: sluss needs 1.24 or newer (brew upgrade go)"
fi
ok "Go $gov"

if [ -n "${CLAUDE_CODE_VERSION:-}" ]; then
  ok "Claude Code $CLAUDE_CODE_VERSION for the box (CLAUDE_CODE_VERSION)"
elif command -v claude >/dev/null 2>&1; then
  ok "Claude Code $(claude --version 2>/dev/null | awk '{print $1}') (the box gets the same version)"
else
  die "Claude Code is not on PATH, so the box image does not know which version to install: install it, or set CLAUDE_CODE_VERSION"
fi
if command -v codex >/dev/null 2>&1 || [ -n "${CODEX_VERSION:-}" ]; then
  ok "Codex ${CODEX_VERSION:-$(codex --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)} (the box gets the same version)"
else
  note "Codex is not on PATH: the box image will have no Codex (install it and run this again to add it)"
fi

# Box runtimes: build for each one that is here and running.
runtimes=""
if [ "$want" != container ]; then
  if command -v docker >/dev/null 2>&1; then
    if ! docker info >/dev/null 2>&1 && command -v colima >/dev/null 2>&1; then
      note "Docker is not answering: starting colima"
      colima start || true
    fi
    if docker info >/dev/null 2>&1; then
      runtimes="$runtimes docker"
      ok "Docker ($(docker info --format '{{.OperatingSystem}}' 2>/dev/null))"
    else
      [ "$want" = docker ] && die "Docker does not answer (start colima or Docker Desktop, then run this again)"
      note "Docker is installed but does not answer: skipped"
    fi
  elif [ "$want" = docker ]; then
    die "Docker is not installed: brew install colima docker && colima start"
  fi
fi
if [ "$want" != docker ]; then
  if command -v container >/dev/null 2>&1; then
    container system status >/dev/null 2>&1 || container system start || true
    if container system status >/dev/null 2>&1; then
      # The boxes' network: internal, so it has no way out but sluss.
      if ! container network inspect sluss-internal >/dev/null 2>&1; then
        container network create --internal sluss-internal >/dev/null ||
          note "could not create the internal network sluss-internal: claude-vm and codex-vm will not start"
      fi
      runtimes="$runtimes container"
      ok "Apple container ($(container --version 2>/dev/null | head -1)), network sluss-internal"
    else
      [ "$want" = container ] && die "Apple's container does not answer (container system start)"
      note "Apple's container is installed but does not answer: skipped"
    fi
  elif [ "$want" = container ]; then
    die "Apple's container is not installed: get the signed .pkg from https://github.com/apple/container/releases"
  else
    note "Apple's container is not installed (one VM per box, safer than Docker): https://github.com/apple/container/releases"
  fi
fi
[ -n "$runtimes" ] || die "no box runtime is running: install colima (brew install colima docker) or Apple's container"

say "sluss (host program, under launchd)"
sh "$here/scripts/install-launchd.sh"

for rt in $runtimes; do
  say "Box image for $rt (takes a few minutes the first time)"
  bash "$here/scripts/build-sandbox.sh" -runtime "$rt"
done

say "Checks"
case ":$PATH:" in
  *":$HOME/.local/bin:"*) ok "~/.local/bin is on PATH" ;;
  *) note "~/.local/bin is not on PATH: add  export PATH=\"\$HOME/.local/bin:\$PATH\"  to ~/.zshrc" ;;
esac
# Only whether a sign-in exists; nothing is read from it.
if security find-generic-password -s sluss -a anthropic >/dev/null 2>&1; then
  ok "Claude: a long-lived token in the keychain (sluss secret set anthropic)"
elif security find-generic-password -s "Claude Code-credentials" >/dev/null 2>&1; then
  ok "Claude: your Claude Code login (it expires in hours; claude setup-token + sluss secret set anthropic lasts)"
else
  note "Claude: no sign-in found: run claude once and log in, or claude setup-token then sluss secret set anthropic"
fi
if [ -f "${CODEX_HOME:-$HOME/.codex}/auth.json" ]; then
  ok "Codex: signed in on this computer"
else
  note "Codex: not signed in: codex login"
fi
cfg="$HOME/.sluss/sluss.json"
case " $runtimes " in
  *" container "*)
    grep -q '"codex-vm"' "$cfg" 2>/dev/null ||
      note "your $cfg has no codex-vm agent (newer than it): copy it from sluss.example.json if you want Codex in a VM"
    grep -q '"default_agents"' "$cfg" 2>/dev/null ||
      note "plain sluss claude / sluss codex still start Docker boxes: add \"default_agents\": {\"claude\": \"claude-vm\", \"codex\": \"codex-vm\"} to $cfg for VMs" ;;
esac

if [ "$test_box" = yes ]; then
  for rt in $runtimes; do
    case "$rt" in docker) agent=claude ;; container) agent=claude-vm ;; esac
    say "A real box ($agent): checked from the inside"
    sh "$here/scripts/test-box.sh" "$agent" || note "the box check for $agent failed: see above"
    free=${agent%-vm}; free=${free}$( [ "$rt" = container ] && echo -vm )-free
    if grep -q "\"$free\"" "$cfg" 2>/dev/null; then
      say "A free box ($free): root, but no network administration"
      sh "$here/scripts/test-free.sh" "$free" || note "the free box check for $free failed: see above"
    fi
  done
fi

say "Done"
echo "   cd ~/work/some-project && sluss claude      Claude Code in a box"
echo "   cd ~/work/some-project && sluss codex       Codex in a box"
case " $runtimes " in *" container "*) echo "   sluss claude -agent claude-vm               the same, in a VM of its own" ;; esac
echo "   sluss dashboard                             what every box did and is doing"
[ "$test_box" = yes ] || echo "   sh install.sh -test                         check a real box from the inside"
