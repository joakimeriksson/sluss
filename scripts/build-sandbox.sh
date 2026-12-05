#!/usr/bin/env bash
# Build the sandbox image sluss/claude:<claude-version>: sluss-tunnel for the runtime's architecture, plus Go, uv,
# Node, build tools and Claude Code at the same versions as on this computer.
#   scripts/build-sandbox.sh                       -> docker build
#   scripts/build-sandbox.sh -runtime container    -> container build (Apple's container, macOS 26+)
# CLAUDE_CODE_VERSION overrides the Claude Code version (needed when claude is not on PATH); CODEX_VERSION the Codex
# version (default: the codex on PATH; without one, Codex is left out of the image).
set -euo pipefail
cd "$(dirname "$0")/.."
usage() { echo "usage: $0 [-runtime docker|container]" >&2; exit 2; }
runtime=docker
while [ $# -gt 0 ]; do
  case "$1" in
    -runtime|--runtime) [ $# -ge 2 ] || usage; runtime="$2"; shift 2 ;;
    *) usage ;;
  esac
done
version="${CLAUDE_CODE_VERSION:-$(claude --version 2>/dev/null | awk '{print $1}')}"
[ -n "$version" ] || { echo "set CLAUDE_CODE_VERSION (claude is not on PATH)" >&2; exit 1; }
go_version="$(go env GOVERSION | sed 's/^go//')"
uv_version="${UV_VERSION:-$(uv --version 2>/dev/null | awk '{print $2}' || true)}"
codex_version="${CODEX_VERSION:-$(codex --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)}"
[ -n "$codex_version" ] || echo "note: codex is not on PATH and CODEX_VERSION is not set: the image will have no Codex" >&2
args=(--build-arg CLAUDE_CODE_VERSION="$version" --build-arg CODEX_VERSION="$codex_version" --build-arg GO_VERSION="$go_version")
# without uv on this computer, the Dockerfile's default uv version is used
[ -z "$uv_version" ] || args+=(--build-arg UV_VERSION="$uv_version")
case "$runtime" in
  docker) arch="$(docker info --format '{{.Architecture}}')" ;;
  container) arch="$(uname -m)" ;; # Apple's container runs Linux VMs of the Mac's own architecture
  *) echo "unknown runtime $runtime (docker or container)" >&2; exit 2 ;;
esac
case "$arch" in
  aarch64|arm64) goarch=arm64 ;;
  x86_64|amd64) goarch=amd64 ;;
  *) echo "unknown architecture $arch" >&2; exit 1 ;;
esac
tag="sluss/claude:$version"
ctx="$(mktemp -d)"
trap 'rm -rf "$ctx"' EXIT
CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" go build -trimpath -ldflags="-s -w" -o "$ctx/sluss-tunnel" ./cmd/sluss-tunnel
cp sandbox/claude/Dockerfile "$ctx/"
case "$runtime" in
  docker) docker build "${args[@]}" -t "$tag" -t sluss/claude:latest "$ctx" ;;
  container) container build "${args[@]}" --platform "linux/$goarch" -t "$tag" -t sluss/claude:latest "$ctx" ;;
esac
echo "built $tag and sluss/claude:latest ($runtime, linux/$goarch)"
