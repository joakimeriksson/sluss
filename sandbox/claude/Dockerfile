# The box Claude Code (and Codex) runs in, started by sluss. Built locally by scripts/build-sandbox.sh, with the same versions of
# Go, uv and Claude Code as on the host; never pulled from or pushed to a registry.
#
# At run time sluss adds what makes it a sandbox: a read-only root, capabilities dropped, limits, and exactly one
# folder of the host, the project, at /work; the agent's settings and history are in a per-project volume at
# /home/node, build caches in a shared one at /home/node/.cache.
#
# The main process is `/opt/sluss/sluss-tunnel init` (transparent mode): it starts as root with NET_ADMIN only,
# catches all TCP, answers DNS itself, clears all its capabilities, prints "sluss-tunnel init: network ready" and waits. Everything the
# agent runs is started with `exec --user 1000:1000 --workdir /work`, so there is no USER here.
ARG GO_VERSION=1.27.1
ARG UV_VERSION=0.11.21
FROM golang:${GO_VERSION}-bookworm AS go
FROM ghcr.io/astral-sh/uv:${UV_VERSION} AS uv

FROM node:22-bookworm
ARG CLAUDE_CODE_VERSION=2.1.332
# Empty: no Codex in the image.
ARG CODEX_VERSION=
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv python3-dev build-essential git ripgrep jq less \
    ca-certificates openssh-client netcat-openbsd iptables iproute2 libcap2-bin \
 && rm -rf /var/lib/apt/lists/* \
 && printf 'Host *\n  ProxyCommand nc -X connect -x 127.0.0.1:3128 %%h %%p\n' > /etc/ssh/ssh_config.d/sluss.conf
# ssh (and anything else that is not HTTPS) goes out like the rest: only to what the agent's list or the session's
# grants allow. Outside transparent mode, for another TCP program: nc -X connect -x 127.0.0.1:3128 <host> <port>.
COPY --from=go /usr/local/go /usr/local/go
COPY --from=uv /uv /uvx /usr/local/bin/
RUN npm install -g "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" \
 && if [ -n "$CODEX_VERSION" ]; then npm install -g "@openai/codex@${CODEX_VERSION}"; fi \
 && npm cache clean --force
# The project folder is the host's: owned by another user id inside the container.
RUN git config --system --add safe.directory /work
# No credentials are in here, so writing to GitHub fails, as it should (do that from outside). Read it over https.
RUN git config --system url."https://github.com/".insteadOf "git@github.com:" \
 && git config --system --add url."https://github.com/".insteadOf "ssh://git@github.com/"

COPY sluss-tunnel /opt/sluss/sluss-tunnel
# uid 1000 is node, with its home at /home/node, owned by it (a new Docker volume is filled from here, ownership
# included). The cache directory exists so the cache volume mounts on a node-owned directory.
RUN test "$(id -u node):$(id -g node)" = "1000:1000" \
 && test "$(getent passwd node | cut -d: -f6)" = /home/node \
 && chmod 0755 /opt/sluss/sluss-tunnel \
 && mkdir -p /work /home/node/.cache \
 && chown node:node /work \
 && chown -R node:node /home/node
# Nothing to climb with: no setuid/setgid programs and no file capabilities. Apple's container has no
# no-new-privileges, and the box's capability bounding set holds NET_ADMIN (for init).
RUN find / -xdev -type f \( -perm -4000 -o -perm -2000 \) -exec chmod ug-s {} + \
 && { getcap -r /usr /opt 2>/dev/null | awk '{print $1}' | xargs -r -n1 setcap -r; } \
 && test -z "$(find / -xdev -type f \( -perm -4000 -o -perm -2000 \))" \
 && test -z "$(getcap -r /usr /opt 2>/dev/null)"

# Proxy-aware tools also find sluss-tunnel's HTTPS proxy (the fallback when the box is not transparent); 127.0.0.1
# itself (ANTHROPIC_BASE_URL=http://127.0.0.1:3130) goes direct. The interception CA (SSL_CERT_FILE and friends) is
# set by sluss at exec, only when interception is on. No auto-update, telemetry or error reporting.
ENV HTTPS_PROXY=http://127.0.0.1:3128 https_proxy=http://127.0.0.1:3128 \
    HTTP_PROXY=http://127.0.0.1:3128 http_proxy=http://127.0.0.1:3128 \
    NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost \
    DISABLE_AUTOUPDATER=1 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_TELEMETRY=1 DISABLE_ERROR_REPORTING=1 \
    HOME=/home/node PATH=/usr/local/go/bin:/home/node/go/bin:/home/node/.local/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin \
    GOPATH=/home/node/go GOTOOLCHAIN=local GOFLAGS=-modcacherw UV_CACHE_DIR=/home/node/.cache/uv \
    npm_config_cache=/home/node/.npm PYTHONDONTWRITEBYTECODE=1

WORKDIR /work
LABEL sluss.tunnel="/opt/sluss/sluss-tunnel"
