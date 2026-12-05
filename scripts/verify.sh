#!/bin/bash
# verify.sh: tests the assumptions in docs/ARCHITECTURE.md ("To verify before relying on it") and writes a report.
# It prints no secrets: the proxy logs only which kind of credential was sent, never its value.
#
#   1. Claude Code follows ANTHROPIC_BASE_URL while logged in with a subscription (OAuth).
#   2. Claude Code works with a surrogate token that the host swaps for the real one (credentials outside the box).
#   3. Codex follows OPENAI_BASE_URL / chatgpt_base_url.
#   4. Apple's container: no-network options, what an internal network reaches (internet, this Mac's services,
#      another box), netfilter for transparent TCP, read-only + no capabilities, start time, exec pipe throughput.
#
# Run from a normal terminal (not inside a sandbox):  bash ~/work/sluss/scripts/verify.sh
# Step 2 reads Claude Code's login from the Keychain: macOS may ask you to allow "security" once.

set -u
here="$(cd "$(dirname "$0")" && pwd)"
report="$here/../verify-report.txt"
work="$(mktemp -d)"
trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$work"' EXIT
: > "$report"

say() { printf '%s\n' "$*" | tee -a "$report"; }
section() { say ""; say "=== $* ==="; }
run_to() { perl -e 'alarm shift; exec @ARGV' "$@"; } # run_to <seconds> cmd...

start_proxy() { # start_proxy <port> <upstream> [--swap]; log in $work/proxy-<port>.log; pid in $proxy_pid
	python3 -I "$here/logproxy.py" "$@" 2>"$work/proxy-$1.log" &
	proxy_pid=$!
	sleep 1
}
stop_proxy() { kill "$proxy_pid" 2>/dev/null; wait "$proxy_pid" 2>/dev/null; }
proxy_log() { if [ -s "$work/proxy-$1.log" ]; then tee -a "$report" < "$work/proxy-$1.log"; else say "(the proxy saw no requests)"; fi; }

say "sluss verify $(date '+%Y-%m-%d %H:%M')  macOS $(sw_vers -productVersion) $(uname -m)"
say "claude: $(claude --version 2>&1 | head -1)   codex: $(codex --version 2>&1 | head -1)"

# ---------------------------------------------------------------------------------------------------------------
section "1. Claude Code with ANTHROPIC_BASE_URL (its own login)"
start_proxy 18787 api.anthropic.com
out=$(cd "$work" && ANTHROPIC_BASE_URL=http://127.0.0.1:18787 run_to 120 claude -p "Answer with the single word: ok" 2>&1 | tail -3)
say "claude said: $out"
say "proxy:"; proxy_log 18787
stop_proxy

# ---------------------------------------------------------------------------------------------------------------
section "2. Claude Code with a surrogate token, swapped on the host"
real=$(security find-generic-password -s "Claude Code-credentials" -w 2>/dev/null |
	python3 -I -c 'import json,sys; print(json.load(sys.stdin)["claudeAiOauth"]["accessToken"])' 2>/dev/null)
if [ -z "$real" ]; then
	say "SKIPPED: no Claude Code login found in the Keychain (service 'Claude Code-credentials')"
else
	SLUSS_REAL_TOKEN="$real" python3 -I "$here/logproxy.py" 18789 api.anthropic.com --swap 2>"$work/proxy-18789.log" &
	proxy_pid=$!
	sleep 1
	unset real
	cfg="$work/claude-config"; mkdir -p "$cfg"
	out=$(cd "$work" && env -u ANTHROPIC_API_KEY CLAUDE_CONFIG_DIR="$cfg" CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-sluss-surrogate \
		ANTHROPIC_BASE_URL=http://127.0.0.1:18789 run_to 120 claude -p "Answer with the single word: ok" 2>&1 | tail -3)
	say "claude said: $out"
	say "proxy (credential should be bearer:surrogate and swapped true):"; proxy_log 18789
	stop_proxy
fi

# ---------------------------------------------------------------------------------------------------------------
section "3. Codex with OPENAI_BASE_URL and chatgpt_base_url"
start_proxy 18788 api.openai.com
out=$(cd "$work" && OPENAI_BASE_URL=http://127.0.0.1:18788/v1 run_to 120 codex exec --skip-git-repo-check "Answer with the single word: ok" 2>&1 | tail -3)
say "codex (OPENAI_BASE_URL) said: $out"
out=$(cd "$work" && run_to 120 codex exec --skip-git-repo-check -c 'chatgpt_base_url="http://127.0.0.1:18788/backend-api/"' "Answer with the single word: ok" 2>&1 | tail -3)
say "codex (chatgpt_base_url) said: $out"
say "proxy:"; proxy_log 18788
stop_proxy

# ---------------------------------------------------------------------------------------------------------------
section "4. Apple container"
if ! command -v container >/dev/null; then
	say "SKIPPED: Apple's container is not installed."
	say "Install the signed package from https://github.com/apple/container/releases (latest), then run once:"
	say "  container system start"
	say "and run this script again."
	exit 0
fi
say "$(container --version 2>&1 | head -1)"
if ! container system status >/dev/null 2>&1; then
	say "the container system is not running: run 'container system start' once, then this script again"; exit 0
fi
img=docker.io/library/alpine:3.20
container image pull "$img" >/dev/null 2>&1 || say "could not pull $img"

say "-- 4a. a network of none?"
say "$(run_to 60 container run --rm --network none "$img" sh -c 'ip -o addr; ip route' 2>&1 | head -8)"

say "-- 4b. read-only root, no capabilities, uid 1000"
say "$(run_to 60 container run --rm --read-only --cap-drop ALL --user 1000:1000 "$img" sh -c 'id; touch /x 2>&1 | head -1; grep -E "^Cap(Eff|Prm|Bnd)" /proc/self/status' 2>&1)"

say "-- 4c. start time (alpine, true)"
s=$(perl -MTime::HiRes=time -e 'print time'); container run --rm "$img" true >/dev/null 2>&1; e=$(perl -MTime::HiRes=time -e 'print time')
say "$(perl -e "printf '%.2f s', $e - $s")"

say "-- 4d. internal (host-only) network: what can a box reach?"
python3 -I -m http.server 18799 --bind 0.0.0.0 >/dev/null 2>&1 &
hostsrv=$!
net=sluss-verify
container network delete "$net" >/dev/null 2>&1
if container network create --internal "$net" >/dev/null 2>"$work/net.err"; then
	container run -d --rm --name sluss-peer --network "$net" "$img" sh -c 'nc -lk -p 9000 -e cat' >/dev/null 2>&1
	sleep 2
	peer=$(container exec sluss-peer hostname -i 2>/dev/null | awk '{print $1}')
	say "$(run_to 90 container run --rm --network "$net" "$img" sh -c '
		echo "addresses:"; ip -o -4 addr | awk "{print \"  \" \$2, \$4}"
		gw=$(ip route | awk "/default/ {print \$3}"); echo "default route via: ${gw:-none}"
		echo "resolv.conf: $(grep nameserver /etc/resolv.conf | tr "\n" " ")"
		probe() { if nc -w 3 "$1" "$2" </dev/null >/dev/null 2>&1; then echo "  REACHABLE   $3 ($1:$2)"; else echo "  blocked     $3 ($1:$2)"; fi; }
		probe 1.1.1.1 80 "internet by IP"
		probe 1.1.1.1 443 "internet by IP"
		if nslookup example.com >/dev/null 2>&1; then echo "  REACHABLE   DNS (example.com resolves)"; else echo "  blocked     DNS"; fi
		[ -n "$gw" ] && probe "$gw" 18799 "this Mac: a test server on all interfaces"
		[ -n "$gw" ] && probe "$gw" 5000 "this Mac: AirPlay 5000"
		[ -n "$gw" ] && probe "$gw" 7000 "this Mac: AirPlay 7000"
		[ -n "$gw" ] && probe "$gw" 22 "this Mac: ssh"
		[ -n "$gw" ] && probe "$gw" 11434 "this Mac: Ollama"
		[ -n "'"$peer"'" ] && probe "'"$peer"'" 9000 "another box on the same network"
		true
	' 2>&1)"
	say "-- 4e. same, with --no-dns"
	say "$(run_to 60 container run --rm --no-dns --network "$net" "$img" sh -c 'cat /etc/resolv.conf 2>&1 | head -3; nslookup example.com >/dev/null 2>&1 && echo "DNS works" || echo "no DNS"' 2>&1)"
	container stop sluss-peer >/dev/null 2>&1
	container network delete "$net" >/dev/null 2>&1
else
	say "could not create an internal network: $(head -2 "$work/net.err")"
fi
kill "$hostsrv" 2>/dev/null

say "-- 4f. netfilter for transparent TCP (default network, NET_ADMIN, iptables from apk)"
say "$(run_to 180 container run --rm --cap-add NET_ADMIN "$img" sh -c '
	ls /proc/net | grep -E "ip_tables|nf_conntrack|nf_tables" | tr "\n" " "; echo
	(zcat /proc/config.gz 2>/dev/null | grep -E "^CONFIG_(NETFILTER|NF_TABLES|IP_NF_NAT|NETFILTER_XT_TARGET_REDIRECT|NFT_REDIR|DUMMY|TUN)=") || echo "no /proc/config.gz"
	apk add -q iptables >/dev/null 2>&1 || { echo "apk add iptables failed"; exit 0; }
	for t in iptables iptables-legacy; do
		if $t -t nat -A OUTPUT -p tcp --dport 80 -j REDIRECT --to-ports 3129 2>/tmp/e; then echo "$t REDIRECT: OK"; else echo "$t REDIRECT: FAILED $(head -1 /tmp/e)"; fi
	done
' 2>&1)"

say "-- 4g. exec pipe throughput (200 MB through container exec -i)"
container run -d --rm --name sluss-pipe "$img" sleep 300 >/dev/null 2>&1; sleep 2
s=$(perl -MTime::HiRes=time -e 'print time')
dd if=/dev/zero bs=1048576 count=200 2>/dev/null | container exec -i sluss-pipe sh -c 'cat > /dev/null'
e=$(perl -MTime::HiRes=time -e 'print time')
say "$(perl -e "printf '%.1f MB/s', 200 / ($e - $s)")"
container stop sluss-pipe >/dev/null 2>&1

say ""
say "Done. Report: $report"
