#!/bin/sh
# Builds sluss into ~/.local/bin and runs it as a launchd agent: started at login, restarted if it stops.
# Its configuration is ~/.sluss/sluss.json (copied from sluss.example.json the first time): on the host only, in a
# folder no agent can read or write (sluss denies its data folder to every Claude Code session it sees).
#
#   scripts/install-launchd.sh            build, install, (re)start
#   scripts/install-launchd.sh uninstall  stop and remove the agent (the binary and ~/.sluss stay)
set -eu

here=$(cd "$(dirname "$0")/.." && pwd)
label=local.sluss
plist="$HOME/Library/LaunchAgents/$label.plist"
bin="$HOME/.local/bin/sluss"
data="$HOME/.sluss"
svc="gui/$(id -u)/$label"

if [ "${1:-}" = uninstall ]; then
  launchctl bootout "$svc" 2>/dev/null || true
  rm -f "$plist"
  echo "sluss launchd agent removed ($bin and $data are still there)."
  exit 0
fi

mkdir -p "$HOME/.local/bin" "$HOME/Library/LaunchAgents" "$data"
chmod 700 "$data"
if [ ! -f "$data/sluss.json" ]; then
  cp "$here/sluss.example.json" "$data/sluss.json"
  chmod 600 "$data/sluss.json"
  echo "sluss: wrote $data/sluss.json from sluss.example.json; edit it there."
fi
(cd "$here" && go build -trimpath -o "$bin.new" ./cmd/sluss)
mv -f "$bin.new" "$bin"

cat > "$plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$label</string>
  <key>ProgramArguments</key>
  <array><string>$bin</string><string>serve</string><string>-config</string><string>$data/sluss.json</string></array>
  <key>WorkingDirectory</key><string>$data</string>
  <key>EnvironmentVariables</key>
  <dict><key>PATH</key><string>$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string></dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>StandardOutPath</key><string>$data/sluss.log</string>
  <key>StandardErrorPath</key><string>$data/sluss.log</string>
</dict>
</plist>
PLIST

# bootout returns before the old process is gone; bootstrapping then fails with "5: Input/output error". Wait for it.
launchctl bootout "$svc" 2>/dev/null || true
i=0
while launchctl print "$svc" >/dev/null 2>&1; do
  i=$((i + 1))
  [ "$i" -le 30 ] || { echo "the old sluss agent did not stop (launchctl print $svc)" >&2; exit 1; }
  sleep 0.5
done
launchctl bootstrap "gui/$(id -u)" "$plist"
i=0
while [ ! -S "$data/sluss.sock" ] && [ "$i" -lt 20 ]; do i=$((i + 1)); sleep 0.5; done
if [ -S "$data/sluss.sock" ]; then
  echo "sluss is running under launchd ($label); log: $data/sluss.log"
else
  echo "sluss did not come up; see $data/sluss.log" >&2
  tail -20 "$data/sluss.log" >&2 || true
  exit 1
fi
