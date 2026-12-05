#!/bin/sh
# Starts a real box for this folder (agent "claude" in ~/.sluss/sluss.json, or the one given) and checks it from
# the inside with scripts/probe.py, then runs Claude Code once in it. sluss must be running (install-launchd.sh) and
# the image built (build-sandbox.sh). A dialog may ask about a host on the way: answer Deny, that is part of the test.
#
#   scripts/test-box.sh [agent]
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
agent=${1:-claude}
cd "$here"
echo "== sluss box check (agent $agent)"
sluss run -agent "$agent" -C "$here" -- python3 /work/scripts/probe.py
echo
echo "== Claude Code in the box (its login stays on this computer)"
sluss run -agent "$agent" -C "$here" -- claude -p "Answer with the single word: ok"
