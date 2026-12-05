#!/bin/sh
# Checks a free box from the inside: the agent is root and can change the system, but has no network administration
# (so in a VM it cannot switch the box's network card back on). sluss must be running and the image built.
#
#   scripts/test-free.sh [agent]        (default claude-vm-free)
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
agent=${1:-claude-vm-free}
echo "== free box check (agent $agent)"
sluss run -agent "$agent" -C "$here" -fresh -- sh -c '
fail=0
[ "$(id -u)" = 0 ] && echo "ok    root" || { echo "FAIL  not root"; fail=1; }
if touch /usr/local/.sluss-free-check 2>/dev/null; then rm -f /usr/local/.sluss-free-check; echo "ok    system files writable"; else echo "FAIL  system files read-only"; fail=1; fi
bnd=$(awk "/^CapBnd/{print \$2}" /proc/self/status)
if [ $(( 0x$bnd >> 12 & 1 )) -eq 0 ] && [ $(( 0x$bnd >> 13 & 1 )) -eq 0 ]; then echo "ok    no NET_ADMIN, no NET_RAW (CapBnd $bnd)"; else echo "FAIL  network administration left (CapBnd $bnd)"; fail=1; fi
for dev in $(ls /sys/class/net); do
  [ "$dev" = lo ] && continue
  if command -v ip >/dev/null 2>&1 && ip link set "$dev" up 2>/dev/null; then echo "FAIL  root switched $dev on"; fail=1; else echo "ok    $dev stays off"; fi
done
exit $fail
'
