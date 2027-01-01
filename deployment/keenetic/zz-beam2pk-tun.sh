#!/bin/sh
# Always forward NDM notifications. The optional helper is for an older
# running panel only. New versions repair under their own session lock.
base=/opt/etc/beam2pk/lab
[ -d /sys/class/net/b2pktun0 ] && [ -x "$base/beam2pk" ] || exit 0
export GOMAXPROCS=1 GOMEMLIMIT=20MiB GOGC=100
export PATH=/opt/bin:/opt/sbin:/bin:/sbin:/usr/bin:/usr/sbin
for sock in /tmp/beam2pk-watch-*/control; do
 [ -S "$sock" ] || continue
 if [ -f "${sock%/*}/sync-repair" ]; then
  # Acknowledge only after the current session verified its own rules.
  # A timeout never restarts the core or triggers a second writer.
  "$base/beam2pk" --firewall-sync --watch-socket="$sock" >/dev/null 2>&1 ||
   /opt/bin/logger -t beam2pk-ndm 'TUN check not confirmed' 2>/dev/null || :
  continue
 fi
 if [ -x "$base/beam2pk-repair" ] && [ ! -f "${sock%/*}/native-repair" ]; then
  /opt/bin/nice -n 10 "$base/beam2pk-repair" --event "$sock" >/dev/null 2>&1 || :
 fi
 /opt/bin/nice -n 10 "$base/beam2pk" --firewall-event --watch-socket="$sock" >/dev/null 2>&1 || :
done
exit 0
