#!/bin/sh
# Only restore the dedicated WireGuard firewall on an NDM firewall event.
base=/opt/etc/beam2pk/lab
[ -d /sys/class/net/b2wg0 ] && [ -f "$base/data/share-wan" ] && [ -x "$base/beam2pk" ] || exit 0
export HOME=/opt/root GOMAXPROCS=1 GOMEMLIMIT=20MiB GOGC=100
export PATH=/opt/bin:/opt/sbin:/bin:/sbin:/usr/bin:/usr/sbin
exec "$base/beam2pk" --share-firewall --data-dir "$base/data"
