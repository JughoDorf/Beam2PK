#!/opt/bin/sh
set -eu
umask 077
cd "$(dirname "$0")"
export PATH=/opt/bin:/opt/sbin:/bin:/sbin:/usr/bin:/usr/sbin
export HOME=/opt/root TMPDIR=/tmp GOMAXPROCS=1 GOMEMLIMIT=20MiB GOGC=100
export SSL_CERT_FILE=/opt/etc/ssl/certs/ca-certificates.crt
case "${1:-}" in
  "") mode=--router-local ;;
  --check) mode=--check-local ;;
  *) echo "Use start-local.sh [--check]" >&2; exit 2 ;;
esac
test -x ./beam2pk || { echo "Missing executable ./beam2pk" >&2; exit 1; }
test -x ./b2core || { echo "Place your matching Mihomo executable in ./b2core" >&2; exit 1; }
test -r "$SSL_CERT_FILE" || { echo "Install the Entware CA bundle first" >&2; exit 1; }
exec /opt/bin/nice -n 10 "$PWD/beam2pk" "$mode" --data-dir "$PWD/data" --listen 127.0.0.1:8088
