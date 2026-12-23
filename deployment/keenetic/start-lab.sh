#!/opt/bin/sh
set -eu
umask 077
cd /opt/etc/beam2pk/lab
export PATH=/opt/bin:/opt/sbin:/bin:/sbin:/usr/bin:/usr/sbin
export HOME=/opt/root TMPDIR=/tmp GOMAXPROCS=1 GOMEMLIMIT=20MiB GOGC=100
export SSL_CERT_FILE=/opt/etc/ssl/certs/ca-certificates.crt
if [ ! -e "$PWD/data/home-https.json" ] && [ -t 0 ]; then
 /opt/bin/sh ./setup-home.sh
fi
exec /opt/bin/nice -n 10 "$PWD/beam2pk" --router-lab --home-https --data-dir "$PWD/data" --listen 127.0.0.1:8088
