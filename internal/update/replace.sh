#!/opt/bin/sh
# Embedded by Go. Never executed from the download, never called as root on PC.
set -eu
umask 077
base=/opt/etc/beam2pk/lab
svc=/opt/etc/init.d/S99beam2pk
cd "$base"
read_home_port(){
 home_port=8088
 port_file=$base/data/home-port
 [ ! -L "$port_file" ] || return 1
 [ -e "$port_file" ] || return 0
 [ -f "$port_file" ] || return 1
 home_port=$(head -c 6 "$port_file") || return 1
 case "$home_port" in ''|0*|*[!0-9]*) return 1 ;; esac
 [ "$home_port" -ge 1024 ] && [ "$home_port" -le 65535 ] || return 1
 # Command substitution strips trailing LFs. Compare the exact bytes as well.
 printf '%s' "$home_port" | cmp -s - "$port_file" ||
  printf '%s\n' "$home_port" | cmp -s - "$port_file"
}
if [ "$1" = backup ]; then
 read_home_port || exit 1
 "$svc" status >/dev/null
 [ -x ./beam2pk ] && [ -f ./data/home-https.json ] || exit 1
 for tool in curl sha256sum ip netstat cmp; do command -v "$tool" >/dev/null; done
 backup=/opt/root/backup-beam2pk-$(date +%Y%m%d-%H%M)
 mkdir -m 700 "$backup"
 dest=$backup/etc/beam2pk/lab
 mkdir -p "$dest" "$backup/etc/ndm"
 for item in data start-lab.sh setup-home.sh rules update.conf beam2pk; do
  if [ -e "$item" ]; then cp -a "$item" "$dest/"; fi
 done
 for item in init.d mihomo xkeen wireguard ndm/netfilter.d beam2pk/emergency-off.sh; do
  if [ -e "/opt/etc/$item" ]; then cp -a "/opt/etc/$item" "$backup/etc/$item"; fi
 done
 cmp -s beam2pk "$dest/beam2pk"
 cmp -s data/home-https.json "$dest/data/home-https.json"
 if [ -e data/subs.json ]; then cmp -s data/subs.json "$dest/data/subs.json"; fi
 printf '%s\n' "$backup"
 exit 0
fi
[ "$1" = apply ] || exit 1
stage=$2
dest=$3/etc/beam2pk/lab
digest=$4
sleep 2
recover() {
 trap - EXIT
 rm -f "$stage"
 if ! cmp -s beam2pk "$dest/beam2pk"; then
  "$svc" stop || exit 1
  cp -p "$dest/beam2pk" "$stage" && mv -f "$stage" beam2pk || exit 1
 fi
 "$svc" restart
}
trap recover EXIT
read_home_port || exit 1
cmp -s "$dest/beam2pk" beam2pk
printf '%s  %s\n' "$digest" "$stage" | sha256sum -c - >/dev/null
ip=$(ip -4 -o addr show dev br0 | awk 'NR==1 { split($4,a,"/"); print a[1] }')
[ -n "$ip" ]
"$svc" stop
mv -f "$stage" beam2pk
"$svc" start
for attempt in 1 2 3 4 5 6 7 8; do
 sleep 1
 if "$svc" status >/dev/null &&
    curl -q --noproxy '*' -fsS -m 2 -o /dev/null http://127.0.0.1:8088/api/state &&
    netstat -lnt | awk -v addr="$ip:$home_port" '$4==addr && $6=="LISTEN" {ok=1} END{exit !ok}'; then
  trap - EXIT
  exit 0
 fi
done
exit 1
