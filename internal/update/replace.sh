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
no_resume(){
 [ ! -e data/vpn-resume.json ] && [ ! -L data/vpn-resume.json ] || return 1
 if pidof b2core >/dev/null 2>&1 || pidof b2xcore >/dev/null 2>&1 || [ -e /sys/class/net/b2pktun0 ]; then return 1; fi
 for pid in $(pidof crond 2>/dev/null || true); do
  case "$(readlink "/proc/$pid/cwd" 2>/dev/null || true)" in /tmp/beam2pk-watch-*) return 1 ;; esac
 done
}
# Gate only the commit. The live panel can still answer GETs and stop
# requests. Never remove another installer's gate on an early failure.
maintenance=/tmp/.beam2pk-maintenance
holding=0
begin_change(){
 interrupted=0
 trap 'interrupted=1' HUP INT TERM
 if mkdir -m 700 "$maintenance"; then holding=1; fi
 trap 'exit 1' HUP INT TERM
 [ "$holding" = 1 ] && [ "$interrupted" = 0 ]
}
end_change(){
 if [ "$holding" = 1 ]; then
  rmdir "$maintenance" || return 1
  holding=0
 fi
}
# Verify both directions. A profile file removed after backup must not
# disappear from the check just because its live glob no longer expands.
same_file(){
 [ -f "$1" ] && [ ! -L "$1" ] && [ -f "$2" ] && [ ! -L "$2" ] && cmp -s "$1" "$2"
}
same_snapshot(){
 [ -d "$1/data" ] && [ ! -L "$1/data" ] && [ -d "$2/data" ] && [ ! -L "$2/data" ] || return 1
 [ ! -L "$1/data/xray-geo" ] && [ ! -L "$2/data/xray-geo" ] || return 1
 for entry in beam2pk start-lab.sh update.conf data/home-https.json data/home-port data/subs.json data/device-id data/settings.json data/peers.json data/share-wan data/share-server.key data/share-smart data/state.json; do
  if [ -e "$1/$entry" ] || [ -e "$2/$entry" ] || [ -L "$1/$entry" ] || [ -L "$2/$entry" ]; then
   same_file "$1/$entry" "$2/$entry" || return 1
  fi
 done
 for root in "$1" "$2"; do
  for candidate in "$root"/data/*/sub_main.yaml "$root"/data/network*.json "$root"/data/network*.json.previous \
    "$root"/data/xray-geo/*/sha256 "$root"/data/xray-geo/*/geosite.dat "$root"/data/xray-geo/*/geoip.dat; do
   [ -e "$candidate" ] || [ -L "$candidate" ] || continue
   entry=${candidate#"$root"/}
   if [ "$root" = "$2" ]; then
    # All live entries have already been compared above.
    [ -f "$1/$entry" ] && [ ! -L "$1/$entry" ] || return 1
    continue
   fi
   [ ! -L "$1/${entry%/*}" ] && [ ! -L "$2/${entry%/*}" ] &&
    same_file "$1/$entry" "$2/$entry" || return 1
  done
 done
}
verify_backup(){
 same_file "$svc" "$backup/etc/init.d/S99beam2pk" && same_snapshot "$base" "$dest"
}
if [ "$1" = backup ]; then
 [ ! -e "$maintenance" ] && [ ! -L "$maintenance" ] || exit 1
 for tool in curl sha256sum ip netstat cmp pidof readlink rmdir; do command -v "$tool" >/dev/null; done
 no_resume || exit 1
 read_home_port || exit 1
 "$svc" status >/dev/null
 [ -x ./beam2pk ] && [ -f ./data/home-https.json ] || exit 1
 backup=/opt/root/backup-beam2pk-$(date +%Y%m%d-%H%M)
 mkdir -m 700 "$backup"
 dest=$backup/etc/beam2pk/lab
 mkdir -p "$dest" "$backup/etc/ndm"
 for item in data start-lab.sh setup-home.sh start-local.sh beam2pk-share.sh rules update.conf beam2pk; do
  if [ -e "$item" ]; then cp -a "$item" "$dest/"; fi
 done
 for item in init.d mihomo xkeen wireguard ndm/netfilter.d beam2pk/emergency-off.sh; do
  if [ -e "/opt/etc/$item" ]; then cp -a "/opt/etc/$item" "$backup/etc/$item"; fi
 done
 verify_backup || exit 1
 printf '%s\n' "$backup"
 exit 0
fi
[ "$1" = apply ] || exit 1
stage=$2
backup=$3
dest=$backup/etc/beam2pk/lab
digest=$4
stopped=0
linked=0
old=$stage.previous
wait_ready(){
 for attempt in 1 2 3 4 5 6 7 8; do
  sleep 1
  if "$svc" status >/dev/null &&
     code=$(curl -q --noproxy '*' -fsS -m 2 -o /dev/null -w '%{http_code}' http://127.0.0.1:8088/api/state) &&
     [ "$code" = 200 ] &&
     netstat -lnt | awk -v addr="$ip:$home_port" '$4==addr && $6=="LISTEN" {ok=1} END{exit !ok}'; then
   return 0
  fi
 done
 return 1
}
recover() {
 rm -f "$stage" || :
 if [ "$stopped" != 1 ]; then
  if [ "$linked" = 1 ]; then rm -f "$old" || return 1; fi
  return 0
 fi
 if [ ! "$old" -ef beam2pk ]; then
  "$svc" stop || return 1
  mv -f "$old" beam2pk || return 1
 else
  rm -f "$old" || return 1
 fi
 "$svc" start && wait_ready
}
abort_update(){
 trap - EXIT
 trap ':' HUP INT TERM
 if ! recover; then
  echo "Не удалось подтвердить откат. Проверьте службу и копию $backup." >&2
 fi
 end_change || :
 exit 1
}
trap abort_update EXIT
trap 'exit 1' HUP INT TERM
sleep 2
begin_change || exit 1
read_home_port || exit 1
no_resume && verify_backup || exit 1
printf '%s  %s\n' "$digest" "$stage" | sha256sum -c - >/dev/null
ip=$(ip -4 -o addr show dev br0 | awk 'NR==1 { split($4,a,"/"); print a[1] }')
[ -n "$ip" ]
# Rollback must not need another full binary's worth of free storage.
ln beam2pk "$old" || exit 1
linked=1
"$svc" status >/dev/null
# If the service script times out after SIGTERM, a return code alone
# cannot tell us whether the old panel still runs. Start is idempotent.
stopped=1
"$svc" stop
no_resume && verify_backup || exit 1
mv -f "$stage" beam2pk
"$svc" start
wait_ready || exit 1
trap end_change EXIT
rm -f "$old"
exit 0
