#!/usr/bin/env bash
# Offline fixture. All service paths are redirected to a private fake Entware.
set -euo pipefail
bash -n install.sh
bash -n internal/update/replace.sh
source <(sed -n '/^valid_version(){/,/^}/p; /^valid_repo(){/,/^}/p' install.sh)
valid_version v1.2.3
valid_repo 'fixture/Beam2PK'
if valid_version 'v1.0' || valid_version $'v1.2.3\nv4.5.6' || valid_repo 'a/../b' || valid_repo $'owner/project\n'; then exit 1; fi
source <(sed -n '/^architecture(){/,/^}/p' install.sh)
[[ "$(architecture aarch64 1)" == arm64 ]]
[[ "$(architecture armv7l 1)" == arm ]]
[[ "$(architecture mips 1)" == mipsle ]]
[[ "$(architecture mips 2)" == mips ]]
if architecture mips 0 || architecture x86_64 1; then exit 1; fi

box=$(mktemp -d /tmp/beam2pk-fixture.XXXXXXXX)
cleanup(){
 case "$box" in /tmp/beam2pk-fixture.????????) test ! -L "$box" && rm -rf "$box" ;; esac
}
trap cleanup EXIT
mkdir -p "$box"/{bundle,pkg/rules,opt/bin,opt/etc/init.d,opt/root}
cp deployment/keenetic/data/ru-lan.txt "$box/pkg/rules/"
# No code from the real init service or a host network tool is executed.
cp /bin/sh "$box/opt/bin/sh"
cp /bin/sh "$box/opt/bin/nice"
cat > "$box/tools" <<'EOF'
id(){ echo 0; }
uname(){ echo aarch64; }
date(){ echo "$CLOCK"; }
pidof(){ return 1; }
crond(){ return 1; }
iptables(){ return 1; }
ipset(){ return 1; }
ip(){ echo "1: br0 inet 192.168.9.1/24"; }
netstat(){ [ ! -f "$TEST_DIR/started" ] || echo "tcp 0 0 192.168.9.1:${LAN_PORT:-8088} 0.0.0.0:* LISTEN"; }
curl(){
 local url=${!#} path
 if [ "$url" = http://127.0.0.1:8088/api/state ]; then [ ! -f "$TEST_DIR/fail" ]; return; fi
 while [ "$#" -gt 1 ] && [ "$1" != -o ]; do shift; done
 [ "$#" = 3 ] || return 1
 path=$2
 case "$url" in
  https://github.com/fixture/Beam2PK/releases/latest/download/checksums.txt)
   printf '# Beam2PK %s v1.2.3\n' "${TEST_REPO:-fixture/Beam2PK}" >"$path"
   cat "$TEST_DIR/bundle/checksums.txt" >>"$path" ;;
  https://github.com/fixture/Beam2PK/releases/download/v1.2.3/beam2pk-linux-arm64.tar.gz)
   cp "$TEST_DIR/bundle/beam2pk-linux-arm64.tar.gz" "$path" ;;
  *) return 1 ;;
 esac
}
sleep(){ :; }
EOF
for file in install.sh internal/update/replace.sh; do
 dst="$box/$(basename "$file")"
 cat "$box/tools" > "$dst"
 sed -e "s|/opt|$box/opt|g" -e 's/\[ -t 0 \]/true/g' -e 's|/sys/class/net/b2pktun0|/nonexistent-b2pk-fixture|g' "$file" >> "$dst"
 grep -Fq "base=$box/opt/etc/beam2pk/lab" "$dst"
done
cd "$box"
export TEST_DIR="$box" BUNDLE_DIR="$box/bundle"
cat >pkg/setup-home.sh <<'EOF'
set -eu
cd "$(dirname "$0")"
mkdir data
echo fixture >data/home-https.json
EOF
cat >pkg/S99beam2pk <<EOF
#!/bin/sh
# --router-lab
base=$box/opt/etc/beam2pk/lab
case "\$1" in
 start|restart) touch "$box/started";;
 stop) rm -f "$box/started";;
 status) test -f "$box/started";;
esac
EOF
for file in start-lab.sh start-local.sh rules/ru.mrs rules/category-ru.mrs; do echo fixture >"pkg/$file"; done
printf '#!/bin/sh\nexit 1\n' >pkg/beam2pk-share.sh
archive=beam2pk-linux-arm64.tar.gz
pack(){
 printf '#!/bin/sh\n# %s\nexit 0\n' "$1" >pkg/beam2pk
 tar -czf "bundle/$archive" -C pkg beam2pk setup-home.sh S99beam2pk start-lab.sh start-local.sh beam2pk-share.sh rules
 (cd bundle && sha256sum "$archive" >checksums.txt)
}
pack initial
base="$box/opt/etc/beam2pk/lab"
CLOCK=20261223-0000 bash install.sh --check | grep -Fx 'Панель https://192.168.9.1:8088/'
if UPDATE_KEY=invalid CLOCK=20261223-0098 bash install.sh; then exit 1; fi
test ! -e opt/root/backup-beam2pk-20261223-0098
if BUNDLE_DIR='' REPO=fixture/Beam2PK TEST_REPO=wrong/project CLOCK=20261223-0097 bash install.sh; then exit 1; fi
test ! -e "$base"
CLOCK=20261223-0001 bash install.sh
test -f started
test -x "$base/beam2pk-share.sh"
test ! -e opt/etc/ndm/netfilter.d/beam2pk-share.sh
test ! -e "$base/data/share-wan"
test ! -e "$base/update.conf"
grep -q initial "$base/beam2pk"
port_file=$base/data/home-port
cmp <(sed -n '/^read_home_port(){/,/^}/p' install.sh) <(sed -n '/^read_home_port(){/,/^}/p' replace.sh)
source <(sed -n '/^read_home_port(){/,/^}/p' install.sh)
read_home_port
[[ "$home_port" = 8088 ]]
for port in 1024 8443 65535; do
 printf '%s' "$port" >"$port_file"
 read_home_port
 [[ "$home_port" = "$port" ]]
 printf '\n' >>"$port_file"
 read_home_port
 [[ "$home_port" = "$port" ]]
done
for bad in '' 0 1023 65536 08443 +8443 ' 8443' '8443 ' '8443\r\n' '8443\n\n' '8443\n9' '65535\n1' '8443\0'; do
 printf '%b' "$bad" >"$port_file"
 if read_home_port 2>/dev/null; then echo "Invalid port accepted: $bad"; exit 1; fi
done
printf '08443\n' >"$port_file"
if bash install.sh --check || CLOCK=20261223-0099 bash replace.sh backup; then exit 1; fi
test ! -e opt/root/backup-beam2pk-20261223-0099
test -f started
printf '8443' >"$port_file"
export LAN_PORT=8443
bash install.sh --check | grep -Fx 'Панель https://192.168.9.1:8443/'
pack next
if SHA256=invalid CLOCK=20261223-0002 bash install.sh; then exit 1; fi
grep -q initial "$base/beam2pk"
touch fail
if CLOCK=20261223-0003 bash install.sh; then exit 1; fi
rm -f fail
grep -q initial "$base/beam2pk"
test -f started
BUNDLE_DIR='' REPO=fixture/Beam2PK CLOCK=20261223-0004 bash install.sh | grep -Fx 'Панель доступна https://192.168.9.1:8443/'
grep -q next "$base/beam2pk"
grep -q fixture "$base/data/home-https.json"
printf '8443\n' >"$port_file"
pack web
for n in 5 6; do
 export CLOCK="20261223-000$n"
 backup=$(bash replace.sh backup)
 cp pkg/beam2pk "$base/.upgrade-fixture"
 chmod 700 "$base/.upgrade-fixture"
 digest=$(sha256sum pkg/beam2pk | awk '{print $1}')
 if [[ "$n" = 5 ]]; then
  # Loopback is healthy but the requested LAN listener is missing.
  if LAN_PORT=8088 bash replace.sh apply .upgrade-fixture "$backup" "$digest"; then exit 1; fi
  grep -q next "$base/beam2pk"
 else
  bash replace.sh apply .upgrade-fixture "$backup" "$digest"
  grep -q web "$base/beam2pk"
 fi
 test -f started
 cmp "$port_file" "$backup/etc/beam2pk/lab/data/home-port"
done
CLOCK=20261223-0007 bash install.sh --uninstall
test ! -e "$base"
test ! -e started
grep -q fixture opt/root/backup-beam2pk-20261223-0007/removed/data/home-https.json
echo "Installer and rollback OK"
