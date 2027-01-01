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
[[ "$(architecture armv8l 1)" == arm ]]
[[ "$(architecture mips64el 1)" == mipsle ]]
source <(sed -n '/^memory_snapshot(){/,/^}/p; /^report_memory(){/,/^}/p' install.sh)
[[ "$(memory_snapshot - <<< $'MemTotal: 131072 kB\nMemAvailable: 49152 kB\nMemFree: 1024 kB')" == "128 48 measured" ]]
[[ "$(memory_snapshot - <<< $'MemTotal: 131072 kB\nMemFree: 8192 kB\nCached: 98304 kB\nShmem: 16384 kB')" == "128 48 estimate" ]]
[[ "$(memory_snapshot - <<< $'MemFree: 4096 kB\nCached: 65536 kB')" == "? 4 estimate" ]]
[[ "$(memory_snapshot - <<< $'MemFree: -1 kB\nMemAvailable: bad kB')" == "? ? unknown" ]]
[[ "$(report_memory 128 47 estimate)" == *"Мало памяти"* ]]
[[ "$(report_memory 128 48 measured)" != *"Мало памяти"* ]]

box=$(mktemp -d /tmp/beam2pk-fixture.XXXXXXXX)
cleanup(){
 case "$box" in /tmp/beam2pk-fixture.????????) test ! -L "$box" && rm -rf "$box" ;; esac
}
trap cleanup EXIT
mkdir -p "$box"/{bundle,pkg/rules,opt/bin,opt/sbin,opt/etc/init.d,opt/etc/ssl/certs,opt/root}
cp deployment/keenetic/pin-installer.sh "$box/"
cp deployment/keenetic/data/ru-lan.txt "$box/pkg/rules/"
# No code from the real init service or a host network tool is executed.
cp /bin/sh "$box/opt/bin/sh"
printf '#!/bin/sh\nshift 2\nexec "$@"\n' >"$box/opt/bin/nice"
chmod 700 "$box/opt/bin/nice"
for f in ip iptables ipset crond; do cp "$box/opt/bin/nice" "$box/opt/sbin/$f"; done
echo fixture >"$box/opt/etc/ssl/certs/ca-certificates.crt"
cat > "$box/tools" <<'EOF'
id(){ echo 0; }
uname(){ echo aarch64; }
date(){ echo "$CLOCK"; }
pidof(){ [ "${TEST_ACTIVE:-}" = "$1" ]; }
df(){ echo "fixture 1024000 1024 ${TEST_FREE:-204800} 1% /opt"; }
ln(){
 if [ "${FAIL_LINK:-}" = "${1##*/}" ]; then return 1; fi
 command ln "$@"
}
crond(){ return 1; }
iptables(){ return 1; }
ipset(){ return 1; }
ip(){ echo "1: br0 inet 192.168.9.1/24"; }
netstat(){ [ ! -f "$TEST_DIR/started" ] || echo "tcp 0 0 192.168.9.1:${LAN_PORT:-8088} 0.0.0.0:* LISTEN"; }
curl(){
 local url=${!#} path
 if [ "$url" = http://127.0.0.1:8088/api/state ]; then
  [ ! -f "$TEST_DIR/fail" ] || return 1
  printf '%s' "${TEST_HTTP:-200}"
  return
 fi
 while [ "$#" -gt 1 ] && [ "$1" != -o ]; do shift; done
 [ "$#" = 3 ] || return 1
 path=$2
 case "$url" in
  https://github.com/fixture/Beam2PK/releases/latest/download/checksums.txt)
   printf '# Beam2PK %s v1.2.3\n' "${TEST_REPO:-fixture/Beam2PK}" >"$path"
   cat "$TEST_DIR/bundle/checksums.txt" >>"$path" ;;
  https://github.com/fixture/Beam2PK/releases/download/v1.2.3/beam2pk-linux-arm64.tar.gz)
   cp "$TEST_DIR/bundle/beam2pk-linux-arm64.tar.gz" "$path" ;;
  https://github.com/fixture/Beam2PK/releases/download/v0.20.3/beam2pk-linux-arm64.tar.gz)
   cp "$TEST_DIR/bootstrap.tar.gz" "$path" ;;
  https://github.com/fixture/Beam2PK/releases/download/v0.20.4/beam2pk-linux-arm64.tar.gz|https://github.com/fixture/Beam2PK/releases/download/preview-0.20.1/beam2pk-linux-arm64.tar.gz)
   cp "$TEST_DIR/bundle/beam2pk-linux-arm64.tar.gz" "$path"
   if [ -f "$TEST_DIR/damage" ]; then echo bad >>"$path"; fi ;;
  *) return 1 ;;
 esac
}
sleep(){ :; }
EOF
for file in install.sh internal/update/replace.sh; do
 dst="$box/$(basename "$file")"
 cat "$box/tools" > "$dst"
 sed -e "s|/opt|$box/opt|g" -e 's/\[ -t 0 \]/true/g' \
     -e "s|/tmp/\.beam2pk-maintenance|$box/.beam2pk-maintenance|g" \
     -e 's|/sys/class/net/b2pktun0|/nonexistent-b2pk-fixture|g' \
     -e 's|/sys/class/net/b2wg0|/nonexistent-wg-fixture|g' "$file" >> "$dst"
 grep -Fq "base=$box/opt/etc/beam2pk/lab" "$dst"
 grep -Fxq "maintenance=$box/.beam2pk-maintenance" "$dst"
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
 start|restart) echo start >>"$box/starts"; touch "$box/started";;
 stop)
  rm -f "$box/started"
  if [ -f "$box/change-on-stop" ]; then
   rm "$box/change-on-stop"
   echo user-edit >"\$base/data/network-mihomo.json"
  fi
  if [ -f "$box/fail-stop" ]; then rm "$box/fail-stop"; exit 1; fi ;;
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
for fn in same_file same_snapshot begin_change end_change; do
 cmp <(sed -n "/^${fn}(){/,/^}/p" install.sh) <(sed -n "/^${fn}(){/,/^}/p" replace.sh)
done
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
# Simulate a launch that was still waiting for the subscription response
# when maintenance started. The live guard must run before service stop.
cat >pkg/beam2pk <<'EOF'
#!/bin/sh
if [ "$1" = --check-live-idle ]; then
 test -d "$TEST_DIR/.beam2pk-maintenance" && test -f "$TEST_DIR/started" && touch "$TEST_DIR/observed-guard"
 exit 1
fi
exit 0
EOF
tar -czf "bundle/$archive" -C pkg beam2pk setup-home.sh S99beam2pk start-lab.sh start-local.sh beam2pk-share.sh rules
(cd bundle && sha256sum "$archive" >checksums.txt)
starts_before=$(wc -l < starts)
if BEAM2PK_REQUIRE_IDLE=1 CLOCK=20261222-2345 bash install.sh; then exit 1; fi
test -f observed-guard && test -f started
test ! -e .beam2pk-maintenance
test "$starts_before" = "$(wc -l < starts)"
grep -q initial "$base/beam2pk"
pack next
touch fail
if CLOCK=20261223-0003 bash install.sh; then exit 1; fi
rm -f fail
grep -q initial "$base/beam2pk"
test -f started
BEAM2PK_REQUIRE_IDLE=1 BUNDLE_DIR='' REPO=fixture/Beam2PK CLOCK=20261223-0004 bash install.sh | grep -Fx 'Панель доступна https://192.168.9.1:8443/'
grep -q next "$base/beam2pk"
grep -q fixture "$base/data/home-https.json"
printf '8443\n' >"$port_file"
pack web
# The helper must reject a marker appearing after backup, an absent
# generation file, an already-held gate and drift during service stop.
mkdir -p "$base/data/provider"
echo synthetic >"$base/data/provider/sub_main.yaml"
echo original >"$base/data/network-mihomo.json"
geodir="$base/data/xray-geo/fixture"
mkdir -p "$geodir"
echo synthetic >"$base/data/share-server.key"
for f in sha256 geoip.dat geosite.dat; do echo synthetic >"$geodir/$f"; done
touch "$base/data/share-smart"
for n in 40 41 42 43 44 45 46 50 51 52 53 63; do
 export CLOCK="20261223-00$n"
 backup=$(bash replace.sh backup)
 cp pkg/beam2pk "$base/.upgrade-fixture"
 chmod 700 "$base/.upgrade-fixture"
 digest=$(sha256sum pkg/beam2pk | awk '{print $1}')
 starts_before=$(wc -l < starts)
 case "$n" in
  40) echo waiting >"$base/data/vpn-resume.json" ;;
  41) rm "$base/data/provider/sub_main.yaml" ;;
  42) mkdir .beam2pk-maintenance ;;
  43) touch change-on-stop ;;
  44) touch fail-stop ;;
  45) echo modified >>"$base/.upgrade-fixture" ;;
  46) ln -s missing "$base/data/vpn-resume.json" ;;
  50) echo changed >"$base/data/share-server.key" ;;
  51) echo changed >"$geodir/sha256" ;;
  52) rm "$geodir/geoip.dat" ;;
  53) rm "$backup/etc/beam2pk/lab/data/xray-geo/fixture/geosite.dat" ;;
  63) rm "$base/data/share-smart" ;;
 esac
 if bash replace.sh apply .upgrade-fixture "$backup" "$digest"; then exit 1; fi
 test -f started
 grep -q next "$base/beam2pk"
 test ! -e "$base/.upgrade-fixture"
 test ! -e "$base/.upgrade-fixture.previous"
 grep -qx synthetic "$backup/etc/beam2pk/lab/data/provider/sub_main.yaml"
 grep -qx original "$backup/etc/beam2pk/lab/data/network-mihomo.json"
 if [[ "$n" != 43 && "$n" != 44 ]]; then
  test "$starts_before" = "$(wc -l < starts)"
 else
  test "$(wc -l < starts)" -eq "$((starts_before+1))"
 fi
 case "$n" in
  40) grep -qx waiting "$base/data/vpn-resume.json"; rm "$base/data/vpn-resume.json" ;;
  41) test ! -e "$base/data/provider/sub_main.yaml"; echo synthetic >"$base/data/provider/sub_main.yaml" ;;
  42) test -d .beam2pk-maintenance; rmdir .beam2pk-maintenance ;;
  43) grep -qx user-edit "$base/data/network-mihomo.json"; echo original >"$base/data/network-mihomo.json" ;;
  46) test -L "$base/data/vpn-resume.json"; rm "$base/data/vpn-resume.json" ;;
  50) grep -qx changed "$base/data/share-server.key"; echo synthetic >"$base/data/share-server.key" ;;
  51) echo synthetic >"$geodir/sha256" ;;
  52) echo synthetic >"$geodir/geoip.dat" ;;
  63) test -f "$backup/etc/beam2pk/lab/data/share-smart"; test ! -e "$base/data/share-smart"; touch "$base/data/share-smart" ;;
 esac
 test ! -e .beam2pk-maintenance
done
for n in 47 48 49; do
 export CLOCK="20261223-00$n"
 case "$n" in
  47) touch change-on-stop ;;
  48) touch fail-stop ;;
  49) export TEST_HTTP=302 ;;
 esac
 if bash install.sh; then exit 1; fi
 unset TEST_HTTP
 test -f started
 test ! -e .beam2pk-maintenance
 grep -q next "$base/beam2pk"
 grep -qx original "$box/opt/root/backup-beam2pk-$CLOCK/etc/beam2pk/lab/data/network-mihomo.json"
 if [[ "$n" = 47 ]]; then
  grep -qx user-edit "$base/data/network-mihomo.json"
  echo original >"$base/data/network-mihomo.json"
 fi
done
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
 test ! -e .beam2pk-maintenance
 cmp "$port_file" "$backup/etc/beam2pk/lab/data/home-port"
done
CLOCK=20261223-0007 bash install.sh --uninstall
test ! -e "$base"
test ! -e started
grep -q fixture opt/root/backup-beam2pk-20261223-0007/removed/data/home-https.json
echo "Installer and rollback OK"

# Fake the downloaded CLI and its engines, including a failed second download.
unset BUNDLE_DIR LAN_PORT
cat >pkg/beam2pk <<'EOF'
#!/bin/sh
set -eu
cd "$(dirname "$0")"
case "$1" in
 --help) exit 0 ;;
 --prepare-engine=xray)
  printf '#!/bin/sh\n[ "$1" = version ]\n' >b2xcore
  chmod 700 b2xcore
  echo geo >geoip.dat
  echo site >geosite.dat ;;
 --prepare-engine=mihomo)
  [ ! -e "$TEST_DIR/fail_mihomo" ]
  printf '#!/bin/sh\n[ "$1" = -v ]\n' >b2core
  chmod 700 b2core ;;
 *) exit 1 ;;
esac
EOF
tar -czf "bundle/$archive" -C pkg beam2pk setup-home.sh S99beam2pk start-lab.sh start-local.sh beam2pk-share.sh rules
for arch in arm mipsle mips; do cp "bundle/$archive" "bundle/beam2pk-linux-$arch.tar.gz"; done
if CLOCK=20261223-0010 bash install.sh --quick; then exit 1; fi
cp install.sh bundle/
bash pin-installer.sh bundle fixture/Beam2PK preview-0.20.1
quick(){ CLOCK="20261223-$1" bash bundle/install.sh --quick "${@:2}"; }
if TEST_FREE=10240 quick 0011 || quick 0012 unknown || TEST_ACTIVE=b2core quick 0013; then exit 1; fi
for stamp in 0010 0011 0012 0013; do test ! -e "opt/root/backup-beam2pk-20261223-$stamp"; done
touch damage
if quick 0014; then exit 1; fi
rm damage
touch fail_mihomo
if quick 0015; then exit 1; fi
rm fail_mihomo
test ! -e "$base"
test ! -e opt/etc/init.d/S99beam2pk
test -z "$(find opt/etc/beam2pk -name '.install-*' -print)"
cat >opt/bin/opkg <<'EOF'
#!/bin/sh
set -eu
cd "$TEST_DIR"
test -d "opt/root/backup-beam2pk-$CLOCK"
echo "$*" >>opkg-log
case "$*" in
 update) ;;
 'install ipset') cp opt/bin/nice opt/sbin/ipset ;;
 *) exit 1 ;;
esac
EOF
chmod 700 opt/bin/opkg
rm opt/sbin/ipset
if quick 0023 <<<n; then exit 1; fi
test ! -e opkg-log
test ! -e opt/root/backup-beam2pk-20261223-0023
quick 0016 <<<y
cmp <(printf 'update\ninstall ipset\n') opkg-log
test -f started
test -x "$base/b2xcore" && test -x "$base/b2core"
test -s "$base/geoip.dat" && test -s "$base/geosite.dat"
quick 0017
test ! -e opt/root/backup-beam2pk-20261223-0017
CLOCK=20261223-0018 bash install.sh --uninstall
TEST_FREE=120000 quick 0019 mihomo
test ! -e "$base/b2xcore"
test ! -e "$base/geoip.dat"
printf '#!/bin/sh\n# custom\n' >"$base/b2core"
chmod 700 "$base/b2core"
echo password >"$base/data/home-https.json"
echo old-panel >>"$base/beam2pk"
if FAIL_LINK=geosite.dat quick 0020; then exit 1; fi
test -d opt/root/backup-beam2pk-20261223-0020
test ! -e "$base/geoip.dat"
test ! -e "$base/b2xcore"
echo partial >"$base/geoip.dat"
if quick 0021; then exit 1; fi
grep -q partial "$base/geoip.dat"
rm "$base/geoip.dat"
quick 0022 xray
test -f started
test -x "$base/b2xcore"
grep -q old-panel "$base/beam2pk"
grep -q custom "$base/b2core"
grep -q password "$base/data/home-https.json"
echo "Quick installer, integrity, disk space and engine rollback OK"

# Transition from legacy quick to a signed stable build, then use the exact
# same command after Latest moves. No installer overwrites a user data file.
printf '8443\n' >"$base/data/home-port"
export LAN_PORT=8443
mkdir -p "$base/data/nested"
for f in subs.json settings.json peers.json share-wan nested/profile nested/sub_main.yaml update.conf \
         network.json network-mihomo.json network.json.previous network-mihomo.json.previous state.json device-id; do
 printf 'fixture-%s\n' "$f" >"$base/data/$f"
done
echo trust >"$base/update.conf"
touch "$base/data/share-smart"
cp -a "$base/data" expected-data
saved_state(){
 diff -r expected-data "$base/data"
 grep -qx trust "$base/update.conf"
 grep -q custom "$base/b2core"
 grep -qx geo "$base/geoip.dat"
}
sed -i '/^ --help)/c\ --help) echo "  -latest-release string"; echo "  -check-update-state"; exit 0 ;;\n --check-update-state) test ! -f "$TEST_DIR/unsafe-lease"; exit $? ;;\n --latest-release=v0.20.3) cat "$TEST_DIR/latest";;' pkg/beam2pk
make_stable(){
 tar -czf "bundle/$archive" -C pkg beam2pk setup-home.sh S99beam2pk start-lab.sh start-local.sh beam2pk-share.sh rules
 printf 'fixture/Beam2PK %s %s %s\n' "$1" "$(sha256sum "bundle/$archive"|cut -d' ' -f1)" "$(sha256sum pkg/beam2pk|cut -d' ' -f1)" >latest
}
make_stable v0.20.3
cp "bundle/$archive" bootstrap.tar.gz
cp install.sh bundle/
bash pin-installer.sh bundle fixture/Beam2PK v0.20.3
# A durable wait may have neither a process nor an active gate. It owns
# the current installation until the operator explicitly cancels it.
n=$(wc -l < starts)
echo waiting >"$base/data/vpn-resume.json"
if quick 0024 || CLOCK=20261223-0025 bash replace.sh backup || CLOCK=20261223-0026 bash install.sh --uninstall; then exit 1; fi
for stamp in 0024 0025 0026; do test ! -e "opt/root/backup-beam2pk-20261223-$stamp"; done
test "$n" = "$(wc -l < starts)"
grep -qx waiting "$base/data/vpn-resume.json"
grep -q old-panel "$base/beam2pk"
rm "$base/data/vpn-resume.json"
saved_state
mkdir .beam2pk-maintenance
if quick 0027 || CLOCK=20261223-0028 bash replace.sh backup; then exit 1; fi
test -d .beam2pk-maintenance
rmdir .beam2pk-maintenance
saved_state
cp "$base/beam2pk" legacy
if CLOCK=20261223-0057 bash install.sh --uninstall; then exit 1; fi
test ! -e opt/root/backup-beam2pk-20261223-0057
cat >"$base/beam2pk" <<'EOF'
#!/bin/sh
case "$1" in
 --help) echo "  -latest-release string"; echo "  -check-update-state"; exit 0 ;;
 --check-update-state) test ! -f "$TEST_DIR/unsafe-lease"; exit $? ;;
 --latest-release=*) echo "2026/12/31 11:10:09 $FIXTURE_VERIFY_ERROR" >&2; exit 1 ;;
esac
exit 1
EOF
touch unsafe-lease
if CLOCK=20261223-0056 bash install.sh --uninstall; then exit 1; fi
test ! -e opt/root/backup-beam2pk-20261223-0056
test -f started
rm unsafe-lease
for failure in 'Ошибка сети.' 'Подпись, версия или контрольная сумма релиза не прошли проверку.'; do
 if FIXTURE_VERIFY_ERROR="$failure" quick 0054; then exit 1; fi
 test ! -e opt/root/backup-beam2pk-20261223-0054
done
FIXTURE_VERIFY_ERROR='Подписанные обновления не настроены для этой установки.' quick 0055
cmp "$base/beam2pk" pkg/beam2pk
saved_state
cp legacy "$base/beam2pk"
quick 0030
cmp "$base/beam2pk" pkg/beam2pk
saved_state
diff -r expected-data opt/root/backup-beam2pk-20261223-0030/etc/beam2pk/lab/data
test -f started
n=$(wc -l < starts)
quick 0030
test "$n" = "$(wc -l < starts)"
cp "$base/beam2pk" previous
echo '# updated' >>pkg/beam2pk
make_stable v0.20.4
if TEST_ACTIVE=b2xcore quick 0031; then exit 1; fi
test ! -e opt/root/backup-beam2pk-20261223-0031
touch damage
if quick 0032; then exit 1; fi
rm damage
cmp "$base/beam2pk" previous
touch fail
if quick 0033; then exit 1; fi
rm fail
cmp "$base/beam2pk" previous
test -f started
saved_state
quick 0034
cmp "$base/beam2pk" pkg/beam2pk
saved_state
test -f started
rm started
cp previous "$base/beam2pk"
quick 0035
test ! -e started
cmp "$base/beam2pk" pkg/beam2pk
saved_state
# Old bootstrap is also usable for a clean install after a newer release.
CLOCK=20261223-0036 bash install.sh --uninstall
export LAN_PORT=8088
quick 0037 xray
cmp "$base/beam2pk" pkg/beam2pk
test -x "$base/b2xcore" && test ! -e "$base/b2core"
echo "Signed quick upgrade, no-op, rollback, service state and fresh install OK"
