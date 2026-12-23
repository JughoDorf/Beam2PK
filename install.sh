#!/opt/bin/sh
# Override only for a trusted fork. Release builds use the publishing owner.
REPO=${REPO:-JughoDorf/Beam2PK}
VERSION=${VERSION:-latest}
set -eu
umask 077
export PATH=/opt/bin:/opt/sbin:/bin:/sbin:/usr/bin:/usr/sbin
export HOME=/opt/root TMPDIR=/tmp
base=/opt/etc/beam2pk/lab
svc=/opt/etc/init.d/S99beam2pk
die(){ printf '%s\n' "$*" >&2; exit 1; }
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
architecture(){
 case "$1" in
  aarch64|arm64) echo arm64 ;;
  armv7l|armv8l) echo arm ;;
  mips|mipsel|mipsle|mips64|mips64el|mips64le)
   # MIPS uname alone is ambiguous. EI_DATA in the running shell decides.
   case "$2" in 1) echo mipsle ;; 2) echo mips ;; *) return 1 ;; esac ;;
  *) return 1 ;;
 esac
}
detect(){
 cpu=$(uname -m)
 abi=$(od -An -tu1 -j5 -N1 "/proc/$$/exe" 2>/dev/null | tr -d '[:space:]')
 arch=$(architecture "$cpu" "$abi") || die "Неизвестная архитектура или порядок байтов ($cpu)."
 model=""
 for file in /proc/device-tree/model /sys/firmware/devicetree/base/model; do
  if [ -r "$file" ]; then model=$(tr -d '\000' <"$file" | head -c 100); break; fi
 done
 if [ -z "$model" ]; then model=$(awk -F: '/^(system type|Hardware|machine)[[:space:]]*:/ {print $2;exit}' /proc/cpuinfo); fi
 total=$(awk '/^MemTotal:/ {print int($2/1024);exit}' /proc/meminfo)
 available=$(awk '/^MemAvailable:/ {print int($2/1024);exit}' /proc/meminfo)
 printf 'Модель %s · Linux %s · сборка %s · ОЗУ %s МиБ · доступно %s МиБ\n' "${model:-не определена}" "$cpu" "$arch" "${total:-?}" "${available:-?}"
 if [ -c /dev/net/tun ]; then echo "TUN найден"; else echo "TUN недоступен"; fi
 if [ -n "$available" ] && [ "$available" -lt 48 ]; then echo "Мало памяти для запуска VPN. Панель проверит запас перед включением."; fi
}
backup(){
 bak=/opt/root/backup-beam2pk-$(date +%Y%m%d-%H%M)
 mkdir -m 700 "$bak" || die "Нет места для копии или копия за эту минуту уже существует."
 echo "Резервная копия $bak"
 saved=$bak/etc/beam2pk/lab
 mkdir -p "$saved" "$bak/etc/ndm"
 for file in init.d mihomo xkeen wireguard ndm/netfilter.d beam2pk/emergency-off.sh; do
  if [ -e "/opt/etc/$file" ]; then cp -a "/opt/etc/$file" "$bak/etc/$file"; fi
 done
 for file in data start-lab.sh setup-home.sh start-local.sh beam2pk-share.sh rules update.conf beam2pk; do
  if [ -e "$base/$file" ]; then cp -a "$base/$file" "$saved/"; fi
 done
 if [ -f "$base/beam2pk" ]; then cmp -s "$base/beam2pk" "$saved/beam2pk" || die "Ошибка копирования."; fi
}
download(){
 if [ -n "${BUNDLE_DIR:-}" ]; then
  cp "$BUNDLE_DIR/$1" "$work/$1"
 else
  curl -q --proto '=https' --proto-redir '=https' -fLsS --max-redirs 5 --connect-timeout 10 --max-time 100 --max-filesize 33554432 -o "$work/$1" "$release/$1" ||
   die "Не удалось получить $1. Проверьте релиз или используйте локальный комплект с BUNDLE_DIR."
 fi
}
valid_version(){
 case "$1" in *[!v0-9.]*) return 1 ;; esac
 printf '%s\n' "$1" | grep -Eq '^v(0|[1-9][0-9]{0,7})\.(0|[1-9][0-9]{0,7})\.(0|[1-9][0-9]{0,7})$'
}
valid_repo(){
 case "$1" in *[!A-Za-z0-9_./-]*) return 1 ;; esac
 printf '%s\n' "$1" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$'
}
ready(){
 "$svc" status >/dev/null 2>&1 &&
 curl -q --noproxy '*' -fsS -m 2 -o /dev/null http://127.0.0.1:8088/api/state &&
 netstat -lnt | awk -v addr="$addr:$home_port" '$4==addr && $6=="LISTEN" {ok=1} END{exit !ok}'
}
rollback(){
 trap - EXIT
 if [ "$switched" = 1 ]; then
  echo "Ошибка запуска. Выполняется откат." >&2
  if [ -x "$svc" ]; then "$svc" stop || die "Проверьте службу и копию $bak."; fi
  if [ "$existing" = 1 ]; then
   cp -p "$saved/beam2pk" "$work/old"
   mv -f "$work/old" "$base/beam2pk"
   if [ "$running" = 1 ]; then "$svc" start; fi
  else
   if [ -f "$svc" ] && cmp -s "$svc" "$work/S99beam2pk"; then rm -f "$svc"; fi
   if [ -d "$base" ]; then mv "$base" "$bak/incomplete"; fi
  fi
 fi
 if [ -n "$work" ]; then rm -rf "$work"; fi
}
main(){
 case "${1:-}" in
  --check|'') ;;
  --uninstall) ;;
  *) die "Использование: install.sh [--check | --uninstall]" ;;
 esac
 [ "$#" -le 1 ] || die "Слишком много аргументов."
 [ "$(id -u)" = 0 ] && [ -x /opt/bin/sh ] && [ -d /opt/etc/init.d ] || die "Нужны root и готовая Entware."
 [ -d /opt/root ] || die "Нет каталога для копий /opt/root."
 for d in "$base" /opt/etc/beam2pk "$svc"; do [ ! -L "$d" ] || die "Путь занят символической ссылкой."; done
 existing=0
 running=0
 if [ -e "$svc" ] || [ -e "$base" ]; then
  [ -x "$svc" ] && [ -x "$base/beam2pk" ] && [ -f "$base/data/home-https.json" ] && grep -Fqx "base=$base" "$svc" && grep -Fq -- '--router-lab' "$svc" || die "Каталог или служба заняты другой установкой."
  existing=1
  if "$svc" status >/dev/null 2>&1; then running=1; fi
 fi
 if [ "${1:-}" != --uninstall ]; then
  detect
  for x in ip curl sha256sum tar awk netstat cmp nice crond iptables ipset stty nohup pidof readlink mktemp; do command -v "$x" >/dev/null || die "Отсутствует $x в Entware."; done
  [ -x /opt/bin/nice ] || die "Для запуска панели нужен /opt/bin/nice."
  addr=$(ip -4 -o addr show dev br0 | awk 'NR==1 { split($4,a,"/"); print a[1] }')
  [ -n "$addr" ] || die "На br0 нет IPv4."
  read_home_port || die "Некорректный файл data/home-port. Нужен номер порта от 1024 до 65535."
  if [ "$existing" = 0 ] && netstat -lnt | awk '$4 ~ /:8088$/ {busy=1} END{exit !busy}'; then die "Порт 8088 занят."; fi
  echo "Панель https://$addr:$home_port/"
  if [ "${1:-}" = --check ]; then return 0; fi
 fi
 idle
 if [ "${1:-}" = --uninstall ]; then
  [ "$existing" = 1 ] || die "Beam2PK не найдена."
  if [ -e "$base/data/share-wan" ] && [ -e /sys/class/net/b2wg0 ]; then
   die "Сначала отзовите доступ Speedster и отключите вход WireGuard по инструкции wireguard.md."
  fi
  backup
  "$svc" stop
  mv "$svc" "$bak/S99beam2pk.disabled"
  if ! mv "$base" "$bak/removed"; then mv "$bak/S99beam2pk.disabled" "$svc"; die "Каталог остался на месте."; fi
  echo "Панель снята с автозагрузки. Данные и ядра сохранены в $bak/removed."
  return 0
 fi
 if [ -n "${BUNDLE_DIR:-}" ]; then
  case "$BUNDLE_DIR" in /*) ;; *) die "Укажите абсолютный путь BUNDLE_DIR." ;; esac
  [ -r "$BUNDLE_DIR/checksums.txt" ] && [ -r "$BUNDLE_DIR/beam2pk-linux-$arch.tar.gz" ] || die "В BUNDLE_DIR нужны checksums.txt и архив beam2pk-linux-$arch.tar.gz."
 else
  valid_repo "$REPO" || die "Укажите REPO в формате owner/project."
  if [ "$VERSION" = latest ]; then release=https://github.com/$REPO/releases/latest/download
  else
   valid_version "$VERSION" || die "Неверная версия."
   release=https://github.com/$REPO/releases/download/$VERSION
  fi
 fi
 if [ "$existing" = 0 ]; then
  [ -t 0 ] || die "Для задания пароля запустите файл из интерактивного SSH-терминала."
  if [ -n "${UPDATE_KEY:-}" ]; then
   valid_repo "$REPO" || die "Укажите REPO в формате owner/project."
   case "$UPDATE_KEY" in *[!A-Za-z0-9+/=]*) die "Некорректный UPDATE_KEY." ;; esac
   printf '%s\n' "$UPDATE_KEY" | grep -Eq '^MCowBQYDK2VwAyEA[A-Za-z0-9+/]{43}=$' || die "Ожидается публичный ключ Ed25519 в DER Base64."
  fi
 fi
 backup
 mkdir -p /opt/etc/beam2pk
 work=$(mktemp -d /opt/etc/beam2pk/.install-XXXXXXXX) || die "Нет места для подготовки."
 switched=0
 trap rollback EXIT
 trap 'exit 1' HUP INT TERM
 name=beam2pk-linux-$arch.tar.gz
 download checksums.txt
 if [ -z "${BUNDLE_DIR:-}" ]; then
  # Resolve 'latest' only once, so concurrent releases cannot mix versions.
  tag=$(awk -v repo="$REPO" 'NR==1 && NF==4 && $1=="#" && $2=="Beam2PK" && $3==repo {print $4}' "$work/checksums.txt")
  valid_version "$tag" || die "Не удалось подтвердить репозиторий и версию в checksums.txt."
  [ "$VERSION" = latest ] || [ "$VERSION" = "$tag" ] || die "Версия в checksums.txt не совпадает с запрошенной."
  release=https://github.com/$REPO/releases/download/$tag
 fi
 sum=$(awk -v name="$name" '{sub(/\r$/, "");sub(/^\*/, "", $2)} $2==name && NF==2 {count++; hash=$1} END{if(count==1)print hash}' "$work/checksums.txt")
 [ "${#sum}" = 64 ] && printf '%s\n' "$sum" | grep -Eq '^[a-fA-F0-9]+$' || die "Нет единственной корректной контрольной суммы."
 if [ -n "${SHA256:-}" ]; then [ "$sum" = "$SHA256" ] || die "Не совпала закреплённая контрольная сумма."; fi
 download "$name"
 (cd "$work" && printf '%s  %s\n' "$sum" "$name" | sha256sum -c -) || die "Архив повреждён."
 mkdir -p "$work/lab/rules"
 tar -xzOf "$work/$name" beam2pk > "$work/lab/beam2pk"
 chmod 700 "$work/lab/beam2pk"
 "$work/lab/beam2pk" --help >/dev/null 2>&1 || die "Сборка не запускается на этой модели."
 if [ "$existing" = 1 ]; then
  if cmp -s "$base/beam2pk" "$work/lab/beam2pk"; then echo "Уже установлена эта сборка."; return 0; fi
  idle
  "$svc" stop
  switched=1
  mv -f "$work/lab/beam2pk" "$base/beam2pk"
  if [ "$running" = 0 ]; then switched=0; echo "Панель обновлена и оставлена выключенной."; return 0; fi
 else
  # The WireGuard helper stays inactive here. Only the operator can enable
  # the separate service by following wireguard.md.
  for file in start-lab.sh setup-home.sh start-local.sh beam2pk-share.sh rules/category-ru.mrs rules/ru.mrs rules/ru-lan.txt; do
   tar -xzOf "$work/$name" "$file" > "$work/lab/$file"
   test -s "$work/lab/$file"
  done
  (cd "$work/lab" && echo '728086157100e7a3c0a41f548d852a17fca1e8b5b6463154d95ea234eee25dca  rules/ru-lan.txt' | sha256sum -c -) || die "Ошибка проверки диапазонов РФ."
  tar -xzOf "$work/$name" S99beam2pk > "$work/S99beam2pk"
  test -s "$work/S99beam2pk"
  chmod 700 "$work/lab/"*.sh "$work/S99beam2pk"
  cp -p "$work/S99beam2pk" "$work/service"
  /opt/bin/sh "$work/lab/setup-home.sh"
  if [ -n "${UPDATE_KEY:-}" ] && [ -n "$REPO" ]; then
   printf '%s %s\n' "$REPO" "$UPDATE_KEY" > "$work/lab/update.conf"
  fi
  [ ! -e "$base" ] && [ ! -e "$svc" ] || die "Обнаружена конкурирующая установка."
  mv "$work/lab" "$base"
  switched=1
  mv "$work/service" "$svc"
 fi
 "$svc" start
 for n in 1 2 3 4 5 6 7 8; do
  sleep 1
  if ready; then
   switched=0
   echo "Панель доступна https://$addr:$home_port/"
   if [ ! -x "$base/b2xcore" ]; then echo "Для Xray JSON добавьте проверенное ядро $base/b2xcore ($arch)."; fi
   if [ ! -x "$base/b2core" ]; then echo "Для обычных списков добавьте проверенное ядро $base/b2core ($arch)."; fi
   return 0
  fi
 done
 die "Панель не ответила."
}
idle(){
 if pidof b2core >/dev/null 2>&1 || pidof b2xcore >/dev/null 2>&1 || [ -e /sys/class/net/b2pktun0 ]; then die "Сначала выключите VPN и прокси Beam2PK."; fi
 for pid in $(pidof crond 2>/dev/null || true); do
  case "$(readlink "/proc/$pid/cwd" 2>/dev/null || true)" in /tmp/beam2pk-watch-*) die "Сначала отмените автопереподключение в Beam2PK." ;; esac
 done
}
main "$@"
