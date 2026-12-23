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
# Filled by the release build, after hashing the four archives. A source
# checkout cannot silently choose a mutable "latest" for --quick.
pinned_release(){
 pinned_tag=''
 pinned_repo=''
 pinned_sha=''
 # RELEASE_PINS
}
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
 for file in init.d mihomo xkeen wireguard ndm/netfilter.d beam2pk/emergency-off.sh opkg.conf opkg; do
  if [ -e "/opt/etc/$file" ]; then cp -a "/opt/etc/$file" "$bak/etc/$file"; fi
 done
 for file in data start-lab.sh setup-home.sh start-local.sh beam2pk-share.sh rules update.conf beam2pk; do
  if [ -e "$base/$file" ]; then cp -a "$base/$file" "$saved/"; fi
 done
 if [ -f "$base/beam2pk" ]; then cmp -s "$base/beam2pk" "$saved/beam2pk" || die "Ошибка копирования."; fi
 backed_up=1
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
plan_quick(){
 pinned_release
 [ -n "$pinned_tag" ] && valid_repo "$pinned_repo" &&
  printf '%s\n' "$pinned_sha" | grep -Eq '^[0-9a-f]{64}$' ||
  die "Для --quick скачайте install.sh из готового выпуска Beam2PK."
 [ -z "${BUNDLE_DIR:-}" ] || die "Для локального комплекта уберите --quick."
 release=https://github.com/$pinned_repo/releases/download/$pinned_tag
 need_xray=0
 need_mihomo=0
 add_files=''
 case "$choice" in
  both|xray)
   for f in b2xcore geoip.dat geosite.dat; do
    require_file "$f" xray
   done
   if { [ -e "$base/geoip.dat" ] && [ ! -e "$base/geosite.dat" ]; } ||
      { [ ! -e "$base/geoip.dat" ] && [ -e "$base/geosite.dat" ]; }; then
    die "Неполная пара геобаз Xray. Существующие файлы сохранены, проверьте их вручную."
   fi
   ;;
 esac
 case "$choice" in both|mihomo) require_file b2core mihomo ;; esac
}
# The saved command pins a trusted bootstrap. Resolve Latest once, verify
# its Ed25519 signature and use one immutable tag for all remaining requests.
resolve_quick(){
 output=$(SSL_CERT_FILE=/opt/etc/ssl/certs/ca-certificates.crt GOMAXPROCS=1 GOMEMLIMIT=20MiB "$1" --latest-release="$pinned_tag") ||
  die "Не удалось подтвердить последний подписанный выпуск. Панель сохранена."
 set -f
 set -- $output
 set +f
 [ "$#" = 4 ] && [ "$1" = "$pinned_repo" ] && valid_version "$2" ||
  die "Неверный источник или версия выпуска."
 for hash in "$3" "$4"; do
  [ "${#hash}" = 64 ] && printf '%s\n' "$hash" | grep -Eq '^[0-9a-f]{64}$' || die "Неверная сумма выпуска."
 done
 [ "$2" != "$pinned_tag" ] || [ "$3" = "$pinned_sha" ] || die "Архив закреплённого выпуска изменился."
 target=$2
 sum=$3
 binary_sum=$4
 release=https://github.com/$pinned_repo/releases/download/$target
 echo "Последний подписанный выпуск Beam2PK $target ($arch)."
}
stage_panel(){
 download "$name"
 (cd "$work" && printf '%s  %s\n' "$sum" "$name" | sha256sum -c -) || die "Архив повреждён."
 tar -xzOf "$work/$name" beam2pk > "$work/lab/beam2pk"
 chmod 700 "$work/lab/beam2pk"
 "$work/lab/beam2pk" --help >/dev/null 2>&1 || die "Сборка не запускается на этой модели."
}
quick_tools(){
 # Do not enable services, replace BusyBox or upgrade installed packages.
 # Use only the operator's configured Entware feeds, with explicit consent.
 [ -x /opt/sbin/crond ] || die "Для защиты VPN нужен /opt/sbin/crond из BusyBox Entware. Проверьте Entware."
 export SSL_CERT_FILE=/opt/etc/ssl/certs/ca-certificates.crt
 missing=''
 [ -x /opt/sbin/ip ] || missing="$missing ip-full"
 [ -x /opt/sbin/iptables ] || missing="$missing iptables"
 [ -x /opt/sbin/ipset ] || missing="$missing ipset"
 [ -x /opt/bin/nice ] || missing="$missing coreutils-nice"
 [ -s "$SSL_CERT_FILE" ] || missing="$missing ca-bundle"
 command -v stty >/dev/null || missing="$missing coreutils-stty"
 command -v nohup >/dev/null || missing="$missing coreutils-nohup"
 [ -n "$missing" ] || return 0
 echo "Не хватает утилит Entware. Пакеты:$missing."
 [ -x /opt/bin/opkg ] && [ -t 0 ] || die "Установите пакеты Entware и повторите команду."
 echo "Будут использованы настроенные источники opkg. Установленные пакеты останутся и при откате панели."
 printf 'Установить эти пакеты и их зависимости? [y/N] '
 read -r answer || die "Установка отменена."
 case "$answer" in y|Y|yes|YES|да|Да) ;; *) die "Установка отменена." ;; esac
 idle
 backup
 /opt/bin/opkg update || die "Не удалось обновить список пакетов Entware."
 /opt/bin/opkg install $missing || die "Ошибка установки пакетов Entware. Проверьте вывод opkg."
 for tool in /opt/sbin/ip /opt/sbin/iptables /opt/sbin/ipset /opt/bin/nice; do
  [ -x "$tool" ] || die "После установки отсутствует $tool. Проверьте Entware."
 done
 [ -s "$SSL_CERT_FILE" ] || die "Нет корневых сертификатов Entware ($SSL_CERT_FILE)."
}
require_file(){
 [ ! -L "$base/$1" ] || die "Найдена ссылка $base/$1. Проверьте установку."
 if [ -e "$base/$1" ]; then
  [ -f "$base/$1" ] && [ -s "$base/$1" ] || die "Некорректный файл $base/$1."
  case "$1" in b2*) [ -x "$base/$1" ] || die "Проверьте права на запуск $base/$1." ;; esac
  return 0
 fi
 add_files="$add_files $1"
 case "$2" in xray) need_xray=1 ;; mihomo) need_mihomo=1 ;; esac
}
check_space(){
 # Worst measured peaks include the staged panel, one compressed engine
 # at a time, extracted files and a small reserve. Measure after backup too.
 required=100
 if [ "$existing" = 1 ] && [ -z "$add_files" ]; then required=32; fi
 if [ "$need_xray" = 1 ] && [ "$need_mihomo" = 1 ]; then required=160; fi
 free_k=$(df -k /opt/etc | awk 'END {if (NF>=4) print $(NF-2)}')
 case "$free_k" in ''|*[!0-9]*) die "Не удалось проверить место на /opt." ;; esac
 [ "$free_k" -ge "$((required*1024))" ] || die "Для установки нужно $required МиБ свободного места на /opt с учётом распаковки."
}
prepare_engines(){
 export GOMAXPROCS=1 GOMEMLIMIT=20MiB GOGC=100
 if [ "$need_xray" = 1 ]; then
  echo "Загрузка и проверка Xray и геобаз ($arch)…"
  /opt/bin/nice -n 10 "$work/lab/beam2pk" --prepare-engine=xray
  test -s "$work/lab/geoip.dat" && test -s "$work/lab/geosite.dat" &&
   "$work/lab/b2xcore" version >/dev/null || die "Не удалось проверить Xray."
 fi
 if [ "$need_mihomo" = 1 ]; then
  echo "Загрузка и проверка Mihomo ($arch)…"
  /opt/bin/nice -n 10 "$work/lab/beam2pk" --prepare-engine=mihomo
  "$work/lab/b2core" -v >/dev/null || die "Не удалось проверить Mihomo."
 fi
}
add_engines(){
 # Existing installation: add missing files only. Hard links avoid a
 # check/overwrite race and let rollback identify exactly our new files.
 idle
 linking=1
 for f in $add_files; do
  [ ! -e "$base/$f" ] && [ ! -L "$base/$f" ] &&
   ln "$work/lab/$f" "$base/$f" || die "Не удалось добавить $f без замены существующих файлов."
 done
 # Keep these links provisional until the panel upgrade also succeeds.
}
ready(){
 "$svc" status >/dev/null 2>&1 &&
 curl -q --noproxy '*' -fsS -m 2 -o /dev/null http://127.0.0.1:8088/api/state &&
 netstat -lnt | awk -v addr="$addr:$home_port" '$4==addr && $6=="LISTEN" {ok=1} END{exit !ok}'
}
rollback(){
 trap - EXIT
 if [ "$linking" = 1 ]; then
  for f in $add_files; do
   if [ ! -L "$base/$f" ] && [ "$work/lab/$f" -ef "$base/$f" ]; then rm -f "$base/$f"; fi
  done
 fi
 if [ "$switched" = 1 ]; then
  echo "Ошибка запуска. Выполняется откат." >&2
  if [ -x "$svc" ]; then "$svc" stop || die "Проверьте службу и копию $bak."; fi
  if [ "$existing" = 1 ]; then
   if [ ! "$work/old" -ef "$base/beam2pk" ]; then mv -f "$work/old" "$base/beam2pk"; fi
   if [ "$running" = 1 ]; then "$svc" start; fi
  else
   if [ -f "$svc" ] && cmp -s "$svc" "$work/S99beam2pk"; then rm -f "$svc"; fi
   if [ -d "$base" ]; then mv "$base" "$bak/incomplete"; fi
  fi
 fi
 if [ -n "$work" ]; then rm -rf "$work"; fi
}
main(){
 quick=0
 stable=0
 target=
 backed_up=0
 case "${1:-}" in
  --check|'') ;;
  --uninstall) ;;
  --quick)
   quick=1
   choice=${2:-both}
   case "$choice" in both|xray|mihomo) ;; *) die "Укажите both, xray или mihomo." ;; esac
   shift
   ;;
  *) die "Использование: install.sh [--quick [both|xray|mihomo] | --check | --uninstall]" ;;
 esac
 [ "$#" -le 1 ] || die "Слишком много аргументов."
 [ "$(id -u)" = 0 ] && [ -x /opt/bin/sh ] && [ -d /opt/etc/init.d ] || die "Нужны root и готовая Entware."
 [ -d /opt/root ] || die "Нет каталога для копий /opt/root."
 for d in "$base" /opt/etc/beam2pk "$svc"; do [ ! -L "$d" ] || die "Путь занят символической ссылкой."; done
 existing=0
 running=0
 if [ -e "$svc" ] || [ -e "$base" ]; then
  [ -x "$svc" ] && [ -x "$base/beam2pk" ] && [ -f "$base/data/home-https.json" ] && grep -Fqx "base=$base" "$svc" && grep -Fq -- '--router-lab' "$svc" || die "Каталог или служба заняты другой установкой."
  [ ! -L "$base/beam2pk" ] && [ ! -L "$base/data" ] || die "Проверьте каталог панели."
  existing=1
  if "$svc" status >/dev/null 2>&1; then running=1; fi
 fi
 if [ "${1:-}" != --uninstall ]; then
  detect
  for x in curl sha256sum tar awk netstat cmp pidof readlink mktemp; do command -v "$x" >/dev/null || die "Отсутствует $x в Entware."; done
  read_home_port || die "Некорректный файл data/home-port. Нужен номер порта от 1024 до 65535."
  if [ "$existing" = 0 ] && netstat -lnt | awk '$4 ~ /:8088$/ {busy=1} END{exit !busy}'; then die "Порт 8088 занят."; fi
  if [ "$quick" = 1 ]; then
   plan_quick
   if [ -n "$add_files" ]; then
    check_space
    quick_tools
   fi
  fi
  for x in ip nice crond iptables ipset stty nohup; do command -v "$x" >/dev/null || die "Отсутствует $x в Entware."; done
  [ -x /opt/bin/nice ] || die "Для запуска панели нужен /opt/bin/nice."
  addr=$(ip -4 -o addr show dev br0 | awk 'NR==1 { split($4,a,"/"); print a[1] }')
  [ -n "$addr" ] || die "На br0 нет IPv4."
  echo "Панель https://$addr:$home_port/"
  if [ "${1:-}" = --check ]; then return 0; fi
 fi
 if [ "$quick" = 1 ] && valid_version "$pinned_tag"; then
  stable=1
  idle
  if [ "$existing" = 1 ] && "$base/beam2pk" --help 2>&1 | grep -q -- '-latest-release '; then
   resolve_quick "$base/beam2pk"
   if [ -z "$add_files" ] && printf '%s  %s\n' "$binary_sum" "$base/beam2pk" | sha256sum -c - >/dev/null 2>&1; then
    echo "Уже установлена последняя версия. Перезапуск не требуется."
    return 0
   fi
  fi
  check_space
 elif [ "$quick" = 1 ] && [ -z "${add_files:-}" ]; then
  echo "Панель и выбранные ядра уже установлены. Изменений нет."
  return 0
 fi
 idle
 if [ "${1:-}" = --uninstall ]; then
  [ "$existing" = 1 ] || die "Beam2PK не найдена."
  if [ -e "$base/data/share-wan" ] && [ -e /sys/class/net/b2wg0 ]; then
   die "Сначала отзовите доступ клиента и отключите вход WireGuard по инструкции wireguard.md."
  fi
  backup
  "$svc" stop
  mv "$svc" "$bak/S99beam2pk.disabled"
  if ! mv "$base" "$bak/removed"; then mv "$bak/S99beam2pk.disabled" "$svc"; die "Каталог остался на месте."; fi
  echo "Панель снята с автозагрузки. Данные и ядра сохранены в $bak/removed."
  return 0
 fi
 if [ "$quick" = 1 ]; then
  echo "Установщик Beam2PK $pinned_tag · $arch · $choice"
 elif [ -n "${BUNDLE_DIR:-}" ]; then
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
 if [ "$backed_up" = 0 ]; then backup; fi
 if [ "$quick" = 1 ]; then check_space; fi
 mkdir -p /opt/etc/beam2pk
 work=$(mktemp -d /opt/etc/beam2pk/.install-XXXXXXXX) || die "Нет места для подготовки."
 switched=0
 linking=0
 trap rollback EXIT
 trap 'exit 1' HUP INT TERM
 name=beam2pk-linux-$arch.tar.gz
 mkdir -p "$work/lab/rules"
 if [ "$quick" = 0 ]; then
  download checksums.txt
  manifest_sum
 elif [ -z "$target" ]; then
  sum=$pinned_sha
 fi
 if [ -n "${SHA256:-}" ]; then [ "$sum" = "$SHA256" ] || die "Не совпала закреплённая контрольная сумма."; fi
 stage_panel
 if [ "$stable" = 1 ]; then
  if [ -z "$target" ]; then
   # Older panels have no verifier. Only execute the SHA-pinned bootstrap.
   resolve_quick "$work/lab/beam2pk"
   if [ "$target" != "$pinned_tag" ]; then
    if [ -n "${SHA256:-}" ]; then die "Версия не совпала с закреплённой."; fi
    stage_panel
   fi
  fi
  printf '%s  %s\n' "$binary_sum" "$work/lab/beam2pk" | sha256sum -c - >/dev/null || die "Ошибка проверки файла панели."
 fi
 if [ "$quick" = 1 ]; then
  prepare_engines
  if [ "$existing" = 1 ]; then
   if [ -n "$add_files" ]; then add_engines; fi
   if [ "$stable" = 1 ]; then install_panel; fi
   linking=0
   echo "Настройки, подписки и установленные ядра сохранены."
   return 0
  fi
 fi
 install_panel
}
manifest_sum(){
 if [ -z "${BUNDLE_DIR:-}" ]; then
  # Resolve 'latest' only once, so concurrent releases cannot mix versions.
  tag=$(awk -v repo="$REPO" 'NR==1 && NF==4 && $1=="#" && $2=="Beam2PK" && $3==repo {print $4}' "$work/checksums.txt")
  valid_version "$tag" || die "Не удалось подтвердить репозиторий и версию в checksums.txt."
  [ "$VERSION" = latest ] || [ "$VERSION" = "$tag" ] || die "Версия в checksums.txt не совпадает с запрошенной."
  release=https://github.com/$REPO/releases/download/$tag
 fi
 sum=$(awk -v name="$name" '{sub(/\r$/, "");sub(/^\*/, "", $2)} $2==name && NF==2 {count++; hash=$1} END{if(count==1)print hash}' "$work/checksums.txt")
 [ "${#sum}" = 64 ] && printf '%s\n' "$sum" | grep -Eq '^[a-fA-F0-9]+$' || die "Нет единственной корректной контрольной суммы."
}
install_panel(){
 if [ "$existing" = 1 ]; then
  if cmp -s "$base/beam2pk" "$work/lab/beam2pk"; then echo "Уже установлена эта сборка."; return 0; fi
  idle
  cmp -s "$saved/beam2pk" "$base/beam2pk" || die "Панель изменилась во время установки."
  if "$svc" status >/dev/null 2>&1; then current=1; else current=0; fi
  [ "$current" = "$running" ] || die "Состояние службы изменилось. Повторите установку."
  # Keep the previous inode for rollback even if free space runs out.
  ln "$base/beam2pk" "$work/old" || die "Не удалось сохранить предыдущую версию."
  switched=1
  if [ "$running" = 1 ]; then "$svc" stop; fi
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
   if [ "$existing" = 1 ]; then
    echo "Панель обновлена."
   elif [ "$quick" = 1 ]; then
    echo "Ядра подготовлены ($choice). Добавьте подписку в панели. VPN пока выключен."
   else
    if [ ! -x "$base/b2xcore" ]; then echo "Для Xray JSON добавьте проверенное ядро $base/b2xcore ($arch)."; fi
    if [ ! -x "$base/b2core" ]; then echo "Для обычных списков добавьте проверенное ядро $base/b2core ($arch)."; fi
   fi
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
