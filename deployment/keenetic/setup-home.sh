#!/opt/bin/sh
set -eu
umask 077
export PATH=/opt/bin:/opt/sbin:/bin:/sbin:/usr/bin:/usr/sbin
cd "$(dirname "$0")"
test -x ./beam2pk || { echo 'Дайте beam2pk права на запуск.' >&2; exit 1; }
test ! -e ./data/home-https.json || { echo 'Пароль уже задан. Для смены откройте /password в панели.' >&2; exit 1; }
test -t 0 || { echo 'Запустите setup-home.sh в интерактивном терминале SSH.' >&2; exit 1; }
saved=$(stty -g) || exit 1
trap 'stty "$saved"' EXIT
trap 'exit 1' HUP INT TERM
stty -echo
./beam2pk --router-lab --data-dir "$PWD/data" --init-https --confirm-password
