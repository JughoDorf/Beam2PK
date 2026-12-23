#!/usr/bin/env bash
# Validate the exact release files without running a router binary.
set -euo pipefail
export LC_ALL=C
dest=${1:-bin/release}
expected=(
  beam2pk start-local.sh start-lab.sh setup-home.sh S99beam2pk
  keenetic-lab.md install.md README.md wireguard.md beam2pk-share.sh
  LICENSE THIRD_PARTY_NOTICES.md rules/ru.mrs rules/category-ru.mrs rules/ru-lan.txt
)
(cd "$dest" && sha256sum -c checksums.txt)
bash -n "$dest/install.sh"
for arch in arm64 mipsle mips arm; do
  stem=beam2pk-linux-$arch
  binary=$dest/$stem
  archive=$binary.tar.gz
  for file in "$stem" "$stem.tar.gz" install.sh; do
    awk -v file="$file" '$2==file && NF==2 {n++} END{exit n!=1}' "$dest/checksums.txt"
  done
  info=$(go version -m "$binary")
  grep -Fq 'GOOS=linux' <<<"$info"
  grep -Fq 'CGO_ENABLED=0' <<<"$info"
  grep -Eq "GOARCH=$arch[[:space:]]*$" <<<"$info"
  if [[ $arch == mips* ]]; then grep -Fq 'GOMIPS=softfloat' <<<"$info"; fi
  actual=$(tar -tzf "$archive" | sort)
  cmp <(printf '%s\n' "${expected[@]}" | sort) <(printf '%s\n' "$actual")
  tar -xOzf "$archive" beam2pk | cmp - "$binary"
  for file in ru.mrs category-ru.mrs ru-lan.txt; do
    hash=$(tar -xOzf "$archive" "rules/$file" | sha256sum)
    grep -Fxq "${hash%% *}  $file" deployment/keenetic/data/checksums.txt
  done
  for file in LICENSE THIRD_PARTY_NOTICES.md; do
    tar -xOzf "$archive" "$file" | cmp - "$file"
  done
  echo "Verified $stem"
done
