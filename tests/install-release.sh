#!/usr/bin/env bash
# Validate the exact release files without running a router binary.
set -euo pipefail
export LC_ALL=C
dest=${1:-bin/release}
[[ $# -le 1 || $# == 3 ]]
expected=(
  beam2pk start-local.sh start-lab.sh setup-home.sh S99beam2pk
  keenetic-lab.md install.md README.md wireguard.md smart-vpn.md beam2pk-share.sh zz-beam2pk-tun.sh
  LICENSE THIRD_PARTY_NOTICES.md rules/ru.mrs rules/category-ru.mrs rules/ru-lan.txt
)
(cd "$dest" && sha256sum -c checksums.txt)
bash -n "$dest/install.sh"
if [[ $# == 3 ]]; then
  # Exercise only the pin lookup, never the main router installation.
  source <(sed -n '/^pinned_release(){/,/^}/p' "$dest/install.sh")
  arch=unsupported
  pinned_release
  [[ $pinned_repo == "$2" && $pinned_tag == "$3" && -z $pinned_sha ]]
fi
architectures=(arm64 mipsle mips arm)
if [[ $# == 1 && ${BEAM2PK_LOCAL_ARM64_ONLY:-} == 1 && "$dest" == bin/rc1-isolated/bundle-* ]]; then
  architectures=(arm64)
fi
for arch in "${architectures[@]}"; do
  stem=beam2pk-linux-$arch
  binary=$dest/$stem
  archive=$binary.tar.gz
  if [[ $# == 3 ]]; then
    pinned_release
    actual_sum=$(sha256sum "$archive")
    [[ $pinned_repo == "$2" && $pinned_tag == "$3" && $pinned_sha == "${actual_sum%% *}" ]]
  fi
  for file in "$stem" "$stem.tar.gz" install.sh; do
    awk -v file="$file" 'NF==2 && ($2==file || $2=="*"file) {n++} END{exit n!=1}' "$dest/checksums.txt"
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
  for file in beam2pk-share.sh zz-beam2pk-tun.sh; do
    tar -xOzf "$archive" "$file" | cmp - "deployment/keenetic/$file"
  done
  tar -xOzf "$archive" smart-vpn.md | cmp - docs/smart-vpn.md
  for file in LICENSE THIRD_PARTY_NOTICES.md; do
    tar -xOzf "$archive" "$file" | cmp - "$file"
  done
  echo "Verified $stem"
done
