#!/usr/bin/env bash
# Bind the published installer to this release before checksumming install.sh.
set -euo pipefail
export LC_ALL=C
[[ $# == 3 ]] || { echo 'Usage: pin-installer.sh DIST OWNER/REPO TAG' >&2; exit 1; }
repo=$2
tag=$3
[[ $repo =~ ^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$ ]] ||
  { echo 'Invalid repository' >&2; exit 1; }
[[ $tag =~ ^(v|preview-)(0|[1-9][0-9]{0,7})\.(0|[1-9][0-9]{0,7})\.(0|[1-9][0-9]{0,7})$ ]] ||
  { echo 'Invalid tag' >&2; exit 1; }
cd -- "$1"
[[ -f install.sh && ! -L install.sh ]]
tmp=$(mktemp .pin-installer.XXXXXXXX)
trap 'rm -f -- "$tmp"' EXIT
marker=0
while IFS= read -r line || [[ -n $line ]]; do
  if [[ $line != ' # RELEASE_PINS' ]]; then
    printf '%s\n' "$line"
    continue
  fi
  ((++marker))
  printf " pinned_tag='%s'\n pinned_repo='%s'\n" "$tag" "$repo"
  printf '%s\n' ' case "$arch" in'
  for arch in arm64 mipsle mips arm; do
    archive="beam2pk-linux-$arch.tar.gz"
    [[ -s $archive && -f $archive && ! -L $archive ]]
    sum=$(sha256sum "$archive")
    digest=${sum%% *}
    [[ $digest =~ ^[0-9a-f]{64}$ ]]
    printf "  %s) pinned_sha='%s' ;;\n" "$arch" "$digest"
  done
  printf '%s\n' ' esac'
done <install.sh >"$tmp"
[[ $marker == 1 ]] || { echo 'Expected exactly one RELEASE_PINS marker' >&2; exit 1; }
sh -n "$tmp"
chmod --reference=install.sh "$tmp"
mv -f -- "$tmp" install.sh
