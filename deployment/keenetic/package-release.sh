#!/usr/bin/env bash
# Run from a clean checkout after preparing rules and compressed assets.
set -euo pipefail
export LC_ALL=C CGO_ENABLED=0 GOFLAGS= GOEXPERIMENT= GOTOOLCHAIN=local
[[ $RELEASE_TAG =~ ^(v|preview-)[0-9]+[.][0-9]+[.][0-9]+$ ]]
# Also guard direct packaging and changes made after CI's generation step.
go run ./internal/web/pack -dir internal/web -check
mkdir dist
cp LICENSE THIRD_PARTY_NOTICES.md dist/
flags="-s -w"
if [[ "$RELEASE_TAG" == v* ]]; then
  key=$(cat signing/ed25519.pub)
  [[ $key =~ ^MCowBQYDK2VwAyEA[A-Za-z0-9+/]{43}=$ ]]
  flags+=" -X beam2pk/internal/update.releaseRepo=$GITHUB_REPOSITORY -X beam2pk/internal/update.releaseKey=$key"
  flags+=" -X beam2pk/internal/update.buildTag=$RELEASE_TAG -X beam2pk/internal/web.Version=${RELEASE_TAG#v}"
else
  flags+=" -X beam2pk/internal/web.Version=${RELEASE_TAG#preview-}-preview"
fi
sed "s|^REPO=.*|REPO=\${REPO:-$GITHUB_REPOSITORY}|" install.sh >dist/install.sh
for arch in arm64 mipsle mips arm; do
  stem="beam2pk-linux-$arch"
  GOOS=linux GOARCH="$arch" GOMIPS=softfloat GOARM=7 go build -trimpath -buildvcs=false \
    -ldflags="$flags" \
    -o "dist/$stem" ./cmd/beam2pk
  go run ./cmd/verify-ui -arch "$arch" "dist/$stem"
  stage=$(mktemp -d)
  trap 'rm -rf -- "$stage"' EXIT
  mkdir -p "$stage/rules"
  cp "dist/$stem" "$stage/beam2pk"
  cp deployment/keenetic/{start-local.sh,start-lab.sh,setup-home.sh,S99beam2pk,beam2pk-share.sh,zz-beam2pk-tun.sh} "$stage/"
  cp docs/{keenetic-lab.md,install.md,wireguard.md,smart-vpn.md} "$stage/"
  cp docs/router-local.md "$stage/README.md"
  cp LICENSE THIRD_PARTY_NOTICES.md "$stage/"
  cp bin/rules/{ru,category-ru}.mrs "$stage/rules/"
  cp deployment/keenetic/data/ru-lan.txt "$stage/rules/"
  # Fixed metadata and no gzip timestamp. A second build for the tag must
  # produce the same bytes as the candidate reviewed before signing.
  pack=(tar --format=ustar --mtime=@0 --owner=0 --group=0 --numeric-owner -C "$stage")
  "${pack[@]}" --mode=0700 -cf "dist/$stem.tar" beam2pk start-local.sh start-lab.sh setup-home.sh S99beam2pk beam2pk-share.sh zz-beam2pk-tun.sh
  "${pack[@]}" --mode=0600 -rf "dist/$stem.tar" keenetic-lab.md install.md README.md wireguard.md smart-vpn.md LICENSE THIRD_PARTY_NOTICES.md \
    rules/ru.mrs rules/category-ru.mrs rules/ru-lan.txt
  gzip -n "dist/$stem.tar"
  rm -rf -- "$stage"
  trap - EXIT
done
bash deployment/keenetic/pin-installer.sh dist "$GITHUB_REPOSITORY" "$RELEASE_TAG"
(cd dist
  printf '# Beam2PK %s %s\n' "$GITHUB_REPOSITORY" "$RELEASE_TAG" > checksums.txt
  sha256sum beam2pk-linux-* install.sh >>checksums.txt
)
bash tests/install-release.sh dist "$GITHUB_REPOSITORY" "$RELEASE_TAG"
