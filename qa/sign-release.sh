#!/bin/sh
set -eu
[ "$#" -eq 4 ] || {
    printf '%s\n' 'Kullanım: sh qa/sign-release.sh ED25519_PEM SÜRÜM MİMARİ APPIMAGE' >&2
    exit 2
}
key=$1
version=$2
architecture=$3
image=$4
case "$architecture" in x86_64|aarch64) ;; *) printf '%s\n' 'Mimari x86_64 veya aarch64 olmalı.' >&2; exit 2;; esac
printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'
asset=$(basename -- "$image")
case "$asset" in *[!A-Za-z0-9._-]*|.AppImage) exit 2;; *.AppImage) ;; *) exit 2;; esac
digest=$(sha256sum -- "$image" | cut -d' ' -f1)
umask 077
manifest="appimage-$architecture.json"
( set -C
  jq -n --arg version "$version" --arg architecture "$architecture" --arg asset "$asset" \
    --arg sha256 "$digest" '{schema: 1, $version, $architecture, $asset, $sha256}' > "$manifest"
)
openssl pkeyutl -sign -rawin -inkey "$key" -in "$manifest" -out "$manifest.sig"
test "$(wc -c < "$manifest.sig")" -eq 64
printf '%s\n' "$manifest" "$manifest.sig" "$image"
