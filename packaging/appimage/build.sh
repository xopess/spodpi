#!/bin/sh
set -eu

packaging_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
project_dir=$(dirname -- "$packaging_dir")
release_dir="${SPODPI_RELEASE_DIR:-$project_dir/target/release}"
architecture=$(uname -m)
output="${1:-$project_dir/dist/Spodpi-$architecture.AppImage}"
appimagetool="${APPIMAGETOOL:?Doğrulanmış appimagetool dosyasının tam yolunu APPIMAGETOOL ile verin}"
runtime="${APPIMAGE_RUNTIME_FILE:?Doğrulanmış type2-runtime dosyasının tam yolunu APPIMAGE_RUNTIME_FILE ile verin}"

case "$appimagetool" in
    /*) [ -x "$appimagetool" ] ;;
    *) printf '%s\n' 'APPIMAGETOOL mutlak yol olmalı.' >&2; exit 2 ;;
esac
case "$runtime" in
    /*) [ -f "$runtime" ] && [ -r "$runtime" ] ;;
    *) printf '%s\n' 'APPIMAGE_RUNTIME_FILE mutlak yol olmalı.' >&2; exit 2 ;;
esac

stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT HUP INT TERM
appdir="$stage/Spodpi.AppDir"
mkdir -p "$appdir/usr/bin" "$appdir/usr/share/doc/spodpi" "$(dirname -- "$output")"
install -m0755 "$release_dir/spodpi-gui" "$appdir/usr/bin/spodpi-gui"
install -m0644 "$project_dir/LICENSE" "$project_dir/THIRD_PARTY_NOTICES.txt" "$appdir/usr/share/doc/spodpi/"
install -m0644 "$packaging_dir/io.github.spodpi.Spodpi.desktop" "$appdir/io.github.spodpi.Spodpi.desktop"
install -m0644 "$project_dir/assets/io.github.spodpi.Spodpi.png" "$appdir/io.github.spodpi.Spodpi.png"
ln -s io.github.spodpi.Spodpi.png "$appdir/.DirIcon"
glibc_required=$(LC_ALL=C readelf --version-info "$release_dir/spodpi-gui" |
    sed -n 's/.*Name: GLIBC_\([0-9][0-9.]*\) .*/\1/p' | sort -Vu | tail -n 1)
[ -n "$glibc_required" ]
printf '%s\n' '#!/bin/sh' 'set -eu' "required='$glibc_required'" > "$appdir/AppRun"
cat >> "$appdir/AppRun" <<'APP_RUN'
libc=$(getconf GNU_LIBC_VERSION 2>/dev/null || :)
case "$libc" in
    glibc\ *) version=$(printf '%s' "$libc" | cut -d' ' -f2);;
    *) version=0.0;;
esac
major=$(printf '%s' "$version" | cut -d. -f1)
minor=$(printf '%s' "$version" | cut -d. -f2)
required_major=$(printf '%s' "$required" | cut -d. -f1)
required_minor=$(printf '%s' "$required" | cut -d. -f2)
if [ "$major" -lt "$required_major" ] ||
    { [ "$major" -eq "$required_major" ] && [ "$minor" -lt "$required_minor" ]; }; then
    printf 'Spodpi AppImage için glibc %s veya üzeri gerekir. Bulunan: %s. Bu sistem için kaynak koddan paket oluşturun.\n' \
        "$required" "$version" >&2
    exit 78
fi
exec "$(dirname -- "$0")/usr/bin/spodpi-gui" "$@"
APP_RUN
chmod 0755 "$appdir/AppRun"
ARCH="$architecture" APPIMAGE_EXTRACT_AND_RUN=1 "$appimagetool" --runtime-file "$runtime" --no-appstream "$appdir" "$output"
