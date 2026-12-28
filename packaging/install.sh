#!/bin/sh
set -eu

packaging_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
project_dir=$(dirname -- "$packaging_dir")
release_dir="${SPODPI_RELEASE_DIR:-$project_dir/target/release}"

if [ "$(id -u)" -ne 0 ]; then
    printf '%s\n' 'Kurulum veya kaldırma için bu betiği sudo ile açıkça çalıştırın.' >&2
    exit 1
fi

case "${1:-}" in
    install|daemon)
        install -d -m 0755 /etc/spodpi /usr/lib/spodpi/engines
        install -Dm0755 "$release_dir/spodpi-daemon" /usr/lib/spodpi/spodpi-daemon
        install -Dm0644 "$packaging_dir/systemd/spodpi-daemon.service" /usr/lib/systemd/system/spodpi-daemon.service
        install -Dm0644 "$packaging_dir/systemd/spodpi-boot.service" /usr/lib/systemd/system/spodpi-boot.service
        install -d -m 0755 /usr/lib/systemd/system/multi-user.target.wants
        ln -sfn ../spodpi-boot.service /usr/lib/systemd/system/multi-user.target.wants/spodpi-boot.service
        install -Dm0644 "$packaging_dir/systemd/60-spodpi-wireguard.conf" /usr/lib/sysctl.d/60-spodpi-wireguard.conf
        install -Dm0644 "$packaging_dir/systemd/spodpi.conf" /usr/lib/sysusers.d/spodpi.conf
        install -Dm0644 "$packaging_dir/dbus/io.github.spodpi.Spodpi.conf" /usr/share/dbus-1/system.d/io.github.spodpi.Spodpi.conf
        install -Dm0644 "$packaging_dir/dbus/io.github.spodpi.Spodpi.service" /usr/share/dbus-1/system-services/io.github.spodpi.Spodpi.service
        install -Dm0644 "$packaging_dir/polkit/io.github.spodpi.Spodpi.policy" /usr/share/polkit-1/actions/io.github.spodpi.Spodpi.policy
        if [ "$1" = install ]; then
            install -Dm0755 "$release_dir/spodpi-gui" /usr/bin/spodpi-gui
            ln -sfn spodpi-gui /usr/bin/spodpi
            install -Dm0644 "$packaging_dir/io.github.spodpi.Spodpi.desktop" /usr/share/applications/io.github.spodpi.Spodpi.desktop
            install -Dm0644 "$project_dir/assets/io.github.spodpi.Spodpi.png" /usr/share/icons/hicolor/256x256/apps/io.github.spodpi.Spodpi.png
        fi
        systemd-sysusers /usr/lib/sysusers.d/spodpi.conf
        systemctl daemon-reload
        systemctl enable spodpi-boot.service 2>/dev/null || :
        systemctl reset-failed spodpi-daemon.service spodpi-boot.service 2>/dev/null || :
        if ! systemctl reload dbus.service; then
            printf '%s\n' 'D-Bus ilkesini etkinleştirmek için yeniden başlatma gerekebilir.' >&2
        fi
        if [ "${SPODPI_NO_RESTART:-0}" != "1" ]; then
            if systemctl is-active --quiet spodpi-daemon.service || systemctl is-failed --quiet spodpi-daemon.service; then
                systemctl restart spodpi-daemon.service
            fi
        fi
        if [ "$1" = install ] && pgrep -x spodpi-gui >/dev/null 2>&1; then
            printf '%s\n' 'Not: Arka planda (sistem tepsisinde) açık olan eski Spodpi arayüzünü Çıkış düğmesiyle kapatıp yeniden açın.'
        fi
        ;;
    uninstall)
        systemctl stop spodpi-boot.service 2>/dev/null || :
        systemctl disable spodpi-boot.service 2>/dev/null || :
        systemctl stop spodpi-daemon.service 2>/dev/null || :
        systemctl disable spodpi-daemon.service 2>/dev/null || :
        rm -f /usr/lib/sysctl.d/60-spodpi-wireguard.conf /usr/lib/spodpi/spodpi-daemon /usr/bin/spodpi-gui /usr/bin/spodpi \
            /usr/lib/systemd/system/spodpi-daemon.service /usr/lib/sysusers.d/spodpi.conf \
            /usr/lib/systemd/system/spodpi-boot.service \
            /usr/lib/systemd/system/multi-user.target.wants/spodpi-boot.service \
            /usr/share/dbus-1/system.d/io.github.spodpi.Spodpi.conf \
            /usr/share/dbus-1/system-services/io.github.spodpi.Spodpi.service \
            /usr/share/polkit-1/actions/io.github.spodpi.Spodpi.policy \
            /usr/share/applications/io.github.spodpi.Spodpi.desktop \
            /usr/share/icons/hicolor/256x256/apps/io.github.spodpi.Spodpi.png \
            /usr/share/icons/hicolor/64x64/apps/io.github.spodpi.Spodpi.png
        for directory in /usr/lib/spodpi/engines /usr/lib/spodpi /etc/spodpi; do
            if [ -d "$directory" ]; then
                rmdir "$directory" 2>/dev/null || :
            fi
        done
        systemctl daemon-reload
        if ! systemctl reload dbus.service; then
            printf '%s\n' 'D-Bus ilkesini yenilemek için yeniden başlatma gerekebilir.' >&2
        fi
        ;;
    *)
        printf '%s\n' 'Kullanım: sh packaging/install.sh install|daemon|uninstall' >&2
        exit 2
        ;;
esac
