#!/bin/sh
set -eu

usage() {
    printf '%s\n' 'Kullanım: sh qa/field.sh backup DİZİN | status | https ETİKET ALAN... | socks PORT ALAN... | observe HEDEF_IP KONTROL_IP | dns ARAYÜZ | disarm | diagnose' >&2
    exit 2
}

backup() (
    umask 077
    mkdir -- "$1"
    cp -a -- /etc/resolv.conf "$1/resolv.conf.node"
    cp -L -- /etc/resolv.conf "$1/resolv.conf.content"
    sudo nft list ruleset > "$1/nft.txt"
    ip -4 rule show > "$1/rules-v4.txt"
    ip -6 rule show > "$1/rules-v6.txt"
    if command -v resolvectl >/dev/null; then resolvectl status > "$1/resolved.txt" 2>&1 || :; fi
    if command -v nmcli >/dev/null; then
        nmcli -f GENERAL.DEVICE,IP4.DNS,IP6.DNS device show > "$1/networkmanager-dns.txt" 2>&1 || :
    fi
    printf 'Yerel anlık görüntü: %s\n' "$1"
)

probe() {
    label=$1
    proxy=$2
    shift 2
    test "$#" -gt 0 || usage
    for domain do
        case "$domain" in
            *[!A-Za-z0-9.-]*|.*|*..*|*.) usage;;
            *.*) ;;
            *) usage;;
        esac
        result=0
        if [ -n "$proxy" ]; then
            stats=$(curl -q --silent --show-error --head --connect-timeout 5 --max-time 15 \
                --noproxy '' --proxy "$proxy" --output /dev/null \
                --write-out 'http=%{http_code} connect=%{time_connect} tls=%{time_appconnect} verify=%{ssl_verify_result}' \
                "https://$domain/") || result=$?
        else
            stats=$(curl -q --silent --show-error --head --connect-timeout 5 --max-time 15 \
                --noproxy '*' --output /dev/null \
                --write-out 'http=%{http_code} connect=%{time_connect} tls=%{time_appconnect} verify=%{ssl_verify_result}' \
                "https://$domain/") || result=$?
        fi
        printf '%s %s %s curl_exit=%s\n' "$label" "$domain" "$stats" "$result"
    done
}

observe() (
    target=$(python3 -c 'import ipaddress, sys; print(ipaddress.ip_address(sys.argv[1]))' "$1")
    control=$(python3 -c 'import ipaddress, sys; print(ipaddress.ip_address(sys.argv[1]))' "$2")
    [ "$target" != "$control" ] || { printf '%s\n' 'Hedef ve kontrol IP adresleri farklı olmalı.' >&2; exit 2; }
    case "$target" in *:*) target_family=ip6;; *) target_family=ip;; esac
    case "$control" in *:*) control_family=ip6;; *) control_family=ip;; esac
    sudo nft -f - <<RULES
create table inet spodpi_field
add chain inet spodpi_field output { type filter hook output priority 10; policy accept; }
add rule inet spodpi_field output $target_family daddr $target counter comment "target"
add rule inet spodpi_field output $target_family daddr $target meta mark & 0x00200000 != 0 counter comment "target-marked"
add rule inet spodpi_field output $control_family daddr $control counter comment "control"
add rule inet spodpi_field output $control_family daddr $control meta mark & 0x00200000 != 0 counter comment "control-marked"
RULES
    trap 'sudo nft delete table inet spodpi_field' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    printf '%s\n' 'İkinci terminalde bağlantıları kurun. Sayaçları göstermek ve kaldırmak için Enter.'
    read -r ignored
    sudo nft list table inet spodpi_field
)

[ "$#" -gt 0 ] || usage
case "$1" in
    backup) [ "$#" -eq 2 ] || usage; backup "$2";;
    status)
        systemctl show spodpi-daemon.service -p LoadState -p ActiveState -p SubState -p MainPID
        sudo nft list tables | awk '$3 ~ /^spodpi_/ {print}'
        ip -4 rule show | awk '/lookup 42147/'
        ip -6 rule show | awk '/lookup 42147/'
        ;;
    https) [ "$#" -ge 3 ] || usage; label=$2; shift 2; probe "$label" "" "$@";;
    socks)
        [ "$#" -ge 3 ] || usage
        port=$2
        case "$port" in ''|*[!0-9]*) usage;; esac
        [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || usage
        shift 2
        probe SOCKS "socks5h://127.0.0.1:$port" "$@"
        ;;
    observe) [ "$#" -eq 3 ] || usage; observe "$2" "$3";;
    dns)
        [ "$#" -eq 2 ] || usage
        ip link show dev "$2" >/dev/null
        sudo timeout 25 tcpdump -i "$2" -nn -l -s 512 'port 53 or tcp port 853'
        ;;
    disarm) sudo systemctl stop spodpi-daemon.service;;
    diagnose)
        remaining=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
        if [ -x /usr/lib/spodpi/spodpi-daemon ]; then exec /usr/lib/spodpi/spodpi-daemon --diagnose; fi
        exec "$remaining/target/release/spodpi-daemon" --diagnose
        ;;
    *) usage;;
esac
