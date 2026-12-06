#!/bin/sh
set -eu

if [ "$#" -ne 5 ]; then
    printf '%s\n' 'Kullanım: sh qa/soak.sh DAKİKA ÇIKTI_DİZİNİ NFQWS_SHA256 HEDEF_ALAN KONTROL_ALANI' >&2
    exit 2
fi
minutes=$1
out=$2
expected_hash=$3
target=$4
control=$5
case "$minutes" in [3-5][0-9]|60) ;; *) exit 2;; esac
case "$expected_hash" in *[!0-9a-f]*) exit 2;; esac
[ "${#expected_hash}" -eq 64 ] && [ "$target" != "$control" ] && [ "$(id -u)" -ne 0 ] || exit 2

qa_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
umask 077
mkdir -- "$out"

daemon_pid() {
    systemctl show spodpi-daemon.service -p MainPID --value
}

engine_pid() {
    pgrep -P "$1" -x nfqws
}

socket_queue() {
    sudo -n awk '$1 == 42147 { found=1 } END { exit !found }' /proc/net/netfilter/nfnetlink_queue
}

collect_failure() {
    sh "$qa_dir/field.sh" diagnose > "$out/teshis.txt" 2>&1 || :
    sudo -n nft list table inet spodpi_dpi > "$out/nft.txt" 2>&1 || :
    ip route show default > "$out/route.txt" 2>&1 || :
}

fail() {
    printf '%s\n' "$1" | tee "$out/sonuc.txt" >&2
    collect_failure
    exit 1
}

daemon=$(daemon_pid)
engine=$(engine_pid "$daemon") || fail 'Etkin daemon altında bir nfqws süreci bulunamadı.'
actual_hash=$(sudo -n sha256sum -- "/proc/$engine/exe") || fail 'Çalışan motorun SHA-256 değeri okunamadı.'
[ "${actual_hash%% *}" = "$expected_hash" ] || fail 'Çalışan motorun SHA-256 değeri beklenen değerle eşleşmedi.'
socket_queue || fail 'Etkin Zapret NFQUEUE 42147 bulunamadı veya sudo erişimi yok.'

printf 'epoch\tdaemon_pid\tmotor_pid\tdaemon_rss_kib\tmotor_rss_kib\tdaemon_fd\tmotor_fd\n' > "$out/kaynak.tsv"
printf 'nfqws_sha256=%s\n' "$expected_hash" > "$out/motor.txt"
start=$(date +%s)
end=$((start + minutes * 60))
trap 'fail "Ölçüm kesildi."' INT TERM HUP

while :; do
    now=$(date +%s)
    [ "$now" -lt "$end" ] || break
    [ "$(daemon_pid)" = "$daemon" ] && [ "$(engine_pid "$daemon")" = "$engine" ] && socket_queue ||
        fail 'Daemon, nfqws veya NFQUEUE çalışma sırasında değişti.'
    daemon_rss=$(awk '$1 == "VmRSS:" {print $2}' "/proc/$daemon/status") || fail 'Daemon RSS değeri okunamadı.'
    engine_rss=$(awk '$1 == "VmRSS:" {print $2}' "/proc/$engine/status") || fail 'Motor RSS değeri okunamadı.'
    fds=$(sudo -n sh -eu -c 'for pid do
        entries=$(find "/proc/$pid/fd" -mindepth 1 -maxdepth 1 -printf .)
        printf "%s\n" "${#entries}"
    done' sh "$daemon" "$engine") ||
        fail 'Dosya tanıtıcıları okunamadı.'
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$now" "$daemon" "$engine" "$daemon_rss" "$engine_rss" \
        "$(printf '%s\n' "$fds" | sed -n '1p')" "$(printf '%s\n' "$fds" | sed -n '2p')" >> "$out/kaynak.tsv"
    sh "$qa_dir/field.sh" https "$now" "$target" "$control" >> "$out/https.log" 2>> "$out/curl-hatalari.log" ||
        fail 'HTTPS ölçümü başlatılamadı.'
    delay=$((now + 60 - $(date +%s)))
    [ "$delay" -le 0 ] || sleep "$delay"
done

[ "$(daemon_pid)" = "$daemon" ] && [ "$(engine_pid "$daemon")" = "$engine" ] && socket_queue ||
    fail 'Ölçümün sonunda daemon veya nfqws sürekliliği doğrulanamadı.'
if awk -v target="$target" -v control="$control" -v minimum="$minutes" '
    { total[$2]++ }
    $3 ~ /^http=([23][0-9][0-9]|401|403|404|405|429)$/ && $6 == "verify=0" && $7 == "curl_exit=0" { ok[$2]++ }
    END {
        domains[1] = target
        domains[2] = control
        for (i = 1; i <= 2; i++) {
            d = domains[i]
            printf "%s %d/%d doğrulanmış HTTPS yanıtı\n", d, ok[d], total[d]
            if (total[d] < minimum || 100 * ok[d] < 95 * total[d]) failed = 1
        }
        exit failed
    }
' "$out/https.log" > "$out/sonuc.txt"; then
    cat "$out/sonuc.txt"
else
    cat "$out/sonuc.txt" >&2
    collect_failure
    exit 1
fi
