#!/bin/sh
set -eu
project=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
test "$(id -u)" -eq 0
test -x "$project/target/release/spodpi-daemon"
unshare --mount --net --uts --pid --fork --mount-proc --kill-child=SIGKILL -- sh -eu -s -- "$project" <<'ISOLATED'
project=$1
hostname spodpi-qa
mount -t tmpfs -o mode=0755 tmpfs /run
mkdir -m0755 /run/spodpi /run/spodpi-test
for tree in etc usr-lib var-lib; do
    mkdir "/run/spodpi-test/$tree-upper" "/run/spodpi-test/$tree-work"
done
mount -t overlay overlay -o lowerdir=/etc,upperdir=/run/spodpi-test/etc-upper,workdir=/run/spodpi-test/etc-work /etc
mount -t overlay overlay -o lowerdir=/usr/lib,upperdir=/run/spodpi-test/usr-lib-upper,workdir=/run/spodpi-test/usr-lib-work /usr/lib
mount -t overlay overlay -o lowerdir=/var/lib,upperdir=/run/spodpi-test/var-lib-upper,workdir=/run/spodpi-test/var-lib-work /var/lib
if ! getent passwd spodpi >/dev/null; then
    printf '%s\n' 'spodpi:x:65532:65532:Spodpi fixture:/nonexistent:/usr/bin/nologin' >> /etc/passwd
fi
install -d -m0755 /etc/spodpi /usr/lib/spodpi/engines
install -d -m0700 /var/lib/spodpi
mount -t tmpfs -o mode=0755 tmpfs /etc/spodpi
mount -t tmpfs -o mode=0755 tmpfs /usr/lib/spodpi
mount -t tmpfs -o mode=0700 tmpfs /var/lib/spodpi
install -d -m0755 /usr/lib/spodpi/engines
install -m0755 "$project/target/release/spodpi-daemon" /run/spodpi-test/spodpi-daemon
install -m0644 "$project/qa/fixtures/mock-motor" "$project/qa/fixtures/isolated-ipc.py" /run/spodpi-test/
if [ "${SPODPI_QA_GUI:-0}" = 1 ]; then
    install -m0755 "$project/target/release/spodpi-gui" /run/spodpi-test/
    install -m0755 "${SPODPI_QA_APPIMAGE:-$project/dist/Spodpi-x86_64.AppImage}" /run/spodpi-test/Spodpi-x86_64.AppImage
    install -m0644 "$project/qa/fixtures/gui.py" /run/spodpi-test/
fi
cat >/run/spodpi-test/bus.conf <<BUS_XML
<busconfig>
  <type>system</type>
  <listen>unix:path=/run/spodpi-test/dbus.sock</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow user="*"/>
    <allow send_destination="org.freedesktop.DBus"/>
    <allow send_destination="org.freedesktop.PolicyKit1"/>
    <allow send_requested_reply="true" send_type="method_return"/>
    <allow send_requested_reply="true" send_type="error"/>
    <allow receive_sender="*"/>
  </policy>
  <policy user="root">
    <allow own="org.freedesktop.PolicyKit1"/>
    <allow own="org.freedesktop.NetworkManager"/>
    <allow own="org.freedesktop.resolve1"/>
  </policy>
  <include ignore_missing="yes">/usr/share/dbus-1/system.d/org.freedesktop.resolve1.conf</include>
  <include>$project/packaging/dbus/io.github.spodpi.Spodpi.conf</include>
</busconfig>
BUS_XML
ip link set lo up
mkdir -p /run/systemd
export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/spodpi-test/dbus.sock
dbus-daemon --config-file=/run/spodpi-test/bus.conf --nofork &
bus_pid=$!
trap 'kill "$bus_pid" 2>/dev/null || :' EXIT
for i in 1 2 3 4 5; do
    [ ! -S /run/spodpi-test/dbus.sock ] || break
    sleep .2
done
python3 /run/spodpi-test/isolated-ipc.py
ISOLATED
