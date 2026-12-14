import hashlib
import json
import os
from pathlib import Path
import signal
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from gi.repository import Gio, GLib

BUS = "io.github.spodpi.Spodpi"
IFACE = BUS + "1"
OBJECT = "/io/github/spodpi/Linux"
AUTH = "org.freedesktop.PolicyKit1"
WORK = Path("/run/spodpi-test")
BIN = WORK / "spodpi-daemon"
FIXTURE = (WORK / "mock-motor").read_bytes()
ENGINES = Path("/usr/lib/spodpi/engines")
CONFIG = Path("/etc/spodpi/engines.toml")
XML = """<node><interface name="org.freedesktop.PolicyKit1.Authority">
<method name="CheckAuthorization"><arg type="(sa{sv})" direction="in"/><arg type="s" direction="in"/>
<arg type="a{ss}" direction="in"/><arg type="u" direction="in"/><arg type="s" direction="in"/>
<arg type="(bba{ss})" direction="out"/></method></interface></node>"""

def bus():
    flags = Gio.DBusConnectionFlags
    return Gio.DBusConnection.new_for_address_sync(os.environ["DBUS_SYSTEM_BUS_ADDRESS"],
        flags.AUTHENTICATION_CLIENT | flags.MESSAGE_BUS_CONNECTION, None, None)

def call(client, method, profile=None):
    args = GLib.Variant("(s)", (json.dumps(profile),)) if profile is not None else None
    return client.call_sync(BUS, OBJECT, IFACE, method, args, None, 0, 7000, None).unpack()

def rejected(fn, message):
    try:
        fn()
    except GLib.Error as error:
        print("Expected reply:", error.message, flush=True)
        assert message in error.message, error.message
        return
    raise AssertionError("expected error: " + message)

def run(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT)

def tables():
    return run("nft", "list", "tables").splitlines()

def state(client):
    return json.loads(call(client, "Status")[0])

def set_boot_profile(client, enabled, profile):
    client.call_sync(BUS, OBJECT, IFACE, "SetBootProfile",
                     GLib.Variant("(bs)", (enabled, json.dumps(profile))), None, 0, 7000, None)

def wireguard_roundtrip(client, profile, resolv):
    # This fixture runs inside test-isolated.sh's private mount and network namespaces.
    peer = "qa-wg-peer"
    target = "198.51.100.23"
    def remote(*args):
        return run("ip", "netns", "exec", peer, *args)

    def public(private):
        return subprocess.check_output(["wg", "pubkey"], input=private, text=True).strip()

    def import_config(raw):
        client.call_sync(BUS, OBJECT, IFACE, "SaveWireguardConfig",
                         GLib.Variant("(s)", (raw,)), None, 0, 5000, None)

    before = resolv.read_bytes()
    server_key = WORK / "wg-server.key"
    server_key.touch(mode=0o600)
    server_key.write_text(run("wg", "genkey"))
    private = run("wg", "genkey")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns:
        dns.bind(("127.0.0.17", 53))
        dns.settimeout(0.2)
        done = threading.Event()
        def answer():
            while not done.is_set():
                try:
                    query, address = dns.recvfrom(4096)
                except TimeoutError:
                    continue
                end = query.index(0, 12) + 5
                question = query[12:end]
                record = bytes.fromhex("c00c000100010000003c0004") + socket.inet_aton(target)
                dns.sendto(query[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + question + record, address)

        listener = threading.Thread(target=answer)
        run("ip", "netns", "add", peer)
        listener.start()
        try:
            resolv.write_text("nameserver 127.0.0.17\n")
            run("ip", "link", "add", "qa-uplink", "type", "veth", "peer", "name", "qa-other", "netns", peer)
            run("ip", "addr", "add", "192.0.2.1/24", "dev", "qa-uplink")
            run("ip", "link", "set", "qa-uplink", "up")
            remote("ip", "addr", "add", "192.0.2.2/24", "dev", "qa-other")
            remote("ip", "link", "set", "qa-other", "up")
            run("ip", "route", "add", "default", "via", "192.0.2.2")
            remote("ip", "link", "set", "lo", "up")
            remote("ip", "addr", "add", target + "/32", "dev", "lo")
            remote("ip", "link", "add", "qa-wg", "type", "wireguard")
            remote("wg", "set", "qa-wg", "listen-port", "51820", "private-key", str(server_key),
                   "peer", public(private), "allowed-ips", "10.77.0.2/32")
            remote("ip", "addr", "add", "10.77.0.1/24", "dev", "qa-wg")
            remote("ip", "link", "set", "qa-wg", "up")
            remote("nft", "add", "table", "inet", "test")
            remote("nft", "add", "chain", "inet", "test", "input", "{ type filter hook input priority 0; }")
            remote("nft", "add", "rule", "inet", "test", "input", "iifname", "qa-other", "ip", "daddr", target, "drop")
            config = (f"[Interface]\nPrivateKey={private.strip()}\nAddress=10.77.0.2/32\n"
                      f"[Peer]\nPublicKey={public(server_key.read_text())}\nEndpoint=192.0.2.2:51820\nAllowedIPs={target}/32\n")
            import_config(config)
            assert state(client)["wireguard_imported"]
            assert Path("/var/lib/spodpi/wireguard.conf").stat().st_mode & 0o777 == 0o600
            rejected(lambda: import_config(config.replace("[Peer]", "PostUp=id\n[Peer]")), "yönerge")
            call(client, "Start", {**profile, "wireguard": True})
            assert state(client)["wireguard_active"]
            try:
                run("ping", "-n", "-c", "2", "-W", "2", target)
            except subprocess.CalledProcessError:
                print(run("wg", "show", "spodpi-wg", "transfer"), remote("wg", "show", "qa-wg", "transfer"),
                      run("nft", "list", "table", "inet", "spodpi_wg"),
                      run("nstat", "-az", "TcpExtIPReversePathFilter", "IpInAddrErrors"),
                      run("sysctl", "net.ipv4.conf.all.rp_filter", "net.ipv4.conf.spodpi-wg.rp_filter"), flush=True)
                raise
            assert int(run("wg", "show", "spodpi-wg", "latest-handshakes").split()[1]) > 0
            rejected(lambda: call(client, "RemoveWireguardConfig"), "durdurun")
            call(client, "Stop")
            call(client, "RemoveWireguardConfig")
            assert not state(client)["wireguard_imported"]
            assert "table inet spodpi_wg" not in tables()
            print("WireGuard: imported profile, encrypted peer handshake, tunneled ping and cleanup verified", flush=True)
        finally:
            done.set()
            listener.join()
            resolv.write_bytes(before)
            run("ip", "netns", "delete", peer)
            server_key.unlink()

def user_case(mode):
    subprocess.run(["setpriv", "--reuid", "1000", "--regid", "1000", "--clear-groups",
                    sys.executable, __file__, mode], check=True)

def bus_call(client, method, name):
    data = (name, 0) if method == "RequestName" else (name,)
    signature = "(su)" if method == "RequestName" else "(s)"
    return client.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                            method, GLib.Variant(signature, data), None, 0, 5000, None).unpack()

def install(engine, data):
    binary = ENGINES / engine
    binary.write_bytes(data)
    binary.chmod(0o755)

def pins(bad=False, application_motor=FIXTURE):
    digest = hashlib.sha256(FIXTURE).hexdigest()
    application_digest = hashlib.sha256(application_motor).hexdigest()
    CONFIG.write_text(f'[nfqws]\nversion="test"\nsha256="{digest}"\n'
                      f'[ciadpi]\nversion="test"\nsha256="{("0"*64) if bad else application_digest}"\n')

def start_daemon(client):
    child = subprocess.Popen([BIN], stdout=subprocess.DEVNULL)
    for _ in range(50):
        if child.poll() is not None:
            raise AssertionError(f"daemon exited {child.returncode}")
        try:
            if call(client, "ProtocolVersion") == (1,):
                return child
        except GLib.Error:
            time.sleep(.1)
    raise AssertionError("daemon IPC was not ready")

def sample(pid):
    info = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()
    rss = int(Path(f"/proc/{pid}/statm").read_text().split()[1]) * os.sysconf("SC_PAGE_SIZE") // 1024
    return rss, int(info[11]) + int(info[12]), len(list(Path(f"/proc/{pid}/fd").iterdir()))

profile = {"engine": "bye_dpi", "services": [], "domains": ["target.example"]}
if sys.argv[1:] == ["unprivileged"]:
    rejected(lambda: call(bus(), "Start", profile), "polkit")
    rejected(lambda: set_boot_profile(bus(), True, profile), "polkit")
    sys.exit(0)
if sys.argv[1:] == ["non-owner"]:
    client = bus()
    assert state(client)["active"] and not state(client)["can_stop"]
    rejected(lambda: call(client, "Stop"), "başka")
    rejected(lambda: call(client, "StartAtBoot"), "root")
    sys.exit(0)
if sys.argv[1:] == ["save-boot"]:
    set_boot_profile(bus(), True, profile)
    sys.exit(0)
if sys.argv[1:] == ["stop-boot"]:
    client = bus()
    assert state(client)["active"] and state(client)["can_stop"]
    call(client, "Stop")
    sys.exit(0)

decision = "deny"
authority = bus()
node = Gio.DBusNodeInfo.new_for_xml(XML)

def authorize(_connection, _sender, _object, _interface, _method, params, invocation):
    subject, action, _, flags, _ = params.unpack()
    assert subject[0] == "system-bus-name" and subject[1]["name"].startswith(":")
    assert action == BUS + ".manage" and flags == 1
    details = {"polkit.dismissed": "true"} if decision == "cancel" else {}
    invocation.return_value(GLib.Variant("((bba{ss}))", ((decision == "allow", False, details),)))

authority.register_object("/org/freedesktop/PolicyKit1/Authority", node.interfaces[0], authorize, None, None)
authority.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "RequestName",
                    GLib.Variant("(su)", (AUTH, 0)), None, 0, 5000, None)
threading.Thread(target=GLib.MainLoop().run, daemon=True).start()
client = bus()
daemon = start_daemon(client)
try:
    user_case("unprivileged")
    decision = "cancel"
    rejected(lambda: call(client, "Start", profile), "polkit")
    decision = "allow"
    pins()
    rejected(lambda: call(client, "Start", profile), "ciadpi")
    install("ciadpi", FIXTURE)
    pins(bad=True)
    rejected(lambda: call(client, "Start", profile), "SHA-256 uyuşmuyor")
    pins()
    install("ciadpi", FIXTURE + b"\n# changed\n")
    rejected(lambda: call(client, "Start", profile), "SHA-256 uyuşmuyor")
    install("ciadpi", FIXTURE)
    call(client, "Start", profile)
    assert state(client)["active"] and state(client)["proxy_port"] > 0
    call(client, "Stop")
    assert not state(client)["active"]
    print("A03/A07: valid worker activated, missing/changed/wrong digest denied, polkit deny/cancel/allow exercised", flush=True)

    resolv = Path("/etc/resolv.conf")
    resolv.unlink(missing_ok=True)
    resolv.write_text("nameserver 192.0.2.53\n")
    baseline_dns = resolv.read_bytes()
    encrypted = {**profile, "dns": "doh"}
    nm = "org.freedesktop.NetworkManager"
    for has_nm in (False, True):
        if has_nm:
            bus_call(authority, "RequestName", nm)
        rejected(lambda: call(client, "Start", encrypted), "systemd-resolved")
        call(client, "RestoreDns")
        assert resolv.read_bytes() == baseline_dns
        print("A08 fallback:", "NetworkManager alone" if has_nm else "plain resolv.conf",
              "explicit unsupported result; resolver file unchanged", flush=True)
        if has_nm:
            bus_call(authority, "ReleaseName", nm)

    resolved_path = Path("/usr/lib/systemd/systemd-resolved")
    if resolved_path.is_file():
        daemon_resolved = subprocess.Popen([resolved_path], stdout=subprocess.DEVNULL)
        try:
            for _ in range(30):
                if bus_call(client, "NameHasOwner", "org.freedesktop.resolve1") == (True,):
                    break
                time.sleep(.1)
            else:
                raise AssertionError("isolated systemd-resolved did not register")
            initial = run("resolvectl", "dns")
            call(client, "Start", encrypted)
            assert state(client)["dns_active"]
            print("A08 real resolved scope:", run("resolvectl", "dns", "spodpi-dns").strip(), flush=True)
            call(client, "RestoreDns")
            for _ in range(20):
                if run("resolvectl", "dns") == initial:
                    break
                time.sleep(.1)
            assert run("resolvectl", "dns") == initial and resolv.read_bytes() == baseline_dns
            assert state(client)["active"] and not state(client)["dns_active"]
            call(client, "Stop")
            print("A08 actual systemd-resolved returned to the initial DNS state", flush=True)
        finally:
            daemon_resolved.terminate()
            daemon_resolved.wait(timeout=5)
    if shutil.which("wg"):
        wireguard_roundtrip(client, profile, resolv)

    slow_worker = FIXTURE.replace(b"import time", b"import time\ntime.sleep(1)")
    install("ciadpi", slow_worker)
    pins(application_motor=slow_worker)
    selected = {**profile, "dpi_method": "multisplit_sni"}
    starter = threading.Thread(target=lambda: call(bus(), "Start", selected))
    starter.start()
    for _ in range(50):
        if state(client)["activating"]:
            break
        time.sleep(.02)
    else:
        raise AssertionError("Status did not expose pending activation")
    starter.join()
    assert state(client)["active_dpi_method"] == "multisplit_sni"
    call(client, "Stop")
    assert state(client)["active_dpi_method"] is None
    install("ciadpi", FIXTURE)
    pins()

    trend = []
    for cycle in range(36):
        call(client, "Start", profile)
        assert state(client)["active"]
        call(client, "Stop")
        if cycle in (5, 15, 25, 35):
            trend.append(sample(daemon.pid))
    print("A11 samples after 6/16/26/36 cycles [RSS KiB, CPU ticks, FDs]:", trend, flush=True)
    assert len({row[2] for row in trend}) == 1

    install("nfqws", FIXTURE)
    profile["engine"] = "zapret"
    run("nft", "add", "table", "inet", "qa_foreign")
    foreign = run("nft", "list", "table", "inet", "qa_foreign")
    baseline = tables()
    hostlist = Path("/run/spodpi/hosts")
    split = {**profile, "traffic_mode": "split"}
    apps_only = {**split, "domains": [], "applications": True}
    system = {**profile, "traffic_mode": "system", "domains": [], "applications": True}
    call(client, "Start", split)
    assert state(client)["traffic_mode"] == "split" and state(client)["proxy_port"] is None
    assert hostlist.read_bytes() == b"target.example\n"
    assert "--hostlist=/run/spodpi/hosts" in run("ps", "-o", "args=", "--ppid", str(daemon.pid))
    pins(bad=True)
    rejected(lambda: call(client, "Start", {**split, "applications": True}), "SHA-256 uyuşmuyor")
    assert state(client)["traffic_mode"] == "split" and hostlist.is_file()
    broken_worker = b"#!/bin/sh\necho motor-fixture-stderr >&2\nexit 17\n"
    pins(application_motor=broken_worker)
    install("ciadpi", broken_worker)
    rejected(lambda: call(client, "Start", {**split, "applications": True}), "motor-fixture-stderr")
    assert state(client)["active"] and state(client)["proxy_port"] is None
    assert hostlist.read_bytes() == b"target.example\n"
    install("ciadpi", FIXTURE)
    pins()
    call(client, "Start", {**split, "applications": True})
    assert state(client)["proxy_port"] > 0 and hostlist.is_file()
    workers = run("ps", "-o", "args=", "--ppid", str(daemon.pid)).splitlines()
    assert any("ciadpi " in args and "--hosts" not in args for args in workers)
    decision = "deny"
    rejected(lambda: call(client, "Start", system), "polkit")
    decision = "allow"
    assert state(client)["traffic_mode"] == "split" and hostlist.is_file()
    call(client, "Start", apps_only)
    assert state(client)["proxy_port"] > 0 and not hostlist.exists() and tables() == baseline
    call(client, "Start", system)
    assert state(client)["traffic_mode"] == "system" and state(client)["proxy_port"] is None
    assert set(tables()) - set(baseline) == {"table inet spodpi_dpi"} and not hostlist.exists()
    workers = run("ps", "-o", "args=", "--ppid", str(daemon.pid))
    assert "nfqws " in workers and "--hostlist" not in workers and "ciadpi " not in workers
    rejected(lambda: call(client, "Start", {**apps_only, "applications": False}), "En az bir servis")
    assert state(client)["traffic_mode"] == "system" and state(client)["active"]
    assert set(tables()) - set(baseline) == {"table inet spodpi_dpi"} and not hostlist.exists()
    call(client, "Start", split)
    assert state(client)["traffic_mode"] == "split" and hostlist.read_bytes() == b"target.example\n"
    call(client, "Stop")
    assert tables() == baseline and not hostlist.exists()
    print("Scope: services, apps, combined, empty selection, polkit denial, rollback and system-wide mode verified", flush=True)
    for _ in range(2):
        call(client, "Start", profile)
        assert set(tables()) - set(baseline) == {"table inet spodpi_dpi"}
        assert Path("/run/spodpi/hosts").read_bytes() == b"target.example\n"
    call(client, "Stop")
    assert tables() == baseline
    owner = bus()
    call(owner, "Start", profile)
    user_case("non-owner")
    owner.close_sync(None)
    time.sleep(1.6)
    assert set(tables()) - set(baseline) == {"table inet spodpi_dpi"}
    assert state(client)["active"] and state(client)["can_stop"]
    call(client, "Stop")
    assert tables() == baseline
    call(client, "Start", profile)
    daemon.terminate()
    assert daemon.wait(timeout=8) == 0 and tables() == baseline
    print("A06: active profile survived owner disconnect, same UID stopped it, SIGTERM restored nft state", flush=True)

    daemon = start_daemon(client)
    call(client, "Start", profile)
    daemon.kill()
    assert daemon.wait(timeout=8) == -signal.SIGKILL
    assert "table inet spodpi_dpi" in tables()
    subprocess.run([BIN, "--cleanup"], check=True)
    subprocess.run([BIN, "--cleanup"], check=True)
    assert tables() == baseline
    print("A06: repeated ExecStopPost command after SIGKILL restored nft state", flush=True)
    run("nft", "add", "table", "inet", "spodpi_probe")
    run("nft", "add", "chain", "inet", "spodpi_probe", "spodpi_owned")
    daemon = start_daemon(client)
    assert "table inet spodpi_probe" not in tables()
    assert run("nft", "list", "table", "inet", "qa_foreign") == foreign
    print("A06: restart removed owned stale table and preserved foreign table", flush=True)
    call(client, "StartAtBoot")
    assert not state(client)["active"]
    user_case("save-boot")
    assert state(client)["boot_autostart"] and not state(client)["active"]
    daemon.terminate()
    assert daemon.wait(timeout=8) == 0
    daemon = start_daemon(client)
    assert state(client)["boot_autostart"] and not state(client)["active"]
    call(client, "StartAtBoot")
    assert state(client)["active"] and not state(client)["can_stop"]
    user_case("stop-boot")
    set_boot_profile(client, False, profile)
    call(client, "StartAtBoot")
    assert not state(client)["boot_autostart"] and not state(client)["active"]
    print("Boot: polkit protected saving, root started the saved profile, owner stopped it, disable prevented restart", flush=True)
    if (WORK / "gui.py").is_file():
        subprocess.run([sys.executable, WORK / "gui.py"], check=True)
        daemon.terminate()
        assert daemon.wait(timeout=8) == 0
        assert bus_call(client, "NameHasOwner", BUS) == (False,)
        subprocess.run([sys.executable, WORK / "gui.py", "missing-daemon"], check=True)
finally:
    if daemon.poll() is None:
        daemon.terminate()
        daemon.wait(timeout=8)
