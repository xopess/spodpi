import os
from pathlib import Path
import subprocess
import sys
import time

work = Path("/run/spodpi-test")
missing_daemon = sys.argv[1:] == ["missing-daemon"]
runtime = work / ("gtk-offline" if missing_daemon else "gtk")
runtime.mkdir(mode=0o700)
os.chown(runtime, 1000, 1000)
base = ["setpriv", "--reuid", "1000", "--regid", "1000", "--clear-groups"]
env = {
    **os.environ, "HOME": str(runtime), "XDG_CONFIG_HOME": str(runtime / "config"),
    "XDG_RUNTIME_DIR": str(runtime), "GTK_A11Y": "none", "GDK_BACKEND": "broadway",
    "BROADWAY_DISPLAY": ":77", "GSK_RENDERER": "cairo", "APPIMAGE_EXTRACT_AND_RUN": "1",
}
exe = work / "spodpi-gui"
image = work / "Spodpi-x86_64.AppImage"
root = subprocess.run([exe, "--spodpi-health"], capture_output=True, text=True)
assert root.returncode != 0 and "root olarak çalıştırılamaz" in root.stderr
print("A07 GUI root:", root.stderr.strip(), f"exit={root.returncode}", flush=True)
server = subprocess.Popen([*base, "gtk4-broadwayd", "-a", "127.0.0.1", ":77"], env=env, stdout=subprocess.DEVNULL)
try:
    for _ in range(20):
        if (runtime / "broadway78.socket").exists():
            break
        time.sleep(.1)
    for path in (exe, image):
        health = subprocess.run([*base, "dbus-run-session", "--", path, "--spodpi-health"],
                                env=env, capture_output=True, text=True, timeout=12)
        assert health.returncode == 0 and "spodpi-health:" in health.stdout, health.stderr
        print("A07/A10 unprivileged GTK health:", path.name, health.stdout.strip(), f"exit={health.returncode}", flush=True)
    if missing_daemon:
        app = subprocess.run([*base, "dbus-run-session", "--", "timeout", "3", image],
                             env=env, capture_output=True, text=True, timeout=12)
        assert app.returncode == 124, app.stderr
        print("A10 without daemon: AppImage window kept running until the test timeout", flush=True)
        sys.exit(0)
    with (work / "monitor.log").open("w") as log:
        monitor = subprocess.Popen(["busctl", "--address=" + env["DBUS_SYSTEM_BUS_ADDRESS"], "monitor",
                                    "io.github.spodpi.Spodpi"], stdout=log, stderr=log)
        try:
            time.sleep(.25)
            app = subprocess.run([*base, "dbus-run-session", "--", "timeout", "4", image],
                                 env=env, capture_output=True, text=True, timeout=12)
            assert app.returncode == 124, app.stderr
        finally:
            monitor.terminate()
            monitor.wait(timeout=3)
    messages = (work / "monitor.log").read_text()
    assert "Member=ProtocolVersion" in messages and "Member=Status" in messages, messages[:700]
    print("A10 AppImage used the independent daemon on the system bus: ProtocolVersion, Status", flush=True)
finally:
    server.terminate()
    server.wait(timeout=5)
