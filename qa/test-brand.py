#!/usr/bin/env python3
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
LEGACY = re.compile(b"sp" + b"lit[ _-]*" + b"wire", re.IGNORECASE)

def scan(directory):
    checked = 0
    for item in directory.rglob("*"):
        relative = item.relative_to(directory)
        if directory == ROOT and relative.parts[0] in (".git", "target", "dist"):
            continue
        assert not LEGACY.search(str(relative).encode()), relative
        if item.is_file() and not item.is_symlink():
            assert not LEGACY.search(item.read_bytes()), relative
            checked += 1
    return checked

deb = ROOT / "dist/spodpi_0.1.0-1_amd64.deb"
image = ROOT / "dist/Spodpi-x86_64.AppImage"
assert not LEGACY.search(deb.name.encode())
assert not LEGACY.search(image.name.encode())
with tempfile.TemporaryDirectory(prefix="spodpi-brand-") as folder:
    work = Path(folder)
    for name in ("control", "data"):
        destination = work / name
        destination.mkdir()
        tarball = subprocess.check_output(["ar", "p", deb, name + ".tar.xz"])
        subprocess.run(["tar", "-xJ", "-C", destination], input=tarball, check=True)
    subprocess.run([image, "--appimage-extract"], cwd=work, check=True, stdout=subprocess.DEVNULL)
    print(f"Debian control and payload files checked: {scan(work / 'control') + scan(work / 'data')}", flush=True)
    print(f"AppImage payload files checked: {scan(work / 'squashfs-root')}", flush=True)
print(f"Project source and QA artifacts checked: {scan(ROOT)}", flush=True)
