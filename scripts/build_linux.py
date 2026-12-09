"""Build a portable Linux archive on Linux."""

import io
from pathlib import Path
import platform
import subprocess
import sys
import tarfile


def main() -> None:
    if not sys.platform.startswith("linux"):
        raise SystemExit("Build the Linux archive on Linux.")
    root = Path(__file__).resolve().parents[1]
    binary = root / "build" / "linux-dist" / "IIS2Bleed-Radar"
    release = root / "release" / f"IIS2Bleed-Radar-linux-{platform.machine().lower()}.tar.gz"
    subprocess.run([
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onefile",
        "--name", binary.name, "--collect-data", "iis2bleed_radar",
        "--paths", str(root), "--distpath", str(binary.parent),
        "--workpath", str(root / "build" / "pyinstaller-linux"),
        "--specpath", str(root / "build" / "pyinstaller-linux"),
        str(root / "run_radar.py"),
    ], cwd=root, check=True)
    release.parent.mkdir(exist_ok=True)
    instructions = (
        "IIS2Bleed Radar for Linux\n\n"
        "Extract this archive, then run ./IIS2Bleed-Radar in a desktop session.\n"
        "No Python installation is required.\n"
    ).encode("utf-8")
    with tarfile.open(release, "w:gz") as archive:
        archive.add(binary, arcname=binary.name)
        archive.add(root / "iis2bleed_radar" / "app-icon.png", arcname="app-icon.png")
        info = tarfile.TarInfo("README-linux.txt")
        info.size = len(instructions)
        info.mode = 0o644
        archive.addfile(info, io.BytesIO(instructions))
    print(release)


if __name__ == "__main__":
    main()
