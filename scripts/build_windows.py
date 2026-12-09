"""Build the portable Windows GUI executable."""

from pathlib import Path
import subprocess
import sys


def main() -> None:
    if sys.platform != "win32":
        raise SystemExit("Build the Windows executable on Windows.")
    root = Path(__file__).resolve().parents[1]
    subprocess.run([
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean",
        "--distpath", str(root / "release"),
        "--workpath", str(root / "build" / "pyinstaller-windows"),
        str(root / "IIS2Bleed-Radar.spec"),
    ], cwd=root, check=True)
    print(root / "release" / "IIS2Bleed Radar.exe")


if __name__ == "__main__":
    main()
