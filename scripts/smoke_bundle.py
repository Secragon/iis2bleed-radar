"""Start a frozen GUI offscreen and close it after a short delay."""

import os
from pathlib import Path
import subprocess
import sys


def main() -> None:
    binary = Path(sys.argv[1]).resolve()
    if not binary.is_file():
        raise SystemExit(f"Missing bundle: {binary}")
    env = os.environ.copy()
    env["QT_QPA_PLATFORM"] = "offscreen"
    env["IIS2BLEED_RADAR_SMOKE"] = "1"
    try:
        completed = subprocess.run([str(binary)], env=env, timeout=30, check=False)
    except subprocess.TimeoutExpired as exc:
        raise SystemExit("Bundle did not complete its smoke run") from exc
    if completed.returncode:
        raise SystemExit(f"Bundle exited with {completed.returncode}")


if __name__ == "__main__":
    main()
