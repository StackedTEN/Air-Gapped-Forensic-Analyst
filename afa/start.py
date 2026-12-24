"""What `Start-AFA.cmd`, `start-afa.sh` and `Start-AFA.command` run once they have found Python. It says in plain words what is missing, offers to put it in, and starts the console with its page.

Only the standard library is used here, and `afa` itself is not imported, because its parts may be what is missing. So the
start files run this file by its path.
"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
NEEDS = ["typer", "rich", "requests", "fastapi", "uvicorn"] + (["tzdata"] if sys.platform == "win32" else [])
OLDEST = (3, 10)
# "-m" would look for modules in the folder it is started from first, which may be anybody's
RUN = "import sys; sys.path = [p for p in sys.path if p]; from afa.cli import app; app(prog_name='afa')"


def own_python(folder: Path = HERE) -> Path:
    return folder / ".venv" / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")


def missing() -> list[str]:
    return [n for n in NEEDS if importlib.util.find_spec(n) is None]


def works(python: Path) -> bool:
    """Can this Python take new parts?"""
    try:
        return python.exists() and subprocess.call([str(python), "-m", "pip", "--version"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0
    except OSError:
        return False


def put_in(folder: Path = HERE) -> bool:
    """The parts AFA needs, into a folder of its own beside it. Nothing else on this computer changes."""
    python = own_python(folder)
    if not works(python):                   # not there, or left half made by an earlier try
        print("  Making a folder for them (.venv) ...", flush=True)
        # the interpreter behind this one: it may be the broken folder's own
        base = getattr(sys, "_base_executable", "") or sys.executable
        if subprocess.call([base, "-m", "venv", "--clear", str(folder / ".venv")]) or not works(python):
            print("\n  That did not work. On Debian and Ubuntu the package python3-venv may be missing.")
            return False
    print("  Downloading them ...", flush=True)
    return subprocess.call([str(python), "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "-r", str(folder / "requirements.txt")]) == 0


def main(args: list[str], ask=input) -> int:
    if sys.version_info < OLDEST:
        print(f"\n  AFA needs Python {OLDEST[0]}.{OLDEST[1]} or newer. This computer started {sys.version.split()[0]}.\n  Get a newer one from python.org, then start this again.\n")
        return 1
    python = sys.executable
    if gone := missing():
        print(f"\n  AFA is written in Python, and {len(gone)} part(s) it needs are not here yet: {', '.join(gone)}.\n"
              "  They are free, and come from the Python Package Index (pypi.org). This is the only time AFA needs the internet.\n"
              "  They go into the folder .venv beside AFA. No evidence is involved.\n")
        try:
            yes = ask("  Download them now? [y/n] ").strip().lower() in ("y", "yes")
        except EOFError:
            yes = False
        if not yes:
            print("\n  Nothing was downloaded. For a computer without internet, prepare AFA on one that has it and runs the same system,\n  then bring the whole folder over, .venv included.\n")
            return 1
        if not put_in():
            print("\n  They could not be downloaded. Check the internet connection and start this again.\n")
            return 1
        python = str(own_python())
    env = {**os.environ, "PYTHONPATH": os.pathsep.join([str(HERE)] + [p for p in [os.environ.get("PYTHONPATH", "")] if p])}
    # what the button collects goes beside AFA, unless somebody says otherwise; other paths mean what they mean where they were typed
    out = [] if "--out" in args or any(a.startswith("--out=") for a in args) else ["--out", str(HERE / "afa-collections")]
    try:
        return subprocess.call([python, "-c", RUN, "gui", "--open", *out, *args], env=env)
    except KeyboardInterrupt:           # how a person stops it
        return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
