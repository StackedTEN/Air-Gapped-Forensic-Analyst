"""AFA's own Linux collector over SSH, with the workstation's own `ssh` (plan, v3.4 item 2).

One connection brings everything back. The script travels inside the command, `ssh -tt` gives the remote side a terminal, and what
the script writes comes back through it. So the questions (is this the host's key, the password, sudo's password) are asked and
answered at the operator's own terminal. AFA is not asked, sees no answer, and keeps none.

What is fixed here and cannot be changed by the workstation's ssh settings: an unknown host key is asked about and a changed one
ends the run, nothing is forwarded, and no other connection is reused or left open. Nothing is written on the host.

The text before the stream comes from the host, so control characters are taken out of it before it is shown.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "collector" / "afa-collect-linux.sh"
MAGIC = b"AFA-LINUX 1 "
MOST = 4 << 30                                  # bytes that are taken from a host
ASKS = "sudo on this host asks for the password of %u: "
_TARGET = re.compile(r"(?:[A-Za-z_][A-Za-z0-9_.-]{0,63}@)?(?:[A-Za-z0-9][A-Za-z0-9_.-]{0,252}|[0-9A-Fa-f:]{2,45})")
FIXED = ["-tt", "-e", "none", "-o", "StrictHostKeyChecking=ask", "-o", "UserKnownHostsFile=~/.ssh/known_hosts", "-o", "VerifyHostKeyDNS=no", "-o", "NoHostAuthenticationForLocalhost=no", "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no", "-o", "ForwardX11=no",
         "-o", "PermitLocalCommand=no", "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ConnectTimeout=30", "-o", "ServerAliveInterval=20", "-o", "ServerAliveCountMax=6"]


class Refused(Exception):
    """The run was not started, or brought nothing."""


def remote(script: bytes, days: int, sudo: bool = True) -> str:
    """The one command the host runs. The script is in it, so nothing is copied there. sudo gets it as its input and asks at the terminal."""
    text = base64.b64encode(script).decode()
    ask = f'elif command -v sudo >/dev/null; then set -- sudo -p "{ASKS}" sh -s {days}; ' if sudo else ""
    inner = (f'set -- sh -s {days}; if [ "$(id -u)" = 0 ]; then :; {ask}else echo "AFA: collecting without root. Much of this host cannot be read that way."; fi; '
             f'if command -v base64 >/dev/null; then printf %s {text} | base64 -d | "$@" | cat; else echo "AFA: this host has no base64. Copy the script there and run it."; fi')
    return f"sh -c {shlex.quote(inner)}"


def command(target: str, days: int = 30, port: int = 0, identity: str = "", sudo: bool = True, script: bytes | None = None) -> list[str]:
    if not _TARGET.fullmatch(target or ""):
        raise Refused("the host has to be a name or an address, with an account before it if it needs one: admin@web-01")
    if not 1 <= days <= 3650 or not 0 <= port <= 65535:
        raise Refused("the days go from 1 to 3650, and the port from 1 to 65535")
    if identity and not Path(identity).is_file():
        raise Refused(f"there is no key file {identity}")
    return ["ssh", *FIXED, *(["-p", str(port)] if port else []), *(["-i", str(Path(identity).resolve()), "-o", "IdentitiesOnly=yes"] if identity else []), "--", target,
            remote(script if script is not None else SCRIPT.read_bytes(), days, sudo)]


def _shown(data: bytes) -> str:
    """The host's own words, without anything that moves a cursor or colours a terminal."""
    return "".join(c for c in data.decode("utf-8", "replace") if c.isprintable() or c in "\r\n\t")


def take(source, target, say) -> tuple[bool, str]:
    """Copies the stream from the connection into the file: (it came to its last line, the SHA-256). What comes before it is said."""
    held, begun, told, size, digest, tail = b"", False, 0, 0, hashlib.sha256(), b""
    while data := source.read1(1 << 16):
        if not begun:
            held += data
            at = held.find(MAGIC)
            if at < 0:                      # keep what could be the beginning of the first line, and show the rest
                keep = next((n for n in range(min(len(MAGIC) - 1, len(held)), 0, -1) if held.endswith(MAGIC[:n])), 0)
                ready, held = held[:len(held) - keep], held[len(held) - keep:]
                if told < 65536:
                    say(_shown(ready))
                told += len(ready)
                continue
            say(_shown(held[:at]))
            data, begun = held[at:], True
        size += len(data)
        if size > MOST:
            raise Refused(f"the host sent more than {MOST >> 30} GB, so the run was ended")
        target.write(data)
        digest.update(data)
        tail = (tail + data)[-200:]
    if not begun:
        say(_shown(held))
        raise Refused("nothing was collected: the connection ended before the script began")
    return re.search(rb"\nZ [0-9]{1,9}\r?\n", tail) is not None, digest.hexdigest().upper()


def collect(target: str, out: Path, days: int = 30, port: int = 0, identity: str = "", sudo: bool = True, say=None, extra: list[str] | None = None) -> dict:
    """Collects one host: {file, sha256, whole}. An unfinished stream is kept under a name that says so. `extra` is for tests."""
    say = say or (lambda t: (sys.stdout.write(t), sys.stdout.flush()))
    line = command(target, days, port, identity, sudo)
    if not shutil.which("ssh"):
        raise Refused("this computer has no ssh. On Windows it is an optional feature called OpenSSH Client")
    out = Path(out)
    if out.suffix != ".afa":
        raise Refused("the file's name has to end in .afa")
    part = out.with_name(out.stem + "-not-finished.afa")
    for p in (out, part):
        if p.exists():
            raise Refused(f"{p} is there already, and nothing is written over")
    out.parent.mkdir(parents=True, exist_ok=True)
    if extra:
        line[1:1] = extra                   # ssh takes the first value it is given
    f = os.fdopen(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600), "wb")
    whole, digest, p = False, "", None
    try:
        with f:
            p = subprocess.Popen(line, stdout=subprocess.PIPE)
            whole, digest = take(p.stdout, f, say)
    finally:
        if p:
            p.stdout.close()
            if p.poll() is None and not whole:
                p.terminate()
            p.wait()
        if not part.stat().st_size:
            part.unlink()
    if whole:
        part.rename(out)
    return {"file": str(out if whole else part), "sha256": digest, "whole": whole}
