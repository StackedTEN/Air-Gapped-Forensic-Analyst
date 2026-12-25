"""AFA's own Linux, macOS and ESXi collectors over SSH, with the workstation's own `ssh` (plan, v3.4 item 2, v3.5 and v3.6).

One connection brings everything back. The script travels inside the command, `ssh -tt` gives the remote side a terminal, and what
the script writes comes back through it. So the questions (is this the host's key, the password, sudo's password) are asked and
answered at the operator's own terminal. AFA is not asked, sees no answer, and keeps none.

What is fixed here comes before the workstation's own ssh settings: an unknown host key is asked about and a changed one ends the
run, no port, agent or Kerberos ticket is forwarded, and no other connection is reused or left open. What a jump host in those
settings does is up to them. AFA writes no file on the host. The host's own records show the visit: a login, and sudo's line.

The host may be the attacker's. So its words are shown without control characters, on both ways that they come. The terminal's echo
is off before anything else happens, or a password that is typed where nobody asked would land in the evidence. The stream begins at a mark
made for this run, which the script's own shell prints, so a banner or a login script is not taken for it. Whoever controls the login
account or root on the host still decides what comes back. It counts as whole only when the reader finds it whole.

ESXi has no sudo, so nothing is asked on the host and the connection has no terminal: the logs come back byte for byte. The
script goes over readable, because the host's shell.log keeps it, and whoever watches that log should see what was done.
"""

from __future__ import annotations

import base64
import contextlib
import gzip
import hashlib
import os
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

from . import esxilive, linuxlive

ESXI = Path(__file__).resolve().parent.parent / "collector" / "afa-collect-esxi.sh"
SCRIPT = Path(__file__).resolve().parent.parent / "collector" / "afa-collect-linux.sh"
MACOS = SCRIPT.with_name("afa-collect-macos.sh")
# what uname says when the host is the other of the two, what that is, how the host's own window says it, and what a person does about it
OTHER = {"linux": ("Darwin", "macos", "this is a Mac, so the script for Linux was not started.", "it is a Mac. Name it in the field for Macs, or use collect-macos"),
         "macos": ("Linux", "linux", "this is no Mac but a Linux host, so the script for Macs was not started.", "it is no Mac but a Linux host. Name it in the field for Linux servers, or use collect-linux")}
MEMORY = ("", "maps", "code")                   # the memory checks of the Linux script: none, what is mapped as code, and changed code beside its file
ALSO = ("", "downloads", "permissions", "downloads,permissions")         # the two lists of a Mac that hold what a person did
MOST_OF_A_LOG = 1 << 28                         # the script's own usual limit
MOST = 4 << 30                                  # bytes that are taken from a host
NEWER = ("KnownHostsCommand=none", "SessionType=default", "StdinNull=no", "ForkAfterAuthentication=no")      # an ssh that does not know one of them cannot be led astray by it either
BEFORE = 1 << 20                                # characters that a host may say before the stream
KEPT = ("PATH", "HOME", "USER", "LOGNAME", "TERM", "SSH_AUTH_SOCK", "SYSTEMROOT", "WINDIR", "USERPROFILE", "USERNAME", "HOMEDRIVE", "HOMEPATH", "PROGRAMDATA", "TEMP", "TMP", "KRB5CCNAME", "KRB5_CONFIG", "COMSPEC", "PATHEXT", "APPDATA", "LOCALAPPDATA")        # what ssh gets of this side's environment: its settings can send variables along
CLOCK_TOLERANCE = 5                             # seconds: the way of the first line, and that the host gives whole seconds
ASKS = "sudo on this host asks for the password of %u: "
_TARGET = re.compile(r"(?:[A-Za-z_][A-Za-z0-9_.-]{0,63}@)?(?:[A-Za-z0-9][A-Za-z0-9_.-]{0,252}|[0-9A-Fa-f:]{2,45})")
FIXED = ["-tt", "-e", "~", "-o", "StrictHostKeyChecking=ask", "-o", "UserKnownHostsFile=~/.ssh/known_hosts", "-o", "VerifyHostKeyDNS=no", "-o", "NoHostAuthenticationForLocalhost=no", "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no", "-o", "ForwardX11=no",
         "-o", "GSSAPIDelegateCredentials=no", "-o", "PermitLocalCommand=no", "-o", "RemoteCommand=none", "-o", "BatchMode=no",
          "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ConnectTimeout=30", "-o", "ServerAliveInterval=20", "-o", "ServerAliveCountMax=6"]


class Refused(Exception):
    """The run was not started, or brought nothing."""


class OtherSystem(Refused):
    """The host answered that it is a Mac and not a Linux host, or the other way round. Nothing was collected."""

    def __init__(self, text: str, system: str):
        super().__init__(text)
        self.system = system


def remote(script: bytes, days: int, sudo: bool = True, mark: str = "", memory: str = "", packages: bool = False, packed: bool | None = None, system: str = "linux", also: str = "") -> str:
    """The one command the host runs. The script is in it, so nothing is copied there. sudo gets it as its input and asks at the terminal.
    `packed`: from Windows it goes with gzip, because Windows allows 32,767 characters for a whole command. Elsewhere it does not: a small system may have no gzip."""
    packed = sys.platform == "win32" if packed is None else packed
    text = base64.b64encode(gzip.compress(script, 9, mtime=0) if packed else script).decode()
    decode = "base64 -d" if system == "linux" else "base64 --decode"          # an older macOS knows only the long word, and BusyBox only the short one
    wrong, other, instead, _ = OTHER[system]
    needs = ("command -v base64 >/dev/null && command -v gzip >/dev/null", " | gzip -dc", "no base64 or no gzip") if packed else ("command -v base64 >/dev/null", "", "no base64")
    given = f"{days} {MOST_OF_A_LOG} {memory or 'none'}{' packages' if packages else ''}" if memory or packages else f"{days} {MOST_OF_A_LOG} {also}" if also else f"{days}"
    ask = f'elif command -v sudo >/dev/null; then set -- sudo -p "{ASKS}" sh -s {given}; ' if sudo else ""
    inner = (f'PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH; stty -echo -opost || {{ echo "AFA: this terminal cannot be made silent, so nothing was collected."; exit 1; }}; if [ "$(uname -s)" = {wrong} ]; then echo "AFA: {instead} {mark}-{other}"; exit 1; fi; set -- sh -s {given}; '
             f'if [ "$(id -u)" = 0 ]; then :; {ask}else echo "AFA: collecting without root. Much of this host cannot be read that way."; fi; '
             f'if {needs[0]}; then {{ echo "echo; echo {mark}"; printf %s {text} | {decode}{needs[1]}; }} | "$@" | cat; else echo "AFA: this host has {needs[2]}. Copy the script there and run it."; fi')
    return f"/bin/sh -c {shlex.quote(inner)}"


def remote_esxi(script: bytes, mark: str = "") -> str:
    """The one command an ESXi host runs. Readable, because its shell.log keeps it. ESXi has no sudo, so nothing is asked there."""
    text = "\n".join(x for x in script.decode("utf-8").splitlines() if x.strip() and not x.startswith("#"))
    return f"/bin/sh -c {shlex.quote(f'# AFA collects evidence. It only reads.{chr(10)}echo; echo {mark}{chr(10)}{text}')}"


def command(target: str, days: int = 30, port: int = 0, identity: str = "", sudo: bool = True, script: bytes | None = None, mark: str = "", system: str = "linux", memory: str = "", packages: bool = False, also: str = "") -> list[str]:
    if not _TARGET.fullmatch(target or ""):
        raise Refused("the host has to be a name or an address, with an account before it if it needs one: admin@web-01")
    if not 1 <= days <= 3650 or not 0 <= port <= 65535:
        raise Refused("the days go from 1 to 3650, and the port from 1 to 65535")
    if memory not in MEMORY or (memory or packages) and system != "linux":
        raise Refused("the memory checks are called maps or code, and only a Linux host has them and the check of packages")
    if also not in ALSO or also and system != "macos":
        raise Refused("only a Mac has the lists of downloads and permissions")
    if identity and not Path(identity).is_file():
        raise Refused(f"there is no key file {identity}")
    esxi = system == "esxi"
    return ["ssh", *(["-T", *FIXED[3:]] if esxi else FIXED), *(["-p", str(port)] if port else []), *(["-i", str(Path(identity).resolve()), "-o", "IdentitiesOnly=yes"] if identity else []), "--", target,
            remote_esxi(script if script is not None else ESXI.read_bytes(), mark) if esxi else remote(script if script is not None else (MACOS if system == "macos" else SCRIPT).read_bytes(), days, sudo, mark, memory, packages, system=system, also=also)]


def newer(ssh: str) -> list[str]:
    """The options of NEWER that this ssh knows. Asking it is safer than IgnoreUnknown, which would take the place of the operator's own. An ssh that cannot be asked gets them all, and says so if it does not know one."""
    def knows(*given) -> bool:
        try:
            return subprocess.run([ssh, "-F", os.devnull, *given, "-G", "x"], stdin=subprocess.DEVNULL, capture_output=True, timeout=20).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False
    ask = knows()
    return [x for o in NEWER if not ask or knows("-o", o) for x in ("-o", o)]


def _shown(data: bytes) -> str:
    """The host's own words, without anything that moves a cursor or colours a terminal. ssh has the terminal in raw mode, so a line needs both its ends."""
    return re.sub(r"\r*\n", "\r\n", "".join(c for c in data.decode("utf-8", "replace") if c.isprintable() or c in "\r\n\t"))


def _aloud(text: str) -> None:
    with contextlib.suppress(OSError, ValueError):               # a console that cannot show a letter is no reason to stop
        sys.stdout.write(text.encode(sys.stdout.encoding or "ascii", "replace").decode(sys.stdout.encoding or "ascii"))
        sys.stdout.flush()


def take(source, target, say, mark: str, began: list | None = None) -> str:
    """Copies the stream from the connection into the file and gives its SHA-256. `began` gets this computer's time at which the mark came. What comes before this run's mark is said, and never kept."""
    held, begun, told, size, digest, newest = b"", False, 0, 0, hashlib.sha256(), b""
    first = re.compile(rb"(?:^|[\r\n])" + mark.encode() + rb"\r?\n")
    while data := source.read1(1 << 16):
        if not begun:
            held += data
            newest = (newest + data)[-1000:]
            if not (m := first.search(held)):
                whole = b"\n" + mark.encode() + b"\r"          # the mark may come in pieces. A question must not wait
                keep = next((n for n in range(min(len(whole), len(held)), 0, -1) if whole.startswith(held[-n:])), 0)
                ready, held = held[:len(held) - keep], held[len(held) - keep:]
                told += len(ready)
                if told > BEFORE:
                    raise Refused("the host says more and more and never starts, so the run was ended")
                say(_shown(ready))
                continue
            say(_shown(held[:m.start()]))
            data, begun = held[m.end():], True
            if began is not None:
                began.append(time.time())
        size += len(data)
        if size > MOST:
            raise Refused(f"the host sent more than {MOST >> 30} GB, so the run was ended")
        target.write(data)
        digest.update(data)
    if not begun:
        say(_shown(held))
        if m := re.search(re.escape(mark.encode()) + rb"-(macos|linux)\b", newest):            # only the command of this run knows the mark
            raise OtherSystem("nothing was collected", m[1].decode())
        raise Refused("nothing was collected: the connection ended before the script began")
    return digest.hexdigest().upper()


def _with_clock(part: Path, here: float) -> str:
    """Writes behind the host's stream how far its clock is from this computer's: "W clock <seconds ahead> <tolerance> <this computer's time>". The host's
    time is the first thing its script asks, in the moment after the mark. What the way took is in the tolerance. Gives the file's new SHA-256."""
    with part.open("rb") as f:
        m = re.search(rb"^\|now ([0-9]{9,11})\r?$", f.read(1 << 16), re.M)
    if not m:
        return ""
    with part.open("ab") as f:
        f.write(f"W clock {round(int(m[1]) + 0.5 - here)} {CLOCK_TOLERANCE} {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(here))}\n".encode())
    digest = hashlib.sha256()
    with part.open("rb") as f:
        while data := f.read(1 << 20):
            digest.update(data)
    return digest.hexdigest().upper()


def _keep(part: Path, out: Path) -> None:
    """Gives the finished file its name, and never writes over another one."""
    try:
        os.link(part, out)
        part.unlink()
    except FileExistsError:
        raise Refused(f"{out} appeared during the run. The collection is whole and lies in {part}") from None
    except OSError:                              # a USB drive knows no second names
        if os.path.lexists(out):
            raise Refused(f"{out} appeared during the run. The collection is whole and lies in {part}") from None
        part.rename(out)


def _trouble(part: Path, system: str) -> list[str]:
    """Why a stream is not whole ([] when it is)."""
    notes: list[str] = []
    if system == "esxi":
        if not esxilive.is_stream(part):
            return ["It does not begin like a collection."]
        head, _, _, wrong = esxilive.parts(part)
        for _ in linuxlive.sections_of(head, notes):
            pass
        return [n for n in [wrong, *notes] if n and re.search("cut off|damaged|no form|larger than", n)]
    for _ in linuxlive.sections(part, notes) if linuxlive.is_stream(part) else ():
        pass
    trouble = [n for n in notes if re.search("cut off|damaged|no form", n)]           # that it is larger than what is read at once is no trouble of the connection
    with part.open("rb") as f:
        f.seek(max(0, part.stat().st_size - 100))
        if not trouble and not (linuxlive.is_stream(part) and re.search(rb"\nZ [0-9]{1,9}\r?\n$", f.read())):
            trouble.append("It does not begin and end like a collection.")
    return trouble


def collect(target: str, out: Path, days: int = 30, port: int = 0, identity: str = "", sudo: bool = True, say=None, extra: list[str] | None = None, system: str = "linux", script: bytes | None = None, stop=None, memory: str = "", packages: bool = False, also: str = "") -> dict:
    """Collects one Linux host, Mac or ESXi host: {file, sha256, trouble}. `trouble` is empty when the stream is whole. An unfinished one is kept under a name that says so.
    `stop` is asked while it runs, and a yes ends the connection. `extra` is for tests."""
    say, mark = say or _aloud, "AFA-" + secrets.token_hex(16)
    line = command(target, days, port, identity, sudo, script, mark, system, memory, packages, also)
    ssh = shutil.which("ssh")
    if not ssh or Path(ssh).resolve().parent == Path.cwd().resolve():             # Windows also looks in the folder one stands in
        raise Refused("this computer has no ssh. On Windows it is an optional feature called OpenSSH Client")
    out = Path(out)
    if out.suffix != ".afa":
        raise Refused("the file's name has to end in .afa")
    part = out.with_name(out.stem + "-not-finished.afa")
    for p in (out, part):
        if os.path.lexists(p):
            raise Refused(f"{p} is there already, and nothing is written over")
    out.parent.mkdir(parents=True, exist_ok=True)
    line[:1] = [ssh, *newer(ssh)]
    if extra:
        line[1:1] = extra                   # ssh takes the first value it is given
    f = os.fdopen(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600), "wb")
    digest, p, done, stopped, began = "", None, False, threading.Event(), []
    say("ssh asks its questions here. " + ("Ctrl+C breaks it off.\r\n" if system == "esxi" else "To break off, press Enter and then ~ and . (Ctrl+C goes to the host).\r\n"))
    try:
        with f:
            p = subprocess.Popen(line, stdin=subprocess.DEVNULL if system == "esxi" else None, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={k: v for k, v in os.environ.items() if k.upper() in KEPT})

            def words():
                said = 0
                while data := p.stderr.read1(4096):         # to the end, or ssh would wait; shown up to a limit
                    said += len(data)
                    if said < BEFORE:
                        say(_shown(data))
            other = threading.Thread(target=words, daemon=True)
            other.start()
            if stop:
                def watch():
                    while p.poll() is None:
                        if stop():
                            stopped.set()
                            p.terminate()           # the host's shell ends with its connection
                            return
                        time.sleep(0.5)
                threading.Thread(target=watch, daemon=True).start()
            digest = take(p.stdout, f, say, mark, began)
            done = True
    except Refused as exc:
        if stopped.is_set():
            raise Refused("it was stopped while it ran") from None
        if isinstance(exc, OtherSystem):
            raise OtherSystem(OTHER[system][3], exc.system) if system in OTHER and exc.system == OTHER[system][1] else Refused(str(exc)) from None
        raise Refused(f"{exc}. What came is in {part}" if part.stat().st_size else str(exc)) from None
    finally:
        if p:
            if p.poll() is None and not done:
                p.terminate()
            p.stdout.close()
            p.wait()
            other.join(5)
        if not part.stat().st_size:
            part.unlink()
    trouble = _trouble(part, system)
    if trouble and stopped.is_set():
        trouble = ["It was stopped while it ran.", *trouble]
    if not trouble:
        if system != "esxi" and began:
            digest = _with_clock(part, began[0]) or digest
        _keep(part, out)
    return {"file": str(part if trouble else out), "sha256": digest, "trouble": trouble}
