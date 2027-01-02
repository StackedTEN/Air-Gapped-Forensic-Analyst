"""Linux, ESXi and vCenter servers and Macs at the press of a button: all but vCenter collected over SSH, vCenter through its own interface (vcapi.py), in a window of its own, one after the other (plan, v3.4 and v3.5).

The page writes down what was asked for, and this module does it in a window where ssh and sudo can ask their questions. What
keeps it inside its fence:

  only what was named     the servers a person wrote down. With "go on by itself" also those that they lead to, and of these only
                          the ones inside the scope that was given for it.
  what must not be        the engagement's exclusions, or the page's own. Each server is held against them by its name and by every
  touched                 address it has, right before it is contacted. Where that cannot be told, it is left alone, and that is said.
  no password             ssh and sudo ask in the window. Neither the page nor a file nor this program sees a password. For vCenter this program asks
                          in the window itself, sends the password to that server and keeps it nowhere.
  nothing changed         AFA switches SSH on nowhere, and a host key is asked about as always.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from . import engagement as eng
from . import overssh, vcapi
from .overssh import Refused

SYSTEMS = ("linux", "esxi", "vcenter")          # each a folder of the run, and a kind of evidence of a case
OTHERS = {"macos": "linux"}                     # a Mac is read beside the Linux hosts, so its file lies with theirs
CALLED = {"linux": "Linux", "macos": "macOS", "esxi": "ESXi", "vcenter": "vCenter Server"}
MOST, MOST_FOLLOWED = 500, 200                  # servers in one run, and servers it goes on to by itself
USUAL = {"linux": "", "macos": "", "esxi": "root"}           # the account when none is given: on ESXi it is root
_ACCOUNT = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}")
_ENTRY = re.compile(r"(?:(?P<account>[^@\s]{1,64})@)?(?:\[(?P<six>[0-9A-Fa-f:]{2,45})\]|(?P<host>[A-Za-z0-9][A-Za-z0-9_.-]{0,252})|(?P<bare>[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}))(?::(?P<port>\d{1,5}))?")
STOPPED = "Stopped from the console."


def entries(text, system: str, account: str = "") -> list[dict]:
    """Servers as a person writes them, one on a line or with commas: web-01, admin@web-01, admin@web-01:2222, root@[2001:db8::1]:22."""
    out, seen = [], set()
    what = {"linux": "The Linux servers", "macos": "The Macs"}.get(system, "The ESXi hosts")
    if account and not _ACCOUNT.fullmatch(account):
        raise Refused(f"{what}: {account[:60]!r} is no account name")
    for word in [w for line in str(text or "").splitlines() for w in re.split(r"[,;\s]+", line.split("#")[0]) if w]:
        m = _ENTRY.fullmatch(word)
        port = int(m["port"] or 0) if m else 0
        host = (m["host"] or m["six"] or m["bare"]).rstrip(".") if m else ""
        who = (m["account"] or account or USUAL[system]) if m else ""
        if not m or port > 65535 or re.fullmatch(r"[0-9.]+", host) and not eng._net(host) or who and not _ACCOUNT.fullmatch(who):
            raise Refused(f"{what}: {word[:80]!r} cannot be read. Write a name or an address, with the account before it if it needs one: admin@web-01")
        if (host.lower(), port) not in seen:
            seen.add((host.lower(), port))
            out.append({"system": system, "host": host, "account": who, "port": port})
    return out


def vcenters(text) -> list[dict]:
    """vCenter Servers as a person writes them. An account of vCenter often holds an @ of its own: reader@vsphere.local@vc-01."""
    out, seen = [], set()
    for word in [w for line in str(text or "").splitlines() for w in re.split(r"[,;\s]+", line.split("#")[0]) if w]:
        try:
            account, host, port = vcapi.target_of(word)
        except vcapi.Refused:
            host = ""
        if not host or re.fullmatch(r"[0-9.]+", host) and not eng._net(host):
            raise Refused(f"The vCenter Servers: {'an entry with a colon before the @' if ':' in word.rpartition('@')[0] else 'an entry with a colon' if ':' in word else repr(word[:80])} cannot be read. Write a name or an address, with the account before it if you like: reader@vsphere.local@vc-01")
        if (host.lower(), port) not in seen:
            seen.add((host.lower(), port))
            out.append({"system": "vcenter", "host": host, "account": account, "port": 0 if port == 443 else port})
    return out


def scope_of(text) -> list[str]:
    """Where the run may go on by itself: names (with *), addresses and networks. What cannot be read stops the run, because it would fence nothing."""
    words = [w for line in str(text or "").splitlines() for w in re.split(r"[,;\s]+", line.split("#")[0]) if w]
    if bad := [w for w in words if not eng._exclusion(w)]:
        raise Refused(f"Where it may go on: {bad[0][:80]!r} is no name, address or network")
    return list(dict.fromkeys(w.rstrip(".") for w in words))


def asked(b: dict) -> dict:
    """The part of a request that is about servers, checked. {} when it names none. The exclusions, the person and the case number are checked by the caller."""
    account = str(b.get("linux_account") or "").strip()
    rows = entries(b.get("linux"), "linux", account) + entries(b.get("macos"), "macos", account) + entries(b.get("esxi"), "esxi", str(b.get("esxi_account") or "").strip())
    known = {r["host"].lower() for r in rows}
    rows += (theirs := vcenters(b.get("vcenter")))
    if not rows:
        return {}
    places = [(r["host"].lower(), r["port"]) for r in rows if r["system"] != "vcenter"]
    if twice := {x for x in places if places.count(x) > 1}:
        raise Refused(f"{sorted(twice)[0][0]} is in both lists. A host is either Linux, a Mac or ESXi.")
    if both := next((r["host"] for r in theirs if r["host"].lower() in known), ""):
        raise Refused(f"{both} is in two lists. A server is either Linux, ESXi or vCenter.")
    if len(rows) > MOST:
        raise Refused(f"{len(rows):,} servers. {MOST:,} is the most of one run.")
    key = str(b.get("identity") or "").strip().strip('"')
    if key and not Path(key).expanduser().is_file():
        raise Refused(f"There is no key file {key[:200]}")
    days = b.get("server_days", 30)
    if type(days) is not int or not 1 <= days <= 3650:
        raise Refused("The days of logs: a whole number from 1 to 3,650")
    memory = b.get("server_memory") or ""
    if memory not in overssh.MEMORY:
        raise Refused("The memory checks: none, maps or code")
    onward = b.get("onward") is True
    scope = scope_of(b.get("server_scope")) if onward else []
    if onward and not scope:
        raise Refused("Say where the run may go on by itself: names, addresses or networks.")
    return {"rows": rows, "identity": str(Path(key).expanduser()) if key else "", "days": days, "memory": memory, "packages": b.get("server_packages") is True, "also": ",".join(w for w in ("downloads", "permissions") if b.get(f"server_{w}") is True), "sudo": b.get("sudo") is not False, "onward": onward, "scope": scope, "linux_account": str(b.get("linux_account") or "").strip()}


# ---- the fence -----------------------------------------------------------------------

def _real_name(ssh: str, target: str, port: int) -> str:
    """The machine that ssh would really go to: a name can stand for another one in the operator's own settings."""
    try:
        said = subprocess.run([ssh, *(["-p", str(port)] if port else []), "-G", "--", target], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return next((x.split(None, 1)[1].strip() for x in said.splitlines() if x.lower().startswith("hostname ")), "")


def _addresses(name: str) -> list[str]:
    try:
        return list(dict.fromkeys(str(x[4][0]).split("%")[0] for x in socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)))
    except (OSError, UnicodeError):
        return []


def _mine(address: str) -> str:
    """The address that this computer has on the way to that one. Nothing is sent: UDP only looks the way up. AFA's own login is in every server's log, and the trail must not lead back here."""
    try:
        with socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((address, 9))
            return s.getsockname()[0].split("%")[0]
    except OSError:
        return ""


def _names(address: str) -> list[str]:
    try:
        name, more, _ = socket.gethostbyaddr(address)
    except (OSError, UnicodeError):
        return []
    return [n for n in (name, *more) if n and not eng._net(n)]


class Fence:
    """Whether a server may be contacted. Looks names up; tests put their own answers in."""

    def __init__(self, exclude: list[str], addresses=_addresses, names=_names):
        self.exclude, self._at, self._names, self._looked = list(exclude), addresses, names, {}

    def at(self, host: str) -> list[str]:
        if host not in self._looked:
            self._looked[host] = [host] if eng._net(host) else self._at(host)
        return self._looked[host]

    def why_not(self, host: str, real: str = "") -> str:
        """'' when it may be contacted. What cannot be told counts as excluded."""
        if not self.exclude:
            return ""
        at = list(dict.fromkeys(a for h in (host, real) if h for a in self.at(h)))
        called = [h for h in dict.fromkeys((host, real)) if h and not eng._net(h)] or [n for a in at for n in self._names(a)]
        nets = [r for r in self.exclude if eng._net(r)]
        for name in called or [host]:
            if (said := eng.off_limits(name, at, self.exclude)) == "yes":
                return "it is excluded"
            if said == "unsure":
                return "it cannot be told from something that is excluded, because its name or address could not be looked up" if (nets and not at or not called) else "it cannot be told from something that is excluded. Write it with its full name"
        for r in self.exclude:              # an excluded name that leads to the same address
            if not eng._net(r) and not re.search(r"[*?]", r) and set(self.at(r)) & set(at):
                return f"it has the address of {r}, which is excluded"
        return ""

    def inside(self, host: str, scope: list[str]) -> bool:
        return eng.off_limits(host, self.at(host), [r for r in scope if eng._net(r)]) == "yes" or not eng._net(host) and eng.off_limits(host, [], [r for r in scope if not eng._net(r)]) == "yes"


# ---- the run -------------------------------------------------------------------------

def _write(path: Path, what: dict) -> None:
    eng.put(path, json.dumps(what, indent=1))


def _file(folder: Path, r: dict) -> Path:
    name = re.sub(r"[^A-Za-z0-9._-]", "-", r["host"])[:100] + (f"-{r['port']}" if r["port"] else "")
    if r["system"] == "vcenter":            # a folder for each: that is how vcenter.py tells two servers apart
        n, p = 1, folder / "vcenter" / name
        while os.path.lexists(p):
            n += 1
            p = folder / "vcenter" / f"{name}-{n}"
        return p / f"{name}.json"
    kind = OTHERS.get(r["system"], r["system"])
    n, p = 1, folder / kind / f"{name}.afa"
    while os.path.lexists(p) or os.path.lexists(p.with_name(p.stem + "-not-finished.afa")):
        n += 1
        p = folder / kind / f"{name}-{n}.afa"
    return p


def leads_to(folder: Path) -> list[dict]:
    """Where the servers collected so far lead: [{host, from, what, ts, source}]. A file that cannot be read says nothing."""
    from . import esxi, linux
    out = []
    for system, read in (("linux", linux.load), ("esxi", esxi.load)):
        for p in sorted((folder / system).glob("*.afa")) if (folder / system).is_dir() else ():
            if p.stem.endswith("-not-finished"):
                continue
            with contextlib.suppress(OSError, ValueError):
                out += [{"host": x["host"], "from": h["host"], "what": x["what"], "ts": x["ts"], "source": x["source"]} for h in read(p) for x in h.get("onward") or []]
    return out


def run(job: dict, folder: Path, collect=overssh.collect, fence: Fence | None = None, real=None, say=None, stop=None, tell=None, mine=_mine, ask_vcenter=vcapi.collect) -> dict:
    """Collects the servers of a job into <folder>/linux, <folder>/esxi and <folder>/vcenter, and writes down each step in <folder>/run.json."""
    say = say or (lambda text: None)
    stop, tell = stop or (lambda: False), tell or (lambda text: None)
    ssh = shutil.which("ssh") or "ssh"
    fence, real = fence or Fence(job["exclude"]), real or (lambda target, port: _real_name(ssh, target, port))
    folder = Path(folder)
    rows = [{**r, "state": "waiting", "why": "", "file": "", "sha256": "", "seconds": 0, "from": "", "because": ""} for r in job["rows"]]
    record = {"started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "finished_at": "", "stopped": "", "servers": rows, "further": []}
    for s in SYSTEMS:
        (folder / s).mkdir(parents=True, exist_ok=True)

    def write():
        _write(folder / "run.json", record)
    write()
    met, followed = {r["host"].lower() for r in rows}, 0
    met |= {a for r in rows for a in (fence.at(r["host"]) if job["onward"] else ())}
    met |= {m for a in list(met) if eng._net(a) and (m := mine(a))}
    def one(r: dict) -> None:
        turned, target, began = "", f"{r['account']}@{r['host']}" if r["account"] else r["host"], time.monotonic()
        if why := fence.why_not(r["host"], "" if r["system"] == "vcenter" else real(target, r["port"])):
            r.update(state="left", why=why)
            tell(f"{r['host']}: left alone, {why}.")
            return
        r["state"] = "running"
        write()
        done = sum(x["state"] not in ("waiting", "running") for x in rows)
        say(f"\r\n==== {r['host']} ({CALLED[r['system']]}), {done + 1} of {len(rows)} ====\r\n")
        tell(f"{r['host']}: collecting.")
        try:
            if r["system"] == "vcenter":
                at = f"[{r['host']}]" if ":" in r["host"] else r["host"]
                got = ask_vcenter((f"{r['account']}@" if r["account"] else "") + at + (f":{r['port']}" if r["port"] else ""), _file(folder, r), job["days"], say=say, stop=stop)
            else:
                for again in (False, True):
                    try:
                        got = collect(target, _file(folder, r), job["days"], r["port"], job["identity"], job["sudo"] and r["system"] != "esxi", system=r["system"], stop=stop, **({"memory": job.get("memory", ""), "packages": job.get("packages") is True} if r["system"] == "linux" else {"also": job["also"]} if r["system"] == "macos" and job.get("also") else {}))
                        break
                    except overssh.OtherSystem as e:            # the same machine, which passed the fence a moment ago, with the script that fits it
                        if again or stop():
                            raise
                        r["system"] = e.system
                        turned = f"It is {'a Mac' if e.system == 'macos' else 'a Linux host'}, so it was collected as one."
                        write()
                        say(f"\r\n{r['host']} is {'a Mac' if e.system == 'macos' else 'a Linux host'}. AFA goes there once more with the script for it, so it can ask for the password again.\r\n")
                        tell(f"{r['host']}: it is {'a Mac' if e.system == 'macos' else 'a Linux host'}, once more with the script for it.")
            # what a vCenter Server gave is whole in itself, and each part that it kept back is named in the file
            r.update(state="done" if not got["trouble"] or r["system"] == "vcenter" else "part", why=" ".join([turned] * bool(turned) + list(got["trouble"])), file=Path(got["file"]).name, sha256=got["sha256"])
        except KeyboardInterrupt:
            r.update(state="failed", why="broken off in the window")
        except (Refused, vcapi.Refused, OSError, ValueError, EOFError) as e:
            r.update(state="failed", why=str(e)[:500] or "the window gave no answer")
        r["seconds"] = int(time.monotonic() - began)
        tell(f"{r['host']}: " + {"done": f"collected. {r['why']}".strip(), "part": f"not whole. {r['why']}", "failed": f"not collected, {r['why']}."}[r["state"]])

    todo = list(rows)
    while todo:
        if stop():
            record["stopped"] = STOPPED
            break
        one(todo.pop(0))
        write()
        if todo or not job["onward"]:
            continue
        # everything named so far was tried: where does it lead?
        further = {}
        for x in leads_to(folder):
            at = fence.at(x["host"])
            if x["host"].lower() in met or set(at) & met:
                continue
            within = fence.inside(x["host"], job["scope"])
            row = further.setdefault(x["host"].lower(), {**x, "within": within, "why": "" if within else "it is outside the authorized scope"})
            if within and followed < MOST_FOLLOWED:
                met |= {x["host"].lower(), *at, *(m for a in at if (m := mine(a)))}
                followed += 1
                new = {"system": "linux", "host": x["host"], "account": job["linux_account"], "port": 0, "state": "waiting", "why": "", "file": "", "sha256": "", "seconds": 0, "from": x["from"], "because": x["what"]}
                rows.append(new)
                todo.append(new)
                tell(f"{x['host']}: next, because on {x['from']} {x['what']}.")
            elif within:
                row.update(within=False, why=f"the run goes on to {MOST_FOLLOWED} servers at most")
        record["further"] = [x for x in further.values() if not x["within"]]
        write()
    for r in rows:
        if r["state"] == "waiting":
            r.update(state="left", why="the run was stopped before it")
    record["finished_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    record["stopped"] = record["stopped"] or "Every server was tried."
    write()
    return record


# ---- its window ----------------------------------------------------------------------

def command(job: Path) -> list[str]:
    program = Path(sys.executable)
    if program.name.lower() == "pythonw.exe":               # it has no window to ask in
        program = program.with_name("python.exe")
    return [str(program), "-m", "afa.serverruns", str(job)]


_TERMINALS = (("gnome-terminal", ["--wait", "--"]), ("konsole", ["-e"]), ("xfce4-terminal", ["--disable-server", "-x"]), ("x-terminal-emulator", ["-e"]), ("xterm", ["-e"]))


def terminal() -> list[str] | None:
    """What opens a window for a command on this Linux or macOS workstation. None when there is no screen or no such program."""
    if sys.platform == "darwin":
        return ["open", "-W", "-a", "Terminal"]
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return None
    return next(([p, *how] for name, how in _TERMINALS if (p := shutil.which(name))), None)


def launch(job: Path):
    """Opens the window. On Windows it is a console of its own; elsewhere a terminal program."""
    home = Path(__file__).resolve().parent.parent
    if sys.platform == "win32":
        return subprocess.Popen(command(job), cwd=home, creationflags=subprocess.CREATE_NEW_CONSOLE)
    how = terminal()
    if not how:
        raise OSError("no program that opens a terminal window was found")
    if sys.platform == "darwin":
        script = Path(job).with_name("start.command")
        script.write_text(f"#!/bin/sh\ncd {shlex.quote(str(home))} && exec {shlex.join(command(job))}\n", encoding="utf-8")
        script.chmod(0o700)
        return subprocess.Popen([*how, str(script)])
    return subprocess.Popen([*how, *command(job)], cwd=home, start_new_session=True)


def main(path: str, alone: bool = True, run_=run) -> int:
    """The window. `alone` is False when it is one part of an investigation, whose own script writes the state."""
    path = Path(path)
    folder, job = path.parent, json.loads(path.read_text(encoding="utf-8"))
    said = folder / "run.log"

    def tell(text: str) -> None:
        with contextlib.suppress(OSError), said.open("a", encoding="utf-8", newline="\n") as f:
            f.write(text.rstrip() + "\n")

    def state(now: str, detail: str = "") -> None:
        if alone:
            _write(folder / "state.json", {"state": now, "detail": detail, "at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "process": os.getpid()})
    if sys.platform == "win32" and alone:
        with contextlib.suppress(Exception):
            import ctypes
            ctypes.windll.kernel32.SetConsoleTitleW(f"AFA: servers {job.get('case_id') or ''}")
    state("running")
    overssh._aloud("AFA collects from servers: Linux, macOS and ESXi over SSH, vCenter through its own interface. It only reads there.\r\n"
                   "ssh asks here for passwords, for a key's passphrase, and whether you know a new server. AFA does not see what you type.\r\n"
                   "For vCenter AFA asks for the password itself, sends it to that server only, and keeps it nowhere.\r\n")
    try:
        got = run_(job["servers"] | {"exclude": job.get("exclude") or []}, folder / "servers", say=overssh._aloud, stop=lambda: (folder / "stop").exists(), tell=tell)
    except Exception as e:                          # the page has to hear of anything that ends it
        tell(f"ERROR: {type(e).__name__}: {e}")
        state("failed", f"{type(e).__name__}: {e}"[:500])
        return 1
    whole = [r for r in got["servers"] if r["state"] == "done"]
    overssh._aloud(f"\r\n{len(whole)} of {len(got['servers'])} server(s) were collected. " + ("This window can be closed.\r\n" if alone else "\r\n"))
    if whole or not alone:
        state("done", got["stopped"])
        return 0
    state("failed", next((f"{r['host']}: {r['why']}" for r in got["servers"] if r["why"]), "No server was collected."))
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], "--part" not in sys.argv[2:]))
