"""A USB drive for hosts that cannot be reached over the network (plan, v3.3; Macs and Linux servers since v3.7).

The console writes one folder: the collector, the choices made on the page, and one file to start on each computer. What the
customer excluded travels with it, once for PowerShell and once for the shell, and the computer's own name and addresses are held against it there, where they are known.
The console contacts nothing and starts nothing here.

A Windows computer gives a package, a Mac or a Linux server one file (.afa) with its hash beside it. What comes back is copied beside the engagement first, hashed again there, and then goes the way of all evidence (adding.py),
because the drive will not stay.
"""

from __future__ import annotations

import functools
import hashlib
import json
import os
import re
import shutil
import stat
from pathlib import Path

from . import adding, linuxlive, overssh
from . import engagement as eng
from .collecting import CHECKS, COLLECTOR, Refused, chosen
from .opening import _folder, _is_package
from .package import load_package, verify_package
from .work import Stopped

SCRIPTS = ("Invoke-AfaCollect.ps1", "Invoke-AfaUsbRun.ps1", "AfaLiveMemory.ps1", "AfaProcessMemory.ps1", "AfaSweepCheck.ps1", "AfaMemoryCapture.ps1")
UNIX = ("afa-usb-run.sh", "afa-collect-macos.sh", "afa-collect-linux.sh")
START, START_MAC, START_LINUX = "Collect-this-computer.cmd", "Collect-this-Mac.command", "collect-this-linux-server.sh"
SYSTEMS = {"windows": "Windows", "macos": "macOS", "linux": "Linux"}
MAC_LISTS = ("downloads", "permissions")               # what a Mac gives only when somebody asked for it
UNFINISHED = "-not-finished.afa"
_CMD = r"""@echo off
rem Written by the Air-Gapped Forensic Analyst. It collects from the computer it is started on and only reads there.
setlocal
title AFA: collecting from this computer
set "AFA_KIT=%~dp0"
rem Started from PowerShell 7, Windows PowerShell would inherit its modules and find its own no more.
set "PSModulePath="
fltmc >nul 2>&1
if errorlevel 1 (
    echo   Windows asks for administrator rights now, because the security log can be read only with them.
    powershell -NoProfile -Command "$q=[char]34; $k=$env:AFA_KIT; Start-Process powershell.exe -Verb RunAs -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -File '+$q+$k+'collector\Invoke-AfaUsbRun.ps1'+$q+' -Hold -Settings '+$q+$k+'settings.json'+$q)"
    if errorlevel 1 pause
    exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%AFA_KIT%collector\Invoke-AfaUsbRun.ps1" -Settings "%AFA_KIT%settings.json"
set "AFA_END=%errorlevel%"
if not defined AFA_NO_PAUSE pause
exit /b %AFA_END%
"""
_SH = """#!/bin/sh
# Written by the Air-Gapped Forensic Analyst. It collects from the computer it is started on and only reads there.
kit=$(cd "$(dirname "$0")" && pwd) || exit 1
sh "$kit/collector/afa-usb-run.sh"
end=$?
if [ -z "$AFA_NO_PAUSE" ]; then printf '  Press Enter to close. '; read -r _; fi
exit $end
"""
_README = """Collecting from a computer with this drive (case {case})

1. Put the drive into the computer. Do not restart the computer before, and clean nothing on it.
2. Start the file for this kind of computer:
   Windows  Double-click Collect-this-computer.cmd and say yes when Windows asks for administrator rights.
   Mac      Double-click Collect-this-Mac.command. Say yes when macOS asks whether Terminal may open files on the drive.
            Type the password of an administrator of this Mac when the window asks for it. Nothing shows while you type.
            If macOS does not open the file: open Terminal, type "sh " with the space, drag the file into the window, and
            press Enter. Do not switch any protection off.
   Linux    Open a terminal, type "sh " with the space and the path of collect-this-linux-server.sh on this drive, and
            press Enter. Type your password when sudo asks for it.
3. Wait until the window says "Done". A Mac or Linux server takes up to 40 minutes, a busy Windows server an hour or two.
   Keep a laptop on its power supply and open.
4. Eject the drive and go on to the next computer.

It only reads, and writes to this drive only. If it says STOP, this computer is on the list of what must not be touched, or
that cannot be told: take the drive out and ask. It knows a computer only by its own name and its present addresses. If
somebody moved it to another network, or you know better, do not start the file.

Afterwards this drive holds copies of event logs and command lines. Somebody may have typed a password there.
Keep the drive with you, and wipe it once the console has taken what is on it.
"""


def _kits(engagement: Path) -> list[dict]:
    p = Path(engagement) / "kits.json"
    try:
        rows = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return []
    return [{k: str(r.get(k) or "") for k in ("path", "at", "by")} for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


def _for_shell(s: dict) -> str:
    """The same settings for afa-usb-run.sh, which has no reader for JSON. The last line says how many rules there are, so that a file that was cut off is noticed."""
    rules = [str(r) for r in s["exclude"]]
    if any(not re.fullmatch(r"[\x21-\x7e]+", r) for r in rules):
        raise ValueError("one of the exclusions cannot be written onto the drive")
    memory = "none" if not s["live_memory_seconds"] else "code" if s["process_memory_seconds"] else "maps"
    also = ",".join(w for w in MAC_LISTS if s.get(f"mac_{w}")) or "none"
    return "\n".join(["AFA-DRIVE 1", f"number {s['case_id']}", f"days {s['days']}", f"memory {memory}", f"also {also}", *(f"exclude {r}" for r in rules), f"end {len(rules)}"]) + "\n"


def write(engagement, place, check: str, options: dict | None, by: str, lists=()) -> Path:
    """The folder on the drive. ValueError says why it is not written."""
    s, where = eng.scope(engagement), _folder(place)
    if not where.is_dir():
        raise ValueError(f"there is no folder {where}")
    rules = (s["answers"].get("exclude") or {}).get("value", eng.UNKNOWN)
    if rules == eng.UNKNOWN:
        raise ValueError("Nobody has asked the customer yet what must never be touched. Ask, and write it into the questions. 'none' is an answer too.")
    if check not in CHECKS:
        raise ValueError("Say what to check.")
    days = eng.make_plan(s)["days"]
    try:
        opts = chosen(options, {"days": days})
    except Refused as exc:
        raise ValueError(str(exc)) from exc
    if missing := [n for n in (*SCRIPTS, *UNIX) if not (COLLECTOR / n).is_file()]:
        raise ValueError(f"The collector is not beside AFA: {', '.join(missing)} is missing from {COLLECTOR}.")
    live, process, no_lsass = CHECKS[check]
    kit = where / f"AFA-{s['case_id']}"
    if kit.exists():
        raise ValueError(f"{kit} exists already. It may hold collections, so nothing is written over it. Take what is on it first, or choose another place.")
    half = where / f".AFA-{s['case_id']}.new"
    shutil.rmtree(half, ignore_errors=True)             # left by a run that was cut off; nobody has collected into it
    (half / "collector").mkdir(parents=True)
    for n in (*SCRIPTS, *UNIX):
        shutil.copyfile(COLLECTOR / n, half / "collector" / n)
    settings = {"case_id": s["case_id"], **opts, "live_memory_seconds": live and opts["live_memory_seconds"], "process_memory_seconds": process and opts["process_memory_seconds"], "no_lsass_read": no_lsass,
                **{f"mac_{w}": w in lists for w in MAC_LISTS}, "exclude": rules, "written_at": eng.now_utc()}
    (half / "settings.json").write_text(json.dumps(settings, indent=1) + "\n", encoding="utf-8")
    (half / "settings.txt").write_text(_for_shell(settings), encoding="ascii", newline="\n")
    (half / START).write_text(_CMD, encoding="ascii", newline="\r\n")
    for n in (START_MAC, START_LINUX):
        (half / n).write_text(_SH, encoding="ascii", newline="\n")
        (half / n).chmod(0o755)                         # FAT and exFAT keep no such right. macOS and Linux give it to every file there
    (half / "READ ME FIRST.txt").write_text(_README.format(case=s["case_id"]), encoding="utf-8", newline="\r\n")
    os.replace(half, kit)
    rows = [{"path": str(kit), "at": settings["written_at"], "by": by}] + [r for r in _kits(engagement) if r["path"] != str(kit)]
    (Path(engagement) / "kits.json").write_text(json.dumps(rows[:50], indent=1) + "\n", encoding="utf-8")
    return kit


def _home(engagement) -> Path:
    e = Path(engagement).resolve()
    return e.parent / f"{e.name}-collections"


def _linked(p: Path) -> bool:
    """A link, or a junction of Windows. What is behind one is not from the drive."""
    s = os.lstat(p)
    return stat.S_ISLNK(s.st_mode) or bool(getattr(s, "st_file_attributes", 0) & 0x400)


def _rules(engagement) -> list[str]:
    said = (eng.scope(engagement)["answers"].get("exclude") or {}).get("value", eng.UNKNOWN)
    return [] if said == eng.UNKNOWN else said


def _stale(engagement, kit: Path) -> bool:
    """Does the drive carry another list of what must never be touched than the engagement now has? A drive from before v3.7 has only the one for Windows."""
    try:
        s = json.loads((kit / "settings.json").read_text(encoding="utf-8"))
        return s.get("exclude") != _rules(engagement) or (kit / "settings.txt").exists() and (kit / "settings.txt").read_text(encoding="utf-8") != _for_shell(s)
    except (OSError, ValueError, AttributeError, KeyError, RecursionError):
        return True


def renew(engagement, path: str) -> None:
    """Write the present list onto a drive that has an older one."""
    if path not in {k["path"] for k in _kits(engagement)}:
        raise ValueError("That drive was not written for this engagement.")
    if (eng.scope(engagement)["answers"].get("exclude") or {}).get("value", eng.UNKNOWN) == eng.UNKNOWN:
        raise ValueError("Nobody has asked the customer yet what must never be touched.")
    p = Path(path) / "settings.json"
    try:
        s = json.loads(p.read_text(encoding="utf-8"))
        s["exclude"] = _rules(engagement)
        shell = _for_shell(s) if p.with_suffix(".txt").exists() else ""
    except (ValueError, TypeError, KeyError) as exc:
        raise ValueError(f"{p} is damaged. Write a new drive.") from exc
    for goal, text in ((p, json.dumps(s, indent=1) + "\n"), (p.with_suffix(".txt"), shell)):
        if text:
            half = goal.with_name("settings.new")
            half.write_text(text, encoding="utf-8", newline="\n")
            os.replace(half, goal)


def _packages(kit: Path) -> list[dict]:
    out = []
    try:
        if _linked(kit / "collections"):
            return []
        folders = sorted(p for p in (kit / "collections").iterdir() if p.is_dir() and not _linked(p))
    except OSError:
        return []
    for p in folders:
        host = ""
        if whole := _is_package(p):
            meta = json.loads((p / "manifest.json").read_text(encoding="utf-8-sig")).get("host")
            host = str(meta.get("computer") or "") if isinstance(meta, dict) else ""
        out.append({"name": p.name, "host": host, "whole": whole, "system": "windows"})
    return out


def _streams(kit: Path) -> list[dict]:
    """What Macs and Linux servers gave: one file each. Whether it is whole down to the last part is looked at when it is taken."""
    out = []
    try:
        if _linked(kit / "collections"):
            return []
        files = sorted(p for p in (kit / "collections").iterdir() if p.suffix == ".afa" and not p.name.startswith(".") and not _linked(p) and p.is_file())        # macOS leaves a file ._name beside each on a drive
        for p in files:
            try:
                s = p.stat()
                host, mac, ended = _begins(str(p), s.st_size, s.st_mtime_ns)
            except OSError:             # root wrote it, onto a drive that knows owners
                out.append({"name": p.name, "host": p.name.rsplit("-", 1)[0], "whole": False, "system": "linux", "closed": True})
                continue
            out.append({"name": p.name, "host": host or p.name.rsplit("-", 1)[0], "whole": ended and not p.name.endswith(UNFINISHED), "system": "macos" if mac else "linux"})
    except OSError:             # the drive went away while it was looked at
        pass
    return out


@functools.lru_cache(maxsize=2000)
def _begins(path: str, size: int, changed: int) -> tuple[str, bool, bool]:
    """(the host's own name, is it a Mac, does it begin and end like a collection). `size` and `changed` make a new answer for a changed file."""
    if not linuxlive.is_stream(path):
        return "", False, False
    host = ""
    for name, state, _, data in linuxlive.sections(path, []):
        if name == "file:/etc/hostname" and state == "read":
            host = "".join(c for c in data[:255].decode("utf-8", "replace").strip() if c.isprintable())
            break
    with open(path, "rb") as f:
        f.seek(max(0, size - 100))
        return host, linuxlive.from_a_mac(path), bool(re.search(rb"\nZ [0-9]{1,9}\r?\n$", f.read()))


def status(engagement, hosts=()) -> dict:
    """Every drive that was written for this engagement, and what lies on those that are here now."""
    rows, home, used, rules = [], _home(engagement), set(adding.paths_of(adding.sources_of(engagement))), _rules(engagement)

    def state(p: dict) -> str:
        if p.get("closed"):
            return "this account may not read it"
        if not p["whole"]:
            return "not finished"
        if str(home / p["name"]) in used:
            return "taken"
        if eng.off_limits(p["host"], [], rules) == "yes":
            return "excluded by the customer"
        return "new"                        # of a host that is in the case already, too: it joins that host
    for k in _kits(engagement):
        there = (Path(k["path"]) / "settings.json").is_file()
        packages = [{**p, "state": state(p), "system_name": SYSTEMS[p["system"]]} for p in ([*_packages(Path(k["path"])), *_streams(Path(k["path"]))] if there else [])]
        rows.append({**k, "there": there, "stale": there and _stale(engagement, Path(k["path"])), "packages": packages, "new": sum(p["state"] == "new" for p in packages)})
    return {"kits": rows, "home": str(home)}


def take(engagement, spec: dict, path: str, by: str, say=lambda text="": None, hosts=()) -> dict:
    """Copy what is new from the drive to a place beside the engagement, hash it there, and add it to the case."""
    kit = next((k for k in status(engagement, hosts)["kits"] if k["path"] == path), None)
    if not kit:
        raise ValueError("That drive was not written for this engagement.")
    if not kit["there"]:
        raise ValueError(f"{path} is not there. Put the drive in, and make sure it has the same drive letter as before.")
    fresh, left = [], []
    for p in kit["packages"]:
        if p["state"] != "new":
            left += [f"{p['name']}: {p['state']}"] if p["state"] != "taken" else []
        else:
            fresh.append(p)
    if not fresh:
        raise ValueError("There is nothing new on the drive." + (f" {'; '.join(left)}." if left else ""))
    home, copied, got = _home(engagement), {"packages": [], "linux": []}, {}
    home.mkdir(exist_ok=True)
    for p in fresh:                     # one damaged package never holds the others back
        say(f"Copying {p['host']} from the drive")
        src = Path(path) / "collections" / p["name"]
        try:
            if p["system"] == "windows":
                extra = _copy(src, home)
                load_package(home / p["name"])
            else:
                extra = _copy_stream(src, home)
        except Exception as exc:        # whatever a damaged or made-up package leads to
            left.append(f"{p['name']}: {exc if isinstance(exc, (ValueError, OSError)) else type(exc).__name__}")
            continue
        left += extra
        copied["packages" if p["system"] == "windows" else "linux"].append(p)
    if not any(copied.values()):
        raise ValueError(f"Nothing could be taken. {'; '.join(left)}. It is still on the drive.")
    # A copy stays when the adding fails: the register may name it already. It counts as taken only once the case has it.
    taken, entries = [], []
    for kind, ps in copied.items():
        if not ps:
            continue
        case = got.get("case")
        try:
            new = adding.add(engagement, got.get("spec", spec), kind, [str(home / p["name"]) for p in ps], {"by": by, "via": "USB drive", "note": f"copied from {path}"}, say, sorted(case.evidence) if case else hosts)
        except Exception as exc:        # the other kind may be in the case by now. Then it stays there, and the page has to hear of it
            if not isinstance(exc, (ValueError, OSError)) and not got:
                raise
            left.insert(0, f"{', '.join(p['name'] for p in ps)}: {'it was stopped before this was read' if isinstance(exc, Stopped) else exc}")
            continue
        got = new
        taken += [p["host"] for p in ps]
        entries.append(new["entries"])
    if not got:
        raise ValueError("; ".join(left))
    return {**got, "entries": " and ".join(entries), "taken": taken, "left": left}


def _copy_stream(src: Path, home: Path) -> list[str]:
    """One file of a Mac or a Linux server, whole and as it was when it was collected, or an error."""
    goal, beside = home / src.name, src.with_name(src.name + ".sha256")
    try:
        said = "" if _linked(beside) else beside.read_text(encoding="ascii", errors="replace")[:200]
    except OSError:
        said = ""
    m = re.match(r"([0-9A-Fa-f]{64})\s", said)
    if said and not m:
        raise ValueError(f"{beside.name} cannot be read")
    half = home / f".{src.name}.new"
    try:
        shutil.copyfile(src, half)
        digest = _sha(half)
        if m and digest != m[1].lower():
            raise ValueError("it is not what was collected: its hash is another one than the one that was written on that computer")
        if trouble := overssh._trouble(half, "linux"):
            raise ValueError("it is not whole. " + " ".join(trouble).rstrip("."))
        if goal.exists():               # from a run that ended before the case had it
            if _sha(goal) != digest:
                raise ValueError(f"another or a damaged copy lies in {goal}. Look at it, and move it away")
        else:
            os.replace(half, goal)
    finally:
        half.unlink(missing_ok=True)
    return [] if m else [f"the hash of {src.name}, because that computer wrote none (the file itself was taken)"]


def _sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        while data := f.read(1 << 20):
            digest.update(data)
    return digest.hexdigest()


def _sound(folder: Path) -> str:
    """'' when every file is as its manifest says, else what is wrong."""
    try:
        v = verify_package(folder)
        return "" if v["ok"] else "does not pass its check: " + (", ".join(str(f["name"]) for f in v["files"] if not f["ok"])[:300] or "its manifest names no files")
    except Exception as exc:            # whatever a damaged or made-up manifest leads to
        return f"its manifest cannot be used ({type(exc).__name__})"


def _copy(src: Path, home: Path) -> list[str]:
    """One package, whole and checked, or an error. Returns what was left out: files the manifest does not name."""
    goal = home / src.name
    if goal.exists():                   # from a run that ended before the case had it
        if (goal / "manifest.json").read_bytes() != (src / "manifest.json").read_bytes() or _sound(goal):
            raise ValueError(f"another or a damaged copy lies in {goal}. Look at it, and move it away")
        return []
    files = []
    for folder, subs, names in os.walk(src):
        for n in subs + names:
            if _linked(Path(folder) / n):
                raise ValueError(f"it holds a link ({n}), which no collection has")
        files += [(Path(folder) / n).relative_to(src) for n in names]
    try:
        named = {str(f["name"]).replace("\\", "/") for f in json.loads((src / "manifest.json").read_text(encoding="utf-8-sig"))["files"]} | {"manifest.json"}
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise ValueError("its manifest cannot be used") from exc
    half = home / f".{src.name}.new"
    shutil.rmtree(half, ignore_errors=True)
    try:
        for f in files:
            if f.as_posix() in named:
                (half / f).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src / f, half / f)
        if wrong := _sound(half):
            raise ValueError(wrong)
        os.replace(half, goal)
    finally:
        shutil.rmtree(half, ignore_errors=True)
    extra = [f.as_posix() for f in files if f.as_posix() not in named]
    return [f"{src.name}: {len(extra)} files that its manifest does not name ({', '.join(extra)[:200]})"] if extra else []
