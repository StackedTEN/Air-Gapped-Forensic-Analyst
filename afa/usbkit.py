"""A USB drive for hosts that cannot be reached over the network (plan, v3.3).

The console writes one folder: the collector, the choices made on the page, and one file to start on each computer. What the
customer excluded travels with it, and the computer's own name and addresses are held against it there, where they are known.
The console contacts nothing and starts nothing here.

What comes back is copied beside the engagement first, hashed again there, and then goes the way of all evidence (adding.py),
because the drive will not stay.
"""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

from . import adding
from . import engagement as eng
from .collecting import CHECKS, COLLECTOR, Refused, chosen
from .opening import _folder, _is_package
from .package import verify_package

SCRIPTS = ("Invoke-AfaCollect.ps1", "Invoke-AfaUsbRun.ps1", "AfaLiveMemory.ps1", "AfaProcessMemory.ps1", "AfaSweepCheck.ps1", "AfaMemoryCapture.ps1")
START = "Collect-this-computer.cmd"
_CMD = r"""@echo off
rem Written by the Air-Gapped Forensic Analyst. It collects from the computer it is started on and only reads there.
setlocal
title AFA: collecting from this computer
set "AFA_SELF=%~f0"
set "AFA_KIT=%~dp0"
fltmc >nul 2>&1
if errorlevel 1 (
    echo   Windows asks for administrator rights now, because the security log can be read only with them.
    powershell -NoProfile -Command "Start-Process -FilePath $env:AFA_SELF -Verb RunAs"
    if errorlevel 1 pause
    exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%AFA_KIT%collector\Invoke-AfaUsbRun.ps1" -Settings "%AFA_KIT%settings.json"
set "AFA_END=%errorlevel%"
if not defined AFA_NO_PAUSE pause
exit /b %AFA_END%
"""
_README = """Collecting from a computer with this drive (case {case})

1. Put the drive into the computer. Do not restart the computer before, and clean nothing on it.
2. Double-click Collect-this-computer.cmd and say yes when Windows asks for administrator rights.
3. Wait until the window says "Done". On a busy server that can take an hour or two.
4. Eject the drive and go on to the next computer.

It only reads, and writes to this drive only. If it says STOP, this computer is on the list of what must not be touched:
take the drive out.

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


def write(engagement, place, check: str, options: dict | None, by: str) -> Path:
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
    if missing := [n for n in SCRIPTS if not (COLLECTOR / n).is_file()]:
        raise ValueError(f"The collector is not beside AFA: {', '.join(missing)} is missing from {COLLECTOR}.")
    live, process, no_lsass = CHECKS[check]
    kit = where / f"AFA-{s['case_id']}"
    if kit.exists():
        raise ValueError(f"{kit} exists already. It may hold collections, so nothing is written over it. Take what is on it first, or choose another place.")
    half = where / f".AFA-{s['case_id']}.new"
    shutil.rmtree(half, ignore_errors=True)             # left by a run that was cut off; nobody has collected into it
    (half / "collector").mkdir(parents=True)
    for n in SCRIPTS:
        shutil.copyfile(COLLECTOR / n, half / "collector" / n)
    settings = {"case_id": s["case_id"], **opts, "live_memory_seconds": live and opts["live_memory_seconds"], "process_memory_seconds": process and opts["process_memory_seconds"], "no_lsass_read": no_lsass,
                "exclude": rules, "written_at": eng.now_utc()}
    (half / "settings.json").write_text(json.dumps(settings, indent=1) + "\n", encoding="utf-8")
    (half / START).write_text(_CMD, encoding="ascii", newline="\r\n")
    (half / "READ ME FIRST.txt").write_text(_README.format(case=s["case_id"]), encoding="utf-8", newline="\r\n")
    os.replace(half, kit)
    rows = [{"path": str(kit), "at": settings["written_at"], "by": by}] + [r for r in _kits(engagement) if r["path"] != str(kit)]
    (Path(engagement) / "kits.json").write_text(json.dumps(rows[:50], indent=1) + "\n", encoding="utf-8")
    return kit


def _home(engagement) -> Path:
    e = Path(engagement).resolve()
    return e.parent / f"{e.name}-collections"


def _packages(kit: Path) -> list[dict]:
    out = []
    try:
        folders = sorted(p for p in (kit / "collections").iterdir() if p.is_dir() and not p.is_symlink())
    except OSError:
        return []
    for p in folders:
        host = ""
        if whole := _is_package(p):
            meta = json.loads((p / "manifest.json").read_text(encoding="utf-8-sig")).get("host")
            host = str(meta.get("computer") or "") if isinstance(meta, dict) else ""
        out.append({"name": p.name, "host": host, "whole": whole})
    return out


def _known(name: str, hosts) -> bool:
    return name.split(".")[0].lower() in {h.split(".")[0].lower() for h in hosts}


def status(engagement, hosts=()) -> dict:
    """Every drive that was written for this engagement, and what lies on those that are here now."""
    rows, home = [], _home(engagement)
    for k in _kits(engagement):
        there = (Path(k["path"]) / "settings.json").is_file()
        packages = [{**p, "state": "not finished" if not p["whole"] else "taken" if (home / p["name"]).exists() else "in the case already" if _known(p["host"], hosts) else "new"} for p in (_packages(Path(k["path"])) if there else [])]
        rows.append({**k, "there": there, "packages": packages, "new": sum(p["state"] == "new" for p in packages)})
    return {"kits": rows, "home": str(home)}


def take(engagement, spec: dict, path: str, by: str, say=lambda text="": None, hosts=()) -> dict:
    """Copy what is new from the drive to a place beside the engagement, hash it there, and add it to the case."""
    kit = next((k for k in status(engagement, hosts)["kits"] if k["path"] == path), None)
    if not kit:
        raise ValueError("That drive was not written for this engagement.")
    if not kit["there"]:
        raise ValueError(f"{path} is not there. Put the drive in, and make sure it has the same drive letter as before.")
    fresh, names, left = [], set(), []
    for p in kit["packages"]:
        if p["state"] != "new":
            left += [f"{p['name']}: {p['state']}"] if p["state"] != "taken" else []
        elif p["host"].split(".")[0].lower() in names:
            left.append(f"{p['name']}: a second collection of {p['host']}. Two of one host cannot be read together yet")
        else:
            names.add(p["host"].split(".")[0].lower())
            fresh.append(p)
    if not fresh:
        raise ValueError("There is nothing new on the drive." + (f" {'; '.join(left)}." if left else ""))
    home, copied = _home(engagement), []
    home.mkdir(exist_ok=True)
    try:
        for p in fresh:
            say(f"Copying {p['host']} from the drive")
            half = home / f".{p['name']}.new"
            shutil.rmtree(half, ignore_errors=True)
            shutil.copytree(Path(path) / "collections" / p["name"], half)
            v = verify_package(half)
            if not v["ok"]:
                shutil.rmtree(half)
                raise ValueError(f"{p['name']} does not pass its check after copying ({', '.join(f['name'] for f in v['files'] if not f['ok'])[:300]}). It stays on the drive and was not added.")
            os.replace(half, home / p["name"])
            copied.append(home / p["name"])
        got = adding.add(engagement, spec, "packages", [str(c) for c in copied], {"by": by, "via": "USB drive", "note": f"copied from {path}"}, say, hosts)
    except BaseException:
        for c in copied:                # what did not get into the case is not called taken
            if str(c) not in adding.paths_of(adding.sources_of(engagement)):
                shutil.rmtree(c, ignore_errors=True)
        raise
    return {**got, "taken": [p["host"] for p in fresh], "left": left}
