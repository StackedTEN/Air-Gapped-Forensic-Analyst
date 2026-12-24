"""The console's "Collect memory" button: starts the collector for one host of the case and follows it.

The console asked for nothing on a network before this. What keeps the button from being anybody else's: gate.py lets only
this computer and only this page press it. On top of that:

  only this case       the page names a host of the case. The machine's name, the case ID and the days
                       come from its package through `memory_line`, which lets a short list of characters
                       through, and never from the request.
  not what is excluded the engagement's answer is read again at each press.
  no password          Windows asks for the account in the collector's own window. It never reaches the
                       browser, the console or a file.

The values go to the script in a file, as values. No command line is put together from them.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from .memory_line import LIVE, PROCESS

COLLECTOR = Path(__file__).resolve().parent.parent / "collector"
RUNNER, NEEDS = "Invoke-AfaConsoleRun.ps1", ("Invoke-AfaCollect.ps1", "AfaLiveMemory.ps1", "AfaProcessMemory.ps1")
CHECKS = {"map": (LIVE, 0, False), "read": (LIVE, PROCESS, False), "read_not_lsass": (LIVE, PROCESS, True), "none": (0, 0, False)}
# what else a person can choose, with the least, the most and the usual value. The collector has the same limits
NUMBERS = {"days": (1, 365, 7), "file_scan_seconds": (0, 86400, 120), "journal_seconds": (0, 86400, 120), "live_memory_seconds": (30, 86400, LIVE), "process_memory_seconds": (60, 86400, PROCESS),
           "max_events": (100, 1000000, 2000), "host_timeout_seconds": (0, 604800, 0)}
SWITCHES = ("hash_all", "no_raw_logs")
MOST_HOSTS = 50
OPEN = {"starting", "account", "running"}
START_LIMIT = 180        # seconds until the window has to have said that it is there
CLOSED = "The collector's window was closed before it was finished. What it had collected so far is not used."


class Refused(Exception):
    """Why nothing was started, in words for the page."""


def is_administrator() -> bool:
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def powershell() -> str:
    """Windows' own PowerShell by its full path, so that no file of that name elsewhere is started."""
    p = Path(os.environ.get("SystemRoot", "C:\\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    return str(p) if sys.platform == "win32" and p.exists() else ""


def windows_environment() -> dict[str, str]:
    """This environment without PowerShell 7's list of module folders. Started from there, Windows PowerShell would take over that
    list and fail to load its own modules, the one for signatures and accounts among them. Without it, it makes its own."""
    return {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}


def _short(name) -> str:
    return str(name or "").split(".")[0].lower()


def _hosts(job: dict) -> list[dict]:
    """The hosts of a run. A job file from before there could be several has one, and may be damaged."""
    rows = [h for h in job["hosts"] if isinstance(h, dict)] if isinstance(job.get("hosts"), list) else []
    return [{k: str(h.get(k) or "") for k in ("host", "computer", "case_id")} for h in rows or [job]]


def chosen(given: dict | None, line: dict) -> dict:
    """What was chosen on the page, checked: whole numbers inside the collector's own limits, and switches. The rest stays as usual."""
    g, out = given if isinstance(given, dict) else {}, {}
    if unknown := set(g) - set(NUMBERS) - set(SWITCHES) - {"profile"}:
        raise Refused(f"The collector has no such choice: {', '.join(sorted(map(str, unknown)))[:80]}")
    for k, (least, most, usual) in NUMBERS.items():
        v = g.get(k)
        if v is None:
            v = (line.get("days") or usual) if k == "days" else usual
        if type(v) is not int or not least <= v <= most:
            raise Refused(f"{k.replace('_', ' ')}: a whole number from {least} to {most}")
        out[k] = v
    for k in SWITCHES:
        out[k] = g.get(k) is True
    out["profile"] = g.get("profile") or line.get("profile") or "quick"
    if out["profile"] not in ("quick", "full"):
        raise Refused("profile: quick or full")
    return out


def capture_of(given: dict | None) -> dict:
    """A memory image, as it was asked for on the page ({} when it was not). The collector's own checks come after this one."""
    if not given:
        return {}
    g = given if isinstance(given, dict) else {}
    text = lambda k: str(g.get(k) or "").strip()     # noqa: E731
    way = text("way")
    if way not in ("Windows", "Tool"):
        raise Refused("Say how the memory image is taken.")
    if not text("place"):
        raise Refused("Say where the memory image goes: a folder on an external drive or a share.")
    if way == "Windows" and g.get("host_disk") is not True:
        raise Refused("Windows writes its dump to this computer's own disk first, which can overwrite deleted evidence. Accept that, or use a capture tool.")
    out = {"way": way, "place": text("place"), "host_disk": g.get("host_disk") is True}
    if way == "Tool":
        if not text("tool") or not re.fullmatch(r"[0-9a-fA-F]{64}", text("sha256")) or "{image}" not in text("arguments"):
            raise Refused("A capture tool needs its .exe file, the SHA-256 that its maker states, and its arguments with {image} where the image's path goes.")
        if len(text("arguments")) > 1000:
            raise Refused("The tool's arguments are longer than 1,000 characters.")
        out.update(tool=text("tool"), sha256=text("sha256"), arguments=text("arguments"))
    return out


class _Elevated:
    """A process that was started with Windows' own question for administrator rights."""

    def __init__(self, program: str, arguments: str, folder: str):
        import ctypes
        from ctypes import wintypes

        class Info(ctypes.Structure):
            _fields_ = [("cbSize", wintypes.DWORD), ("fMask", wintypes.ULONG), ("hwnd", wintypes.HWND), ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR),
                        ("lpParameters", wintypes.LPCWSTR), ("lpDirectory", wintypes.LPCWSTR), ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE), ("lpIDList", ctypes.c_void_p),
                        ("lpClass", wintypes.LPCWSTR), ("hkeyClass", wintypes.HKEY), ("dwHotKey", wintypes.DWORD), ("hIcon", wintypes.HANDLE), ("hProcess", wintypes.HANDLE)]
        shell = ctypes.WinDLL("shell32", use_last_error=True)
        shell.ShellExecuteExW.argtypes, shell.ShellExecuteExW.restype = [ctypes.POINTER(Info)], wintypes.BOOL
        info = Info(cbSize=ctypes.sizeof(Info), fMask=0x40 | 0x400, lpVerb="runas", lpFile=program, lpParameters=arguments, lpDirectory=folder, nShow=1)     # keep the process; no message box
        modules = os.environ.pop("PSModulePath", None)      # this way of starting takes no environment of its own
        try:
            started = shell.ShellExecuteExW(ctypes.byref(info))
            failed = ctypes.get_last_error()
        finally:
            if modules is not None:
                os.environ["PSModulePath"] = modules
        if not started:
            if failed == 1223:         # ERROR_CANCELLED
                raise Refused("Windows asked for administrator rights and was told no, so nothing was collected.")
            raise Refused(f"Windows did not start the collector (error {failed}).")
        self._kernel, self._handle = ctypes.WinDLL("kernel32"), info.hProcess
        self._kernel.WaitForSingleObject.argtypes, self._kernel.WaitForSingleObject.restype = [wintypes.HANDLE, wintypes.DWORD], wintypes.DWORD

    def poll(self):
        return None if not self._handle or self._kernel.WaitForSingleObject(self._handle, 0) == 258 else 0      # WAIT_TIMEOUT: still running


def launch(job: Path, elevated: bool):
    """The runner in a window of its own, where Windows can ask for the account and the operator can stop it."""
    program, script = powershell(), COLLECTOR / RUNNER
    args = [program, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script), "-Job", str(job)]
    if elevated:
        return _Elevated(program, subprocess.list2cmdline(args[1:]), str(COLLECTOR.parent))
    return subprocess.Popen(args, cwd=COLLECTOR.parent, env=windows_environment(), creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0))


def _json(path: Path) -> dict:
    try:
        d = json.loads(path.read_text(encoding="utf-8-sig"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):          # not there yet, or just being written
        return {}


class Runs:
    """The collections this console started, and the finished ones an earlier console left in the same folder."""

    def __init__(self, out: Path, allowed: bool = True, start=launch, ready=None):
        self.out, self.allowed, self._start, self._ready = Path(out), allowed, start, ready
        self.token, self._lock = secrets.token_urlsafe(24), threading.Lock()
        self._live: dict[str, dict] = {}

    # ---- may it run at all ------------------------------------------------
    def why_not(self) -> str:
        if not self.allowed:
            return "This console was started with --view-only, so it starts nothing."
        if self._ready is not None:
            return self._ready()
        if sys.platform != "win32":
            return "The collector runs on Windows only, and this console does not. Open the case on a Windows workstation to use the button."
        if not powershell():
            return "Windows PowerShell was not found on this computer."
        missing = [n for n in (RUNNER, *NEEDS) if not (COLLECTOR / n).exists()]
        return f"The collector is not beside AFA: {', '.join(missing)} is missing from {COLLECTOR}." if missing else ""

    @staticmethod
    def on_this_computer(host: str) -> bool:
        return str(host).split(".")[0].lower() == socket.gethostname().split(".")[0].lower()

    # ---- start ------------------------------------------------------------
    def start(self, line: dict, check: str, ask_account: bool = True, local: bool | None = None, options: dict | None = None, capture: dict | None = None, others: list[dict] = ()) -> dict:
        """`line`: what `memory_lines` says about the host, and `others` the same about more hosts for the same run. A refusal there is one here."""
        lines = [line, *others]
        if why := self.why_not():
            raise Refused(why)
        for x in lines:
            if x.get("why_not"):
                raise Refused(f"{x['host']}: {x['why_not']}" if others else x["why_not"])
        if check not in CHECKS or not all(x.get("target") for x in lines):
            raise Refused("Say what to check.")
        if len(lines) > MOST_HOSTS or len({_short(x["host"]) for x in lines}) < len(lines):
            raise Refused(f"At most {MOST_HOSTS} hosts in one go, and no two with the same short name: a package gives only that.")
        live, process, no_lsass = CHECKS[check]
        opts, image = chosen(options, line), capture_of(capture)
        live, process = live and opts["live_memory_seconds"], process and opts["process_memory_seconds"]
        local = (len(lines) == 1 and self.on_this_computer(line["host"])) if local is None else local
        if len(lines) > 1 and any(self.on_this_computer(x["host"]) for x in lines):
            raise Refused("The computer on which the console runs is collected by itself, without the network. Leave it out here.")
        if image and not local:
            raise Refused("A memory image is taken only of the computer on which the console runs.")
        with self._lock:
            if busy := next((r for r in map(self.state, list(self._live)) if r["state"] in OPEN), None):
                raise Refused(f"A collection from {busy['host']} is still running. One at a time.")
            now = datetime.now(timezone.utc)
            run = f"console-{now:%Y%m%d-%H%M%S}-{secrets.token_hex(3)}"
            folder = (self.out / run).resolve()
            folder.mkdir(parents=True)
            job = {"host": line["host"], "computer": line["target"], "hosts": [{"host": x["host"], "computer": x["target"], "case_id": x.get("case_id") or ""} for x in lines], "local": local, "case_id": line.get("case_id") or "", **opts, "capture": image,
                   "live_memory_seconds": live, "process_memory_seconds": process, "no_lsass_read": no_lsass, "ask_account": bool(ask_account) and not local, "started_at": now.isoformat(timespec="seconds")}
            (folder / "job.json").write_text(json.dumps(job, indent=2), encoding="utf-8")
            try:
                handle = self._start(folder / "job.json", local and not is_administrator())
            except OSError as e:
                raise Refused(f"The collector could not be started: {e}") from e
            self._live[run] = {"folder": folder, "job": job, "handle": handle, "began": time.monotonic(), "took": None}
        return self.state(run)

    # ---- follow -----------------------------------------------------------
    def state(self, run: str) -> dict:
        r = self._live.get(run)
        if not r:
            return {}
        s, seconds = _json(r["folder"] / "state.json"), int(time.monotonic() - r["began"])
        state, detail = str(s.get("state") or "starting"), str(s.get("detail") or "")
        if state in OPEN and (r["handle"] is not None and r["handle"].poll() is not None):
            s = _json(r["folder"] / "state.json")               # it may have written its last word in between
            state, detail = (str(s["state"]), str(s.get("detail") or "")) if s.get("state") in ("done", "failed") else ("failed", CLOSED)
        elif state == "starting" and seconds > START_LIMIT:
            state, detail = "failed", "The collector's window did not start. A security product may have stopped it."
        state, detail, hosts = self._judge(r["folder"], r["job"], state, detail)
        if state not in OPEN and r["took"] is None:
            r["took"] = seconds
        try:
            lines = (r["folder"] / "run.log").read_text(encoding="utf-8", errors="replace").splitlines()[-6:]
        except OSError:
            lines = []
        return {"id": run, "image": self._image(r["folder"], detail) if r["job"]["capture"] and state == "done" else [], "hosts": hosts, "stopping": state in OPEN and (r["folder"] / "stop").exists(), "can_stop": not r["job"]["capture"], "host": r["job"]["host"], "computer": r["job"]["computer"], "local": r["job"]["local"], "state": state, "detail": detail, "seconds": r["took"] if r["took"] is not None else seconds,
                "lines": lines, "folder": str(r["folder"]), "started_at": r["job"]["started_at"], "memory_seconds": r["job"]["live_memory_seconds"] + r["job"]["process_memory_seconds"]}

    def stop(self, run: str) -> dict:
        """Asks the collector to end. It takes its staging folder off the hosts first, which closing its window would not."""
        r = self._live.get(run)
        if r and self.state(run)["state"] in OPEN:
            if r["job"]["capture"]:
                raise Refused("A memory image is being taken. Stopping in the middle could leave the tool's driver behind, so let it finish.")
            (r["folder"] / "stop").write_text("", encoding="utf-8")
        return self.state(run)

    @staticmethod
    def _packages(folder: Path) -> dict[str, str]:
        """The packages of a run by the name that each machine gives itself."""
        out: dict[str, str] = {}
        try:
            for p in sorted(folder.iterdir()):
                meta = _json(p / "manifest.json").get("host") if p.is_dir() else None
                if isinstance(meta, dict) and meta.get("computer"):
                    out.setdefault(_short(meta["computer"]), p.name)
        except OSError:
            pass
        return out

    def _each(self, folder: Path, asked: list[dict], state: str) -> list[dict]:
        """How it went for each host. One without a package is never silently missing."""
        have = self._packages(folder) if state not in ("starting", "account") else {}
        try:
            log = (folder / "run.log").read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            log = []
        out = []
        for h in asked:
            named = [x.split(":", 1)[1].strip() for x in log if x.startswith(("WARNING", "ERROR")) and any(n and re.search(rf"(?<![\w.-]){re.escape(n)}(?![\w-]|\.\w)", x) for n in (h["computer"], h["host"]))]
            left = [x for x in named if "Delete that folder" in x or "staging folder" in x]           # something of ours may still be on that host
            if (name := have.get(_short(h["host"]))) and not self._wrong(folder, name, h):
                out.append({**h, "state": "done", "detail": name, "left": left})
                continue
            why = " ".join(dict.fromkeys(named[:1] + left))
            if name:
                why = self._wrong(folder, name, h)
            out.append({**h, "state": state if state in OPEN else "failed", "detail": why or ("" if state in OPEN else "No package came from it."), "left": left})
        return out

    def _judge(self, folder: Path, job: dict, state: str, detail: str) -> tuple[str, str, list[dict]]:
        """How the run ended, for the page now and for a later start of the console alike."""
        asked = _hosts(job)
        if state == "done" and len(asked) == 1 and (wrong := self._wrong(folder, detail, asked[0])):
            state, detail = "failed", wrong
        hosts = self._each(folder, asked, state)
        if state == "done" and not any(h["state"] == "done" for h in hosts):
            state, detail = "failed", "; ".join(f"{h['host']}: {h['detail']}" for h in hosts[:5])
        return state, detail, hosts

    @staticmethod
    def _image(folder: Path, name: str) -> list[list[str]]:
        """What became of the memory image. A run can end well without one."""
        from .capture import from_manifest, rows
        return [list(x) for x in rows(from_manifest(_json(folder / name / "manifest.json")))] or [["Memory capture", "The package says nothing about a memory image, so do not count on one."]]

    @staticmethod
    def _wrong(folder: Path, name: str, asked: dict) -> str:
        """The machine that answered has to be the one that was asked for."""
        meta = _json(folder / name / "manifest.json").get("host")
        meta = meta if isinstance(meta, dict) else {}
        said, domain = str(meta.get("computer") or ""), str(meta.get("domain") or "").lower()
        if _short(said) != _short(asked.get("host")):
            return f"The machine that answered calls itself {said or 'nothing'}, not {asked.get('host')}. Its package is in {folder} and is not shown as this host."
        wanted = str(asked.get("computer") or "").partition(".")[2].lower()
        if wanted and domain and "." in domain and _short(asked.get("computer")) == _short(asked.get("host")) and wanted != domain:
            return f"The machine that answered is {said} of {domain}, not of {wanted}. Its package is in {folder} and is not shown as this host."
        return ""

    def package(self, run: str, host: str, case_id: str | None = None) -> Path | None:
        """The finished package of this run, if it is this host's and, when a case is named, this case's."""
        if not run.startswith("console-") or any(c in run for c in "/\\:") or ".." in run:
            return None
        folder = self.out / run
        job, s = _json(folder / "job.json"), _json(folder / "state.json")
        hosts = _hosts(job)
        asked = next((h for h in hosts if h["host"] == host), None)
        name = str(s.get("detail") or "") if len(hosts) == 1 else self._packages(folder).get(_short(host), "")
        # each host belongs to the case ID that its own first package had: a case can hold several
        if s.get("state") != "done" or not asked or case_id is not None and asked["case_id"] != case_id or not name or Path(name).name != name or self._wrong(folder, name, asked):
            return None
        return folder / name

    def earlier(self) -> list[dict]:
        """What an earlier start of the console collected into the same folder, newest first."""
        out = []
        try:
            folders = sorted((p for p in self.out.iterdir() if p.is_dir() and p.name.startswith("console-")), reverse=True)[:50]
        except OSError:
            return []
        for p in folders:
            job, s = _json(p / "job.json"), _json(p / "state.json")
            if job:
                state, detail, hosts = self._judge(p, job, str(s.get("state")), str(s.get("detail") or "")) if s.get("state") in ("done", "failed") else ("not finished", "", [])
                out.append({"id": p.name, "host": ", ".join(h["host"] for h in _hosts(job)), "hosts": hosts, "case_id": str(job.get("case_id") or ""), "started_at": str(job.get("started_at") or ""), "folder": str(p.resolve()), "state": state, "detail": detail})
        return out

    def finished(self, host: str, case_id: str) -> list[dict]:
        """Newest first: the packages the button brought for this host of this case, from this folder."""
        out = []
        try:
            folders = sorted((p for p in self.out.iterdir() if p.is_dir() and p.name.startswith("console-")), reverse=True)[:200]
        except OSError:
            return []
        for p in folders:
            job = _json(p / "job.json")
            if self.package(p.name, host, case_id):
                out.append({"id": p.name, "started_at": job.get("started_at", ""), "folder": str(p.resolve())})
        return out[:20]
