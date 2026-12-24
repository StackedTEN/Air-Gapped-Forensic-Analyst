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
CHECKS = {"map": (LIVE, 0, False), "read": (LIVE, PROCESS, False), "read_not_lsass": (LIVE, PROCESS, True)}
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
    def start(self, line: dict, check: str, ask_account: bool = True, local: bool | None = None) -> dict:
        """`line`: what `memory_lines` says about the host. A refusal there is one here."""
        if why := self.why_not() or line.get("why_not"):
            raise Refused(why)
        if check not in CHECKS or not line.get("target"):
            raise Refused("Say what to check.")
        live, process, no_lsass = CHECKS[check]
        local = self.on_this_computer(line["host"]) if local is None else local
        with self._lock:
            if busy := next((r for r in map(self.state, list(self._live)) if r["state"] in OPEN), None):
                raise Refused(f"A collection from {busy['host']} is still running. One at a time.")
            now = datetime.now(timezone.utc)
            run = f"console-{now:%Y%m%d-%H%M%S}-{secrets.token_hex(3)}"
            folder = (self.out / run).resolve()
            folder.mkdir(parents=True)
            job = {"host": line["host"], "computer": line["target"], "local": local, "case_id": line.get("case_id") or "", "days": line.get("days") or 7, "profile": line.get("profile") or "quick",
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
        if state == "done" and (wrong := self._wrong(r["folder"], detail, r["job"])):
            state, detail = "failed", wrong
        if state not in OPEN and r["took"] is None:
            r["took"] = seconds
        try:
            lines = (r["folder"] / "run.log").read_text(encoding="utf-8", errors="replace").splitlines()[-6:]
        except OSError:
            lines = []
        return {"id": run, "host": r["job"]["host"], "computer": r["job"]["computer"], "local": r["job"]["local"], "state": state, "detail": detail, "seconds": r["took"] if r["took"] is not None else seconds,
                "lines": lines, "folder": str(r["folder"]), "started_at": r["job"]["started_at"], "memory_seconds": r["job"]["live_memory_seconds"] + r["job"]["process_memory_seconds"]}

    @staticmethod
    def _wrong(folder: Path, name: str, job: dict) -> str:
        """The machine that answered has to be the one that was asked for."""
        meta = _json(folder / name / "manifest.json").get("host")
        said = str((meta if isinstance(meta, dict) else {}).get("computer") or "")
        if said.split(".")[0].lower() != str(job.get("host") or "").split(".")[0].lower():
            return f"The machine that answered calls itself {said or 'nothing'}, not {job.get('host')}. Its package is in {folder} and is not shown as this host."
        return ""

    def package(self, run: str, host: str, case_id: str | None = None) -> Path | None:
        """The finished package of this run, if it is this host's and, when a case is named, this case's."""
        if not run.startswith("console-") or any(c in run for c in "/\\:") or ".." in run:
            return None
        folder = self.out / run
        job, s = _json(folder / "job.json"), _json(folder / "state.json")
        name = str(s.get("detail") or "")
        if s.get("state") != "done" or job.get("host") != host or case_id is not None and job.get("case_id") != case_id or not name or Path(name).name != name or self._wrong(folder, name, job):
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
                out.append({"id": p.name, "host": str(job.get("host") or ""), "case_id": str(job.get("case_id") or ""), "started_at": str(job.get("started_at") or ""), "folder": str(p.resolve()),
                            "state": str(s.get("state")) if s.get("state") in ("done", "failed") else "not finished", "detail": str(s.get("detail") or "")})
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
            if job.get("host") == host and job.get("case_id") == case_id and self.package(p.name, host):
                out.append({"id": p.name, "started_at": job.get("started_at", ""), "folder": str(p.resolve())})
        return out[:20]
