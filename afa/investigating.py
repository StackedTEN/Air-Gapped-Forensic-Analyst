"""The pages "Automated investigation", "Enterprise threat hunt", "Collect hosts" and "Collect Linux, macOS and VMware": one press, and AFA picks, collects and analyzes the machines itself (plan, v3.3 to v3.5).

The work is done by Invoke-AfaSweep.ps1 in a window of its own. This module checks what was asked for, starts it, reads what it
writes down, and stops it. What keeps it inside its fence:

  a scope, always       nothing starts without one, and no machine outside it is contacted.
  what must not be      with an engagement its answer counts, read again at each start. Without one the page has to say it:
  touched               a list, or that nothing is left out. An exclusion always wins over the scope.
  no password           Windows asks for the account in the window of the run. It never reaches the page or a file.
  every list first      each round writes which machines it will contact, and why, before it contacts them.

The values go to the script in a file, as values. No command line is put together from them.

Linux and ESXi servers are collected over SSH by serverruns.py, in the same window: by themselves from any workstation, or as the
first part of an investigation of Windows machines, which then looks for what they showed, and in them for what it finds.
"""

from __future__ import annotations

import json
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from . import collecting, serverruns
from .opening import BASES
from .collecting import CHECKS, CLOSED, COLLECTOR, OPEN, START_LIMIT, Refused, _Elevated, _json, is_administrator, powershell, windows_environment

NAMES = {"investigate": "An investigation", "hunt": "A hunt", "collect": "A collection", "servers": "A collection of servers"}
RUNNER = "Invoke-AfaInvestigateRun.ps1"
NEEDS = ("Invoke-AfaSweep.ps1", "AfaSweepCheck.ps1", *collecting.NEEDS)
# least, most, usual
NUMBERS = {"days": (1, 365, 30), "max_events": (100, 1000000, 20000), "max_hosts": (1, 10000, 100), "max_rounds": (1, 100, 100), "max_hunt_hosts": (5, 10000, 200), "host_minutes": (1, 10080, 120)}
MOST_ENTRIES, MOST_INDICATORS, ROWS = 2000, 2000, 200
REPORTS = ("report", "readout", "blocklist", "campaign", "targets", "findings", "sweep", "stack", "hunt", "attack-map", "checks")
STEPS = {"scope": "Reading the authorized scope", "servers": "Collecting the servers. Passwords are asked for in the window of the run", "hunt": "Collecting lightly from every host", "compare": "Comparing the hosts with each other", "first": "Collecting the hosts you named",
         "analyze": "Analyzing everything collected so far", "check": "Looking for the indicators on the hosts in the authorized scope", "collect": "Collecting the hosts that came up", "again": "Collecting once more, further back in time", "finish": "Putting the answer together", "done": "Done"}
_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,252}\.?")
_PATTERN = re.compile(r"[A-Za-z0-9_*?][A-Za-z0-9_.*?-]{0,252}")
_DOMAIN = re.compile(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+")
_DIRECTORY = re.compile(r"(?i)(?:OU|CN|DC)=[^\x00-\x1f\"'`$;|&<>]{1,400}")


def _network(text: str):
    import ipaddress
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


def entries(text, what: str, patterns: bool = False) -> list[str]:
    """Machines as a person writes them: one on a line, or with commas. An OU keeps its commas. ValueError names what cannot be read,
    because an entry that fences nothing must never pass in silence. The script asks the same questions again."""
    out = []
    for line in (text if isinstance(text, list) else str(text or "").splitlines()):
        line = str(line).split("#")[0].strip()
        if not line:
            continue
        for x in [line] if _DIRECTORY.fullmatch(line) else [p.strip() for p in re.split(r"[,;\s]+", line) if p.strip()]:
            if _DIRECTORY.fullmatch(x):
                out.append(x)
                continue
            net = _network(x)
            if net is not None:
                if not patterns and net.version == 4 and net.num_addresses > 1024:
                    raise Refused(f"{what}: {x} holds {net.num_addresses:,} addresses. One network may hold 1,024 at most: name smaller ones, or use the domain.")
            elif not (_PATTERN if patterns else _NAME).fullmatch(x) or re.fullmatch(r"[0-9.*?/-]+", x):
                raise Refused(f"{what}: {x[:80]!r} is no host name, address, network or OU" + ("." if patterns else ". A pattern with * works only where hosts are left out."))
            out.append(x.rstrip("."))
    if len(out) > MOST_ENTRIES:
        raise Refused(f"{what}: {len(out):,} entries. {MOST_ENTRIES:,} is the most; use networks, an OU or the domain.")
    return list(dict.fromkeys(out))


def _days(given: dict, engaged: dict | None) -> dict:
    """Without a number from the page, the engagement's own: to the day it was noticed and 30 days before it. It is a number within the collector's limits."""
    least, most, _ = NUMBERS["days"]
    own = (engaged or {}).get("days")
    return {"days": own} if given.get("days") is None and type(own) is int and least <= own <= most else {}


def _number(given: dict, k: str) -> int:
    least, most, usual = NUMBERS[k]
    v = given.get(k)
    if v is None:
        return usual
    if type(v) is not int or not least <= v <= most:
        raise Refused(f"{k.replace('_', ' ')}: a whole number from {least:,} to {most:,}")
    return v


ALONE = "What a vCenter Server says goes beside the hosts of a case and makes none by itself. Name a Linux server or an ESXi host too, or open the engagement it belongs to first."
ONLY = "Only a vCenter Server could be collected, and that makes no case by itself. Its file is kept. Open the case it belongs to and add it there, under Add evidence: "


def _exclusions(b: dict, engaged: dict | None) -> list[str]:
    from .engagement import UNKNOWN
    if engaged:
        if engaged["exclude"] == UNKNOWN:
            raise Refused("The engagement does not say yet what must never be touched. Answer that on the page Intake questionnaire first.")
        return entries(list(engaged["exclude"]), "Exclusions", True)
    exclude = entries(b.get("exclude"), "Exclusions", True)
    if not exclude and b.get("nothing_excluded") is not True:
        raise Refused("Say what must never be touched, such as medical devices or a plant's control system, or tick that nothing is left out.")
    return exclude


def _whose(b: dict, engaged: dict | None) -> dict:
    if not str(b.get("by") or "").strip():
        raise Refused("Say who you are: the name stands in the packages, in the evidence register and in the report.")
    case_id = str((engaged or {}).get("case_id") or b.get("case_id") or "").strip()
    if case_id and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", case_id):
        raise Refused("The case number may hold letters, digits, dot, dash and underscore (64 at most).")
    return {"case_id": case_id, "engaged": bool(engaged)}


def asked(body: dict, engaged: dict | None = None, have_case: bool = False, named=()) -> dict:
    """What a person asked for on the page, checked. `engaged`: the exclusions, the domain, the case number and the days back of the engagement that is open.
    `named`: the machines that the open case's evidence names, which are never a scope by themselves."""
    from .intel import parse_intel
    b, kind = body if isinstance(body, dict) else {}, str(body.get("kind") or "")
    if kind not in NAMES:
        raise Refused("Say whether to investigate, to hunt or to collect.")
    try:
        there = serverruns.asked(b) if kind in ("investigate", "hunt", "servers") else {}
    except serverruns.Refused as e:
        raise Refused(str(e)) from None
    if kind == "servers":
        if not there:
            raise Refused("Name at least one Linux server, Mac, ESXi host or vCenter Server.")
        if not engaged and all(r["system"] == "vcenter" for r in there["rows"]):
            raise Refused(ALONE)
        return {"kind": kind, "start": "servers", "start_with": [], "domain": "", "scope": [], "exclude": _exclusions(b, engaged), "indicators": [], "memory": "none", **_whose(b, engaged), "follow": there["onward"],
                "targets_only": False, "ask_each_round": False, "ask_account": False, "servers": there, **{k: NUMBERS[k][2] for k in NUMBERS}}
    domain = str(b.get("domain") or "").strip()
    if domain and not _DOMAIN.fullmatch(domain):
        raise Refused("The domain needs its full name, for example corp.example.")
    scope, chosen = entries(b.get("scope"), "The scope"), []
    if kind == "collect" and b.get("first") == "host":
        chosen = entries(b.get("host"), "The hosts")
        if not chosen:
            raise Refused("Name at least one host.")
        if any("=" in n or ((net := _network(n)) and net.num_addresses > 1) for n in chosen):
            raise Refused("The list takes names and addresses. A network or an OU belongs to the authorized scope.")
        chosen = list(dict.fromkeys(str(net.network_address) if (net := _network(n)) else n for n in chosen))
        if b.get("list_is_scope") is True and (theirs := [n for n in chosen if n.lower() in {str(x).lower() for x in named}]):
            raise Refused(f"The evidence names {', '.join(theirs[:5])}{' and more' if len(theirs) > 5 else ''}. Such a name was typed by whoever left it there, so the list cannot be its own authorized scope. Say the authorized scope below.")
        if b.get("list_is_scope") is True:
            scope = scope + [n for n in chosen if n not in scope]
    if not domain and not scope:
        raise Refused("Say which hosts are in the authorized scope: the domain, or names, addresses, networks or OUs. Nothing outside it is ever contacted.")
    exclude = _exclusions(b, engaged)
    if there and any("=" in x for x in exclude):
        raise Refused("An OU among what must never be touched cannot be held against a Linux, ESXi or vCenter server. Name those hosts with a pattern or a network.")
    lines = [x for x in str(b.get("indicators") or "").splitlines() if x.strip()]
    iocs = parse_intel(lines) if lines else []
    if len(iocs) > MOST_INDICATORS:
        raise Refused(f"{len(iocs):,} indicators. {MOST_INDICATORS:,} is the most one check takes.")
    first, start, names = str(b.get("first") or ""), "", []
    if kind == "investigate":
        if first == "host":
            names = entries(b.get("host"), "The first host")
            if not names:
                raise Refused("Name the first host: the one where something was noticed.")
            if any("=" in n or ((net := _network(n)) and net.num_addresses > 1) for n in names) or len(names) > 25:
                raise Refused("The first host is a name or an address, or up to 25 of them.")
        elif first == "case" and not have_case:
            raise Refused("No case is open to go on from.")
        elif first == "indicators" and not iocs:
            raise Refused("Give at least one indicator: an address, a domain, a hash, a file or an account.")
        elif first == "servers" and all(r["system"] == "vcenter" for r in there.get("rows") or []):
            raise Refused("Name at least one Linux server, Mac or ESXi host to begin with.")
        elif first not in ("case", "indicators", "here", "servers"):
            raise Refused("Say where to begin.")
        start = first
    if kind == "collect":
        if first not in ("host", "scope"):
            raise Refused("Say which hosts to collect.")
        start, names, iocs = first, chosen, []
    who = _whose(b, engaged)
    memory = str(b.get("memory") or "map")
    if memory not in CHECKS:
        raise Refused("Say what to do about memory.")
    return {"kind": kind, "start": start, "start_with": names, "domain": domain, "scope": scope, "exclude": exclude, "indicators": lines if iocs else [], "memory": memory, **who, "servers": there or None, "follow": b.get("follow") is True,
            "targets_only": b.get("targets_only") is True, "ask_each_round": b.get("ask_each_round") is True, "ask_account": b.get("ask_account") is not False, **{k: _number(b, k) for k in NUMBERS}, **_days(b, engaged)}


def launch(job: Path, elevated: bool):
    if _json(job).get("kind") == "servers":
        return serverruns.launch(job)
    program, script = powershell(), COLLECTOR / RUNNER
    args = [program, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script), "-Job", str(job)]
    if elevated:
        return _Elevated(program, subprocess.list2cmdline(args[1:]), str(COLLECTOR.parent))
    return subprocess.Popen(args, cwd=COLLECTOR.parent, env=windows_environment(), creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0))


class Investigations:
    """The investigations and hunts this console started, and those an earlier start of it left in the same folder."""

    def __init__(self, out: Path, allowed: bool = True, start=launch, ready=None, busy=lambda: ""):
        self.out, self.allowed, self._start, self._ready, self._busy = Path(out), allowed, start, ready, busy
        self._lock, self._live, self._last = threading.Lock(), {}, {}

    def why_not(self, kind: str = "investigate") -> str:
        if not self.allowed:
            return "This console was started with --view-only, so it starts nothing."
        if self._ready is not None:
            return self._ready()
        if kind == "servers":
            return self.no_ssh()
        if sys.platform != "win32":
            return "This runs from a Windows workstation, and this console does not run on one. Open AFA on a Windows computer to use it."
        if not powershell():
            return "Windows PowerShell was not found on this computer."
        missing = [n for n in (RUNNER, *NEEDS) if not (COLLECTOR / n).exists()]
        return f"The collector is not beside AFA: {', '.join(missing)} is missing from {COLLECTOR}." if missing else ""

    @staticmethod
    def no_ssh() -> str:
        if not shutil.which("ssh"):
            return "This computer has no ssh. On Windows it is an optional feature: Settings > System > Optional features > OpenSSH Client."
        if sys.platform != "win32" and not serverruns.terminal():
            return "ssh asks its questions in a window, and no program that opens one was found here (xterm, for example). Start the console on a desktop, or collect with `afa collect-linux`, `afa collect-macos` and `afa collect-esxi`."
        return ""

    # ---- start ------------------------------------------------------------
    def start(self, want: dict, by: str = "", packages: list[str] = (), beside: dict | None = None) -> dict:
        """`want` comes from asked(). `packages`: those of the open case, to go on from. They are copied, so that the case's own folder stays as it is.
        `beside`: the case's Linux and ESXi hosts, which are read where they lie."""
        if why := self.why_not(want["kind"]) or want.get("servers") and self._ready is None and self.no_ssh():
            raise Refused(why)
        with self._lock:
            if going := self.running():
                raise Refused(f"{NAMES[going['kind']]} is still running. One at a time.")
            if why := self._busy():
                raise Refused(why)
            now = datetime.now(timezone.utc)
            run = f"{want['kind']}-{now:%Y%m%d-%H%M%S}-{secrets.token_hex(3)}"
            folder = (self.out / run).resolve()
            (folder / "packages").mkdir(parents=True)
            case_id = want["case_id"] or f"IR-{now:%Y%m%d-%H%M%S}"
            copied = []
            if want["start"] == "case":
                for p in map(Path, packages):
                    to = folder / "packages" / p.name
                    if to.exists():
                        to = folder / "packages" / f"{secrets.token_hex(3)}-{p.name}"
                    shutil.copytree(p, to) if p.is_dir() else shutil.copyfile(p, to)
                    copied.append(to.name)
            if want["indicators"]:
                (folder / "indicators.txt").write_text("\n".join(want["indicators"]) + "\n", encoding="utf-8", newline="\n")
            live, process, no_lsass = CHECKS[want["memory"]]
            job = {**want, "case_id": case_id, "operator": by, "python": sys.executable, "folder": str(folder), "packages": str(folder / "packages"), "run": str(folder / "run"), "iocs": str(folder / "indicators.txt") if want["indicators"] else "",
                   "copied": copied, "beside": {k: [str(Path(p).resolve()) for p in ([v] if isinstance(v, str) else v)] for k, v in (beside or {}).items() if v}, "live_memory_seconds": live, "process_memory_seconds": process, "no_lsass_read": no_lsass, "started_at": now.isoformat(timespec="seconds")}
            (folder / "job.json").write_text(json.dumps(job, indent=2), encoding="utf-8")
            try:
                handle = self._start(folder / "job.json", want["start"] == "here" and not is_administrator())
            except OSError as e:
                raise Refused(f"The run could not be started: {e}") from e
            self._live[run] = {"folder": folder, "handle": handle, "began": time.monotonic(), "took": None}
        return self.state(run)

    # ---- follow -----------------------------------------------------------
    def running(self) -> dict | None:
        return next((s for s in map(self.state, list(self._live)) if s["state"] in OPEN), None)

    def _folder(self, run: str) -> Path | None:
        if run in self._live:
            return self._live[run]["folder"]
        if not re.fullmatch(r"(?:investigate|hunt|collect|servers)-\d{8}-\d{6}-[0-9a-f]{6}", run or ""):
            return None
        p = self.out / run
        return p if (p / "job.json").is_file() else None

    def state(self, run: str) -> dict:
        """Everything the page shows about one run ({} when there is none of that name)."""
        folder = self._folder(run)
        if not folder:
            return {}
        live, job, s = self._live.get(run), _json(folder / "job.json"), _json(folder / "state.json")
        state, detail = str(s.get("state") or "starting"), str(s.get("detail") or "")
        seconds = int(time.monotonic() - live["began"]) if live else 0
        if live:
            if state in OPEN and live["handle"] is not None and live["handle"].poll() is not None:
                s = _json(folder / "state.json")
                state, detail = (str(s["state"]), str(s.get("detail") or "")) if s.get("state") in ("done", "failed") else ("failed", CLOSED.replace("What it had collected so far is not used.", "What it had collected so far can be opened."))
            elif state == "starting" and seconds > START_LIMIT:
                state, detail = "failed", "The window of the run did not start. A security product may have stopped it."
            if state not in OPEN and live["took"] is None:
                live["took"] = seconds
            seconds = live["took"] if live["took"] is not None else seconds
        elif state in OPEN:
            state, detail = "failed", "The console was closed while this ran. If its window is still open it goes on by itself; what it collected can be opened."
        record = _json(folder / "run" / "sweep-run.json") or self._last.get(run) or {}
        if record:
            self._last[run] = record
        try:
            lines = (folder / "run.log").read_text(encoding="utf-8", errors="replace").splitlines()[-8:]
        except OSError:
            lines = []
        out = {"id": run, "kind": str(job.get("kind") or "investigate"), "state": state, "detail": detail, "seconds": seconds, "started_at": str(job.get("started_at") or ""), "case_id": str(job.get("case_id") or ""), "folder": str(folder),
               "operator": str(job.get("operator") or ""), "start": str(job.get("start") or ""), "start_with": job.get("start_with") or [], "scope": [x for x in [str(job.get("domain") or "")] if x] + list(job.get("scope") or []), "exclude": job.get("exclude") or [], "follow": job.get("follow") is True,
               "limits": {k: job.get(k) for k in ("max_hosts", "max_rounds", "max_hunt_hosts", "days")}, "stopping": state in OPEN and (folder / "stop").exists(), "lines": lines, **self._told(folder, record, state in OPEN)}
        out["servers"] = self._servers(folder, job)
        out["server_count"] = (out["servers"] or {}).get("got", 0)
        if out["kind"] in ("investigate", "hunt") and state == "running" and out["servers"] and not out["servers"]["over"]:
            out["now"] = {**out["now"], "step": "servers", "text": STEPS["servers"], "hosts": [r["host"] for r in out["servers"]["rows"] if r["state"] == "running"]}
        if out["kind"] == "servers":
            out["stopped"] = out["servers"]["stopped"] if out["servers"] else ""
        out["can_open"] = state not in OPEN and (out["packages"] > 0 or bool(out["servers"] and out["servers"]["got"]))
        spec = self.spec(run) if out["can_open"] and not out["packages"] else {}
        out["only"] = spec.get("vcenter") or [] if not any(spec.get(k) for k in BASES) else []
        if out["only"] and job.get("engaged") is not True:
            out["can_open"], out["detail"] = False, f"{detail} {ONLY}{', '.join(out['only'])}".strip()
        out["can_open_hunt"] = out["hunt_packages"] > 0 and (state not in OPEN or out["now"]["step"] not in ("scope", "hunt"))
        return out

    @staticmethod
    def _servers(folder: Path, job: dict) -> dict | None:
        """The Linux and ESXi servers of a run: each with how it went, and where they lead further. None when the run has none."""
        if not isinstance(job.get("servers"), dict):
            return None
        r = _json(folder / "servers" / "run.json")
        rows = [x for x in r.get("servers") or [] if isinstance(x, dict)] or [{**x, "state": "waiting", "why": ""} for x in job["servers"].get("rows") or []]
        keep = ("system", "host", "account", "port", "state", "why", "seconds", "from", "because")
        return {"rows": [{k: x.get(k, "") for k in keep} for x in rows], "got": sum(x.get("state") == "done" for x in rows), "further": [{k: str(x.get(k) or "") for k in ("host", "from", "what", "why")} for x in r.get("further") or [] if isinstance(x, dict)][:ROWS],
                "stopped": str(r.get("stopped") or ""), "over": bool(r.get("finished_at")), "onward": job["servers"].get("onward") is True, "scope": job["servers"].get("scope") or []}

    @staticmethod
    def _there(folder: Path) -> list[Path]:
        """The packages in a folder, each once: the collector writes a .zip beside the folder of the same name."""
        try:
            all_ = sorted(folder.iterdir())
        except OSError:
            return []
        dirs = [p for p in all_ if p.is_dir() and (p / "manifest.json").is_file()]
        names = {p.name for p in dirs}
        return dirs + [p for p in all_ if p.suffix.lower() == ".zip" and p.is_file() and p.stem not in names]

    def _told(self, folder: Path, r: dict, going: bool) -> dict:
        """What the run wrote about itself, in the page's form."""
        rows = lambda v: [x for x in v if isinstance(x, dict)] if isinstance(v, list) else [v] if isinstance(v, dict) and v else []     # noqa: E731  (PowerShell writes a list of one as the one)
        names = lambda v: [str(x) for x in (v if isinstance(v, list) else [v] if v else [])]                                          # noqa: E731
        now = r.get("now") if isinstance(r.get("now"), dict) else {}
        step = str(now.get("step") or "scope")
        rounds = []
        for x in rows(r.get("rounds")):
            n = x.get("round")
            check = _json(folder / "run" / f"round-{n:02d}" / "check.json") if type(n) is int else {}
            looked = rows(check.get("check"))
            rounds.append({"round": n, "indicators": x.get("indicators") or 0, "new_indicators": check.get("new_indicators") or 0, "checked": x.get("checked") or 0, "check": looked[:ROWS], "collect": rows(x.get("collect"))[:ROWS], "added": names(x.get("added"))})
        first = r.get("first") if isinstance(r.get("first"), dict) else {}
        hunt = r.get("hunt") if isinstance(r.get("hunt"), dict) else {}
        lists = {k: rows(r.get(k))[:ROWS] for k in ("left", "out_of_scope", "could_not_collect", "not_answering", "ordinary", "further", "not_again")}
        return {"now": {"step": step, "text": STEPS.get(step, step), "hosts": names(now.get("hosts"))[:ROWS], "since": str(now.get("since") or "")}, "in_scope": (r.get("scope") or {}).get("hosts") if isinstance(r.get("scope"), dict) else None,
                "first": {"asked": names(first.get("asked")), "got": names(first.get("got"))}, "rounds": rounds, "stopped": str(r.get("stopped") or ""), "still_named": names(r.get("still_named")), "trouble": names(r.get("trouble")), **lists,
                "hunt": {"asked": len(names(hunt.get("asked"))), "got": len(names(hunt.get("got"))), "no_package": names(hunt.get("no_package"))[:ROWS], "not_contacted": rows(hunt.get("not_contacted"))[:ROWS], "leads": hunt.get("leads") or 0,
                         "followed": rows(hunt.get("followed"))[:ROWS], "indicators": rows(hunt.get("indicators"))[:ROWS]} if hunt else None,
                "packages": len(self._there(folder / "packages")), "hunt_packages": len(self._there(folder / "run" / "hunt" / "packages")), "complete": None if going else _json(folder / "run" / "complete.json") or None}

    def stop(self, run: str) -> dict:
        """Asks the run to end. What is on its way is finished or taken off the hosts first, and nothing further is contacted."""
        s = self.state(run)
        if s and s["state"] in OPEN:
            (self._live[run]["folder"] / "stop").write_text("", encoding="utf-8")
            s = self.state(run)
        return s

    def spec(self, run: str, hunt: bool = False) -> dict:
        """What to open after a run: its packages, with the light checks beside them. Of a hunt, the light packages."""
        folder = self._folder(run)
        if not folder:
            return {}
        if hunt:
            return {"packages": str(folder / "run" / "hunt" / "packages"), **self._server_folders(folder)}
        checks, own, had = folder / "run" / "checks", self._server_folders(folder), _json(folder / "job.json").get("beside") or {}
        theirs = {k: [*had.get(k, []), *own.get(k, [])] for k in serverruns.SYSTEMS if had.get(k) or own.get(k)}
        return {**({"packages": str(folder / "packages")} if self._there(folder / "packages") or not theirs else {}), **theirs, **({"checks": [str(checks)]} if checks.is_dir() else {})}

    @staticmethod
    def _server_folders(folder: Path) -> dict:
        """The folder of each system that holds a whole collection. Each vCenter Server has a folder of its own."""
        out = {s: [str(folder / "servers" / s)] for s in ("linux", "esxi") if any(not f.stem.endswith("-not-finished") for f in (folder / "servers" / s).glob("*.afa"))}
        if theirs := sorted({str(f.parent) for f in (folder / "servers" / "vcenter").glob("*/*.json")}):
            out["vcenter"] = theirs
        return out

    def new_packages(self, run: str) -> list[str]:
        """What the run itself brought, without the copies it went on from."""
        folder = self._folder(run)
        if not folder:
            return []
        had = set(_json(folder / "job.json").get("copied") or [])
        return sorted(str(p) for p in self._there(folder / "packages") if p.name not in had)

    def new_servers(self, run: str) -> dict:
        """The same for the Linux and ESXi servers: the folder of each system that holds one."""
        folder = self._folder(run)
        return self._server_folders(folder) if folder else {}

    def settle(self, run: str, by: str, say=lambda text="": None) -> dict:
        """The end of an investigation: an engagement of its own around what came back, everything in the evidence register, and the
        reports written. Opening it a second time writes nothing again. The reports say that nobody has reviewed the findings yet."""
        from . import adding, opening, results
        from . import engagement as eng
        folder, s = self._folder(run), self.state(run)
        home, job, spec = folder / s["case_id"], _json(folder / "job.json"), self.spec(run)
        if not any(spec.get(k) for k in opening.BASES):
            raise ValueError(ONLY + ", ".join(spec.get("vcenter") or ["no file"]))
        by = by or s["operator"]
        if not (home / "scope.json").is_file():
            eng.start(home, s["case_id"])
            known = {**({"domain": job["domain"]} if job.get("domain") else {}), **({"winrm": "yes"} if job.get("kind") != "servers" else {})}
            rules = [str(x) for x in job.get("exclude") or []]
            if not any("=" in x for x in rules):    # an OU cannot be told from a name later, so then the question stays open and nothing more is collected before somebody answers it
                known["exclude"] = rules or "none"
            eng.answer(home, known, by)
        if not adding.sources_of(home):
            adding.write_sources(home, spec)
        adding.record(home, spec, by, say)
        got = opening.open_path(home, say)
        if not got.get("case"):
            raise ValueError(got.get("problem") or "The packages could not be read.")
        d = results.Desk(case=got["case"], engagement=home, by=by, checks=got.get("checks") or [])
        for kind in REPORTS:
            if kind == "checks" and not d.checks:
                continue
            say(f"Writing: {results.TITLES[kind]}")
            try:
                results.write(kind, d, home, False, say)
            except results.Exists:
                pass
        return got

    def servers_for(self, files: list[str]) -> list[dict]:
        """How each server went in the runs that brought one of these files, the newest run last."""
        out, mine = [], {str(Path(f).resolve().parent.parent) for f in files if f}
        for run in sorted({*self._live, *(e["id"] for e in self.earlier())}, key=lambda n: n.split("-", 1)[1]):
            folder = self._folder(run)
            if folder and str((folder / "servers").resolve()) in mine and (s := self._servers(folder, _json(folder / "job.json"))):
                out.append(s)
        return out

    def record_for(self, packages: list[str]) -> dict:
        """What the newest run that brought one of these packages wrote about itself: the case may have been opened again days later.
        A collection of chosen machines after an investigation adds what it could not get, and takes nothing back of what the investigation knew."""
        base, later = {}, []
        mine = {Path(p).resolve() for p in packages}
        for run in sorted({*self._live, *(e["id"] for e in self.earlier())}, key=lambda n: n.split("-", 1)[1], reverse=True):
            folder = self._folder(run)
            if folder and any((folder / "packages").resolve() in p.parents for p in mine):
                r = _json(folder / "run" / "sweep-run.json") or self._last.get(run) or {}
                if isinstance(r.get("scope"), dict) and r["scope"].get("only_collect"):
                    later.append(r)
                elif r:
                    base = r
                    break
        if not base:
            return later[0] if later else {}
        rows = lambda v: v if isinstance(v, list) else [v] if v else []                 # noqa: E731
        return {**base, **{k: rows(base.get(k)) + [x for r in later for x in rows(r.get(k))] for k in ("could_not_collect", "left")}} if later else base

    def earlier(self) -> list[dict]:
        """Newest first, without those that this start of the console follows itself."""
        try:
            names = sorted((p.name for p in self.out.iterdir() if p.is_dir() and self._folder(p.name)), key=lambda n: n.split("-", 1)[1], reverse=True)[:30]
        except OSError:
            return []
        keep = ("id", "kind", "state", "detail", "started_at", "case_id", "folder", "start_with", "stopped", "packages", "hunt_packages", "server_count", "can_open", "can_open_hunt")
        return [{k: s[k] for k in keep} for n in names if n not in self._live and (s := self.state(n))]
