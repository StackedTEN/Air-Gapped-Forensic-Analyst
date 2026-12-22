"""The live memory tier: what each running process had mapped when the collector asked Windows.

`live_memory.json` (collector 2.11+, only with -LiveMemorySeconds) holds addresses, sizes,
protections and file names. No process's memory was read, LSASS's included, so nothing here can
say what a region holds. That decides the wording: almost everything is a LEAD.

  executable memory no file explains   ordinary in programs that compile code as they run (.NET,
                                       Java, browsers) and near security products' hooks
  a thread that starts in such memory  rarer, but some interfaces between languages do it
  a handle to LSASS with a read right  shows the ability to read it, never that it was read

It is a finding (T1055) only when Sysmon recorded another process starting that very thread
(event 8: same process number and name, and the same thread number or a start in the same region)
while this process was running.
"""

from __future__ import annotations

from . import coverage, timeutil
from .findings import file_name, item

# a mapped file with one of these names means the process can compile code as it runs
ENGINES = {"clr.dll": ".NET", "coreclr.dll": ".NET", "clrjit.dll": ".NET", "mscorwks.dll": ".NET", "mscorjit.dll": ".NET",
           "jvm.dll": "Java", "jscript9.dll": "a script engine", "chakra.dll": "a script engine", "node.exe": "a script engine",
           "chrome.dll": "a browser engine", "msedge.dll": "a browser engine", "libcef.dll": "a browser engine", "xul.dll": "a browser engine",
           "qt5webenginecore.dll": "a browser engine", "qt6webenginecore.dll": "a browser engine", "embeddedbrowserwebview.dll": "a browser engine"}
# Windows' own programs that keep a handle to LSASS open as part of their job, in their own folder
LSASS_USUAL = {"csrss.exe", "wininit.exe", "services.exe", "svchost.exe", "winlogon.exe", "lsm.exe", "smss.exe"}
VM_READ = 0x10
LIMITS = [
    "It is one moment. A process that had ended, or code that had cleaned up after itself, is not in it.",
    "No memory was read, so what a region holds is not known.",
    "Code written over a loaded program file, or kept in memory that is not executable while it sleeps, does not show here.",
    "Protected processes refuse the question; they are named.",
]
NOT_ASKED = ("The live memory tier did not run on this host (it is off unless the collector is given -LiveMemorySeconds), "
             "so nothing is said about memory. That is not a clean result.")


def _num(v) -> int:
    try:
        return int(v, 0) if isinstance(v, str) else int(v or 0)
    except (TypeError, ValueError):
        return 0


def _low(p) -> str:
    return str(p or "").lower()


def _in_windows(path: str) -> bool:
    p = _low(path)
    return p[1:].startswith((":\\windows\\system32\\", ":\\windows\\syswow64\\"))


def _in_defender(path: str) -> bool:
    """Defender's own folders, which only the system can write to."""
    p = _low(path)[1:]
    return p.startswith((":\\programdata\\microsoft\\windows defender\\", ":\\program files\\windows defender\\"))


def _mb(n) -> str:
    n = _num(n)
    return f"{n / 1048576:.1f} MiB" if n >= 1048576 else f"{n / 1024:.0f} KiB"


def _remote_threads(ev, proc: dict, odd: list[dict]) -> list[dict]:
    """Sysmon's records of another process starting one of these threads in this process."""
    born = timeutil.parse(proc.get("created"))
    out = []
    for s in ev.sysmon:
        if s.get("event_id") != 8 or _num(s.get("target_pid")) != _num(proc.get("pid")) or not proc.get("pid"):
            continue
        if file_name(str(s.get("target_image") or "")) != _low(proc.get("name")):
            continue
        when = timeutil.parse(s.get("ts"))
        if not born or not when or when < born:
            continue                          # an earlier process with the same number, or no way to tell
        tid = _num(s.get("new_thread_id"))
        raw = str(s.get("start_address") or "")
        try:
            start = int(raw, 16) if raw else 0
        except ValueError:
            start = 0
        for t in odd:
            low = _num(t.get("region"))
            if (tid and tid == _num(t.get("tid"))) or (start and low <= start < low + _num(t.get("size"))):
                out.append(s)
                break
    return out


def live_memory(ev) -> dict:
    """What each running process had mapped at collection: executable memory no file explains, threads that start in it, unusual program files, and handles to LSASS, as findings and leads."""
    m = getattr(ev, "live_memory", None) or {}
    base = {"count": 0, "items": [], "engines": [], "holders": [], "not_read": [], "present": False, "quiet": "", "limits": LIMITS,
            "read_at": "", "processes_read": 0, "processes_listed": 0}
    if not m:
        state = coverage.source_state(ev, "live memory")
        why = next((str(r.get("detail") or "") for r in coverage.source_rows(ev) if r.get("source") == "live memory"), "")
        note = NOT_ASKED if state in ("skipped", coverage.NOT_COLLECTED) else (
            f"The live memory tier was asked for and did not run ({state}: {why.rstrip('.')}), so nothing is said about memory. That is not a clean result.")
        return {**base, "note": note}
    at = str(m.get("read_at") or "")
    where = f"{at} {ev.host} live_memory.json"
    procs = [p for p in m.get("processes") or [] if isinstance(p, dict)]
    by_pid = {_num(p.get("pid")): p for p in procs}
    modules = [x for x in m.get("modules") or [] if isinstance(x, dict)]
    engine: dict[int, str] = {}
    for x in modules:
        e = ENGINES.get(file_name(str(x.get("path") or "")))
        for pid in x.get("pids") or [] if e else []:
            engine.setdefault(_num(pid), e)
    who = lambda p: f"{p.get('name') or 'a process with no name'} ({p.get('pid')})"          # noqa: E731
    items = []

    for p in procs:
        odd = [t for t in p.get("odd_threads") or [] if t.get("executable")]
        regions, e = p.get("regions") or [], engine.get(_num(p.get("pid")))
        if not odd and (e or not _num(p.get("exec_regions"))):
            continue                          # nothing, or ordinary for a program that compiles code
        remote = _remote_threads(ev, p, odd) if odd else []
        n = _num(p.get("exec_regions"))
        what = (f"has {len(odd)} thread(s) that start in memory no program file explains" if odd else
                f"has {n} region(s) of executable memory ({_mb(p.get('exec_bytes'))}) that no program file explains")
        evidence = [f"{where}: {who(p)}, {p.get('path') or 'path not read'}: thread {t.get('tid')} starts at {t.get('start')}, in {t.get('type')} "
                    f"memory at {t.get('region')} ({_mb(t.get('size'))}, {t.get('protect')})" for t in odd[:10]]
        evidence += [f"{where}: {who(p)}, {p.get('path') or 'path not read'}: {r.get('type')} memory at {r.get('base')}, {_mb(r.get('size'))}, "
                     f"{r.get('protect')}, allocated as {r.get('allocated_as')}" for r in regions[:10 if not odd else 3]]
        record = [f"{s.get('ts', '')} {s.get('computer') or ev.host} Sysmon 8: {s.get('detail', '')}" for s in remote]
        items.append(item(
            "code outside any program file", "T1055", "finding" if remote else "lead", timeutil.earliest([s["ts"] for s in remote]) if remote else at,
            f"{who(p)} {what}" + (", and Sysmon recorded another process starting it." if remote else "."), record + evidence,
            "" if remote else
            (f"This process has {e} loaded, which makes executable memory in ordinary use; a thread that starts there is less usual." if e else
             "No engine that compiles code was recognized in this process. Security products, copy protection and some language runtimes also do this."),
            [] if remote else ["what the memory holds: a memory image of the host, read with Volatility's malfind",
                               "a Sysmon 8 record of a thread started in this process from another one",
                               "whether the same program looks the same on another host"],
            pid=p.get("pid"), process=str(p.get("name") or ""), path=str(p.get("path") or ""), threads=len(odd), writable=_num(p.get("exec_writable"))))

    from .tools import _is_suspicious_path
    for x in modules:
        path, pids = str(x.get("path") or ""), [_num(i) for i in x.get("pids") or []]
        if _is_suspicious_path(path) and not _in_defender(path):
            # a program that itself lives in such a folder loads its own files from there
            hosts = [by_pid[i] for i in pids if i in by_pid and by_pid[i].get("path") and not _is_suspicious_path(str(by_pid[i]["path"]))]
            if hosts:
                items.append(item("program file from a folder users can write to", "", "lead", at,
                                  f"{', '.join(who(p) for p in hosts[:5])}{' and others' if len(hosts) > 5 else ''} had {path} mapped, from a folder ordinary users can usually write to.",
                                  [f"{where}: {path} mapped in {', '.join(who(p) for p in hosts[:20])}"],
                                  "Shell extensions, updaters and plug-ins installed for one user look the same.",
                                  ["the file's hash and signature", "when it was written, and by which program"],
                                  pid=hosts[0].get("pid"), process=str(hosts[0].get("name") or ""), threads=0, writable=0))
        if x.get("on_disk") is False:
            items.append(item("mapped file no longer on disk", "", "lead", at,
                              f"{path} was mapped in {len(pids)} process(es) and was not at that path on disk.",
                              [f"{where}: {path} mapped in {', '.join(who(by_pid.get(i, {'pid': i})) for i in pids[:20])}"],
                              "An update that replaced the file while it was in use leaves the same trace until the program restarts.",
                              ["an update or uninstall at that time", "the file's record in the file system journal"],
                              pid=pids[0] if pids else None, process=file_name(path), threads=0, writable=0))

    lsass = m.get("lsass") or {}
    holders = []
    for h in lsass.get("holders") or []:
        path, masks = str(h.get("path") or ""), [str(a) for a in h.get("access") or []]
        can_read = any(_num(a) & VM_READ for a in masks)
        usual = _num(h.get("pid")) == 4 or _in_defender(path) or (_in_windows(path) and file_name(path) in LSASS_USUAL)
        holders.append({"pid": h.get("pid"), "process": str(h.get("name") or ""), "path": path, "access": masks, "can_read": can_read, "usual": usual})
        if not can_read or usual:
            continue
        seen = [s for s in ev.sysmon if s.get("event_id") == 10 and file_name(str(s.get("target_image") or "")) == "lsass.exe"
                and path and _low(s.get("source_image")) == _low(path)]
        items.append(item("handle to LSASS that allows reading it", "", "lead", at,
                          f"{who(h)} held {_num(h.get('count'))} handle(s) to LSASS, at least one with the right to read its memory. That is the ability, not proof that it was read.",
                          [f"{where}: {who(h)}, {path or 'path not read'}: access {', '.join(masks)}"],
                          "Security products, backup agents and monitoring tools hold such handles all the time.",
                          ["what the program is, and whether it belongs on this host",
                           "a dump file, or a credential used afterwards" if seen else "a Sysmon 10 record, a dump file, or a credential used afterwards"],
                          [f"{s.get('ts', '')} {ev.host} Sysmon 10: {s.get('detail', '')}" for s in seen[:5]],
                          pid=h.get("pid"), process=str(h.get("name") or ""), threads=0, writable=0))
    order = {"code outside any program file": 0, "handle to LSASS that allows reading it": 1, "program file from a folder users can write to": 2}
    items.sort(key=lambda i: (i["level"] != "finding", not i["threads"], order.get(i["kind"], 3), not i["writable"], i["pid"] or 0, i["statement"]))

    refused = [x for x in m.get("not_read") or [] if x.get("state") != "gone"]
    kinds = {i["kind"] for i in items}
    quiet = []
    if procs and not kinds & {"code outside any program file"}:
        quiet.append(f"None of the {len(procs)} processes read had executable memory or a thread that nothing explains.")
    if lsass.get("state") == "read" and "handle to LSASS that allows reading it" not in kinds:
        quiet.append("Only Windows' own programs and Defender held a handle that allows reading LSASS.")
    note = [f"{_num(m.get('processes_read'))} of {_num(m.get('processes_listed'))} processes were read at {at}, without reading any memory."]
    denied = [x for x in refused if x.get("state") == "denied"]
    late = [x for x in refused if x.get("state") == "time"]
    other = [x for x in refused if x.get("state") not in ("denied", "time", "skipped")]
    for rows, words in ((denied, "refused"), (late, "not reached in the time given"), (other, "could not be read")):
        if rows:
            note.append(f"{len(rows)} {words}: {', '.join(who(x) for x in rows[:15])}{' and others' if len(rows) > 15 else ''}. Nothing is said about them.")
    part = [p for p in procs if not p.get("complete", True) or _num(p.get("threads_not_reached")) or _num(p.get("threads_refused"))]
    if part:
        note.append(f"{len(part)} process(es) were read only in part: {', '.join(who(p) for p in part[:10])}.")
    if lsass and lsass.get("state") != "read":
        note.append(f"Handles to LSASS were not listed ({lsass.get('state')}: {str(lsass.get('detail') or '').rstrip('.')}).")
    return {**base, "present": True, "count": len(items), "items": items, "holders": holders, "not_read": refused,
            "engines": [{"process": who(p), "engine": engine[_num(p.get("pid"))], "regions": _num(p.get("exec_regions")), "bytes": _num(p.get("exec_bytes"))}
                        for p in procs if _num(p.get("pid")) in engine and _num(p.get("exec_regions"))],
            "read_at": at, "processes_read": _num(m.get("processes_read")), "processes_listed": _num(m.get("processes_listed")),
            "quiet": " ".join(quiet), "note": " ".join(note)}


def injection_ev(ev) -> list[str]:
    """Evidence lines for T1055: findings only, dated by Sysmon's record."""
    if not getattr(ev, "live_memory", None):
        return []
    return [f"{i['evidence'][0]}; and at collection, {next(x for x in i['evidence'] if 'live_memory.json: ' in x).split('live_memory.json: ')[-1]}"
            for i in live_memory(ev)["items"] if i["level"] == "finding"]
