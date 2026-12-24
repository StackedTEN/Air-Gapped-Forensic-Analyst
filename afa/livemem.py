"""The live memory tier: what each running process had mapped when the collector asked Windows.

`live_memory.json` (collector 2.11+, only with -LiveMemorySeconds) holds addresses, sizes,
protections and file names. No process's memory was read, LSASS's included, so nothing here can
say what a region holds. That decides the wording: almost everything is a LEAD.

  executable memory no file explains   ordinary in programs that compile code as they run (.NET,
                                       Java, browsers) and near security products' hooks
  a thread that starts in such memory  rarer, but some interfaces between languages do it
  a handle to LSASS with a read right  shows the ability to read it, never that it was read

It is a finding (T1055) only when Sysmon recorded another process starting that very thread
(event 8: same process number and name, and a start in the same region, or the same thread number when
Sysmon gave no address) while this process was running.
"""

from __future__ import annotations

from . import coverage, timeutil
from .findings import file_name, item
from .joined import each

# a mapped file with one of these names means the process can compile code as it runs
ENGINES = {"clr.dll": ".NET", "coreclr.dll": ".NET", "clrjit.dll": ".NET", "mscorwks.dll": ".NET", "mscorjit.dll": ".NET",
           "jvm.dll": "Java", "jscript9.dll": "a script engine", "chakra.dll": "a script engine", "node.exe": "a script engine",
           "chrome.dll": "a browser engine", "msedge.dll": "a browser engine", "libcef.dll": "a browser engine", "xul.dll": "a browser engine",
           "qt5webenginecore.dll": "a browser engine", "qt6webenginecore.dll": "a browser engine", "embeddedbrowserwebview.dll": "a browser engine"}
# Windows' own programs that keep a handle to LSASS open as part of their job, in their own folder
LSASS_USUAL = {"csrss.exe", "wininit.exe", "services.exe", "svchost.exe", "winlogon.exe", "lsm.exe", "smss.exe"}
# rights on LSASS that open a way to its memory (Microsoft, "Process Security and Access Rights")
LSASS_RIGHTS = ((0x10, "read its memory"), (0x40, "copy its handles"), (0x80, "start a process as its child"))
CODE, LSASS = "code outside any program file", "handle that opens a way to LSASS's memory"
USER_FILE, GONE = "program file from a folder users can write to", "mapped file no longer on disk"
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
    except (TypeError, ValueError, OverflowError):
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


def _rows(v) -> list[dict]:
    """A list of rows, whatever a damaged file holds in its place."""
    return [x for x in (v if isinstance(v, list) else [v]) if isinstance(x, dict)]


def _vals(v) -> list:
    return v if isinstance(v, list) else [] if v in (None, "") else [v]


def _damaged(m: dict) -> int:
    """Rows that are not rows. They were not judged, and the note says how many."""
    lists = [m.get("processes"), m.get("modules"), m.get("not_read")]
    lists += [p.get(k) for p in _rows(m.get("processes")) for k in ("regions", "odd_threads")]
    return sum(len(_vals(v)) - len(_rows(v)) for v in lists)


def _matched(ev, proc: dict, odd: list[dict], read_at: str) -> list[tuple[dict, dict]]:
    """(thread, Sysmon's record of another process starting that very thread) pairs.

    Where Sysmon gave a start address, it has to lie in the thread's region: Windows gives thread
    numbers out again, so an equal number with another address is another thread."""
    born, end = timeutil.parse(proc.get("created")), timeutil.parse(read_at)
    out = []
    for s in ev.sysmon:
        if s.get("event_id") != 8 or not _num(proc.get("pid")) or _num(s.get("target_pid")) != _num(proc.get("pid")):
            continue
        if file_name(str(s.get("target_image") or "")) != _low(proc.get("name")):
            continue
        when = timeutil.parse(s.get("ts"))
        if not born or not end or not when or when < born or (when - end).total_seconds() > 2:
            continue                          # another process with the same number, or no way to tell
        try:
            start = int(str(s.get("start_address") or "0"), 16)
        except ValueError:
            start = 0
        tid = _num(s.get("new_thread_id"))
        for t in odd:
            low = _num(t.get("region"))
            if (low <= start < low + _num(t.get("size"))) if start else (tid and tid == _num(t.get("tid"))):
                out.append((t, s))
    return out


def _engine(path: str) -> str:
    """The engine a mapped file is, only from a folder where installed programs live."""
    p = _low(path)[1:]
    ok = p.startswith((":\\windows\\", ":\\program files\\", ":\\program files (x86)\\")) and not p.startswith((":\\windows\\temp", ":\\windows\\tasks\\"))
    return ENGINES.get(file_name(path), "") if ok else ""


@each("live_memory")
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
    from .tools import _is_suspicious_path
    at = str(m.get("read_at") or "")
    where = f"{at} {ev.host} live_memory.json"
    procs, modules = _rows(m.get("processes")), _rows(m.get("modules"))
    by_pid = {_num(p.get("pid")): p for p in procs}
    engine: dict[int, str] = {}
    for x in modules:
        e = _engine(str(x.get("path") or ""))
        for pid in _vals(x.get("pids")) if e else []:
            engine.setdefault(_num(pid), e)

    def who(p):
        return f"{p.get('name') or 'a process with no name'} ({p.get('pid')})"

    def at_path(p):
        return f"{where}: {who(p)}, {p.get('path') or 'path not read'}"

    def thread_line(p, t):
        return (f"{at_path(p)}: thread {t.get('tid')} starts at {t.get('start')}, in {t.get('type')} memory at {t.get('region')} "
                f"({_mb(t.get('size'))}, {t.get('protect')})")

    def region_line(p, r):
        return f"{at_path(p)}: {r.get('type')} memory at {r.get('base')}, {_mb(r.get('size'))}, {r.get('protect')}, allocated as {r.get('allocated_as')}"
    items = []

    def add(kind, p, level, ts, statement, evidence, caveat, needs, support=(), threads=0, path=None):
        items.append(item(kind, "T1055" if level == "finding" else "", level, ts, statement, evidence, caveat, needs, list(support), pid=p.get("pid"),
                          process=str(p.get("name") or ""), path=str(p.get("path") or "") if path is None else path, threads=threads,
                          writable=_num(p.get("exec_writable"))))

    needs = ["what the memory holds: a memory image of the host, read with Volatility's malfind",
             "a Sysmon 8 record of a thread started in this process from another one", "whether the same program looks the same on another host"]
    other_uses = ("No engine that compiles code was recognized in this process. Security products, copy protection, some language runtimes "
                  "and Windows' own desktop programs (a few small regions in explorer.exe and dwm.exe) also do this.")
    only_regions: dict = {}
    for p in procs:
        odd, regions, e = _rows(p.get("odd_threads")), _rows(p.get("regions")), engine.get(_num(p.get("pid")))
        pairs = _matched(ev, p, odd, at) if odd else []
        done = {id(t) for t, _ in pairs}
        if pairs:
            threads = [t for t in odd if id(t) in done]
            add(CODE, p, "finding", timeutil.earliest([s["ts"] for _, s in pairs]),
                f"{who(p)} has {len(threads)} thread(s) that start in memory no program file explains, and Sysmon recorded another process starting "
                f"{'them' if len(threads) > 1 else 'it'}.",
                list(dict.fromkeys(f"{s.get('ts', '')} {s.get('computer') or ev.host} Sysmon 8: {s.get('detail', '')}" for _, s in pairs))
                + [thread_line(p, t) for t in threads[:10]], "", [], threads=len(threads))
        rest = [t for t in odd if id(t) not in done]
        if rest:
            idle = [t for t in rest if t.get("executable") is False]
            add(CODE, p, "lead", at, f"{who(p)} has {len(rest)} thread(s) that start in memory no program file explains"
                + (f", {len(idle)} of them in memory that cannot run at the moment" if idle else "") + ".",
                [thread_line(p, t) for t in rest[:10]] + [region_line(p, r) for r in regions[:3]],
                f"This process has {e} loaded, which makes executable memory in ordinary use; a thread that starts there is less usual." if e else other_uses,
                needs, threads=len(rest))
        elif not odd and not e and _num(p.get("exec_regions")):
            only_regions.setdefault(_low(p.get("path")) or f"pid {p.get('pid')}", []).append(p)
    for group in only_regions.values():
        n, size = sum(_num(p.get("exec_regions")) for p in group), sum(_num(p.get("exec_bytes")) for p in group)
        names = ", ".join(who(p) for p in group[:5]) + (f" and {len(group) - 5} more" if len(group) > 5 else "")
        add(CODE, group[0], "lead", at, f"{names} {'have' if len(group) > 1 else 'has'} {n} region(s) of executable memory ({_mb(size)}) that no program file explains.",
            [region_line(p, r) for p in group for r in _rows(p.get("regions"))[:10 if len(group) == 1 else 2]][:20], other_uses, needs)

    for x in modules:
        path, pids = str(x.get("path") or ""), [_num(i) for i in _vals(x.get("pids"))]
        if _is_suspicious_path(path) and not _in_defender(path):
            # a program that itself lives in such a folder loads its own files from there
            hosts = [p for p in (by_pid.get(i, {"pid": i}) for i in pids) if not _is_suspicious_path(str(p.get("path") or ""))]
            if hosts:
                add(USER_FILE, hosts[0], "lead", at,
                    f"{', '.join(who(p) for p in hosts[:5])}{' and others' if len(hosts) > 5 else ''} had {path} mapped, from a folder ordinary users can usually write to.",
                    [f"{where}: {path} mapped in " + ", ".join(who(p) + ("" if p.get("path") else ", path not read") for p in hosts[:20])],
                    "Shell extensions, updaters and plug-ins installed for one user look the same.",
                    ["the file's hash and signature", "when it was written, and by which program"], path=path)
        if x.get("on_disk") is False:
            add(GONE, by_pid.get(pids[0], {"pid": pids[0]}) if pids else {}, "lead", at,
                f"{path} was mapped in {len(pids)} process(es) and was not at that path on disk.",
                [f"{where}: {path} mapped in {', '.join(who(by_pid.get(i, {'pid': i})) for i in pids[:20])}"],
                "An update that replaced the file while it was in use leaves the same trace until the program restarts.",
                ["an update or uninstall at that time", "the file's record in the file system journal"], path=path)

    lsass = m.get("lsass") if isinstance(m.get("lsass"), dict) else {}
    holders = []
    for h in _rows(lsass.get("holders") or []):
        path, masks = str(h.get("path") or ""), [str(a) for a in _vals(h.get("access"))]
        every = 0
        for a in masks:
            every |= _num(a)
        rights = [words for bit, words in LSASS_RIGHTS if every & bit]
        usual = _num(h.get("pid")) in (4, _num(lsass.get("pid"))) or _in_defender(path) or (_in_windows(path) and file_name(path) in LSASS_USUAL)
        holders.append({"pid": h.get("pid"), "process": str(h.get("name") or ""), "path": path, "access": masks, "can_read": bool(rights),
                        "rights": "; ".join(rights), "usual": usual})
        if not rights or usual:
            continue
        seen = [s for s in ev.sysmon if s.get("event_id") == 10 and file_name(str(s.get("target_image") or "")) == "lsass.exe"
                and path and _low(s.get("source_image")) == _low(path)]
        add(LSASS, h, "lead", at, f"{who(h)} held {_num(h.get('count'))} handle(s) to LSASS that allow it to {', '.join(rights)}. That is the ability, not proof that it was used.",
            [f"{at_path(h)}: access {', '.join(masks)}"], "Security products, backup agents and monitoring tools hold such handles all the time.",
            ["what the program is, and whether it belongs on this host",
             "a dump file, or a credential used afterwards" if seen else "a Sysmon 10 record, a dump file, or a credential used afterwards"],
            [f"{s.get('ts', '')} {ev.host} Sysmon 10: {s.get('detail', '')}" for s in seen[:5]])
    order = {CODE: 0, LSASS: 1, USER_FILE: 2, GONE: 3}
    items.sort(key=lambda i: (i["level"] != "finding", not i["threads"], order[i["kind"]], not i["writable"], _num(i["pid"]), i["statement"]))

    refused = [x for x in _rows(m.get("not_read") or []) if x.get("state") != "gone"]
    engines = [{"process": who(p), "engine": engine[_num(p.get("pid"))], "regions": _num(p.get("exec_regions")), "bytes": _num(p.get("exec_bytes"))}
               for p in procs if _num(p.get("pid")) in engine and _num(p.get("exec_regions"))]
    kinds = {i["kind"] for i in items}
    part = [p for p in procs if not p.get("complete", True) or p.get("threads_listed", 0) is None or _num(p.get("threads_not_reached")) or _num(p.get("threads_refused"))]
    freed, unnamed = sum(_num(p.get("threads_unmapped")) for p in procs), sum(_num(p.get("modules_unnamed")) for p in procs)
    bad = _damaged(m)
    quiet = []
    if procs and CODE not in kinds:
        quiet.append(f"In what was read of {len(procs)} process(es), no executable memory or thread start was left without a program file"
                     + (f", apart from {len(engines)} process(es) with an engine that compiles code, which were not judged." if engines else "."))
    if lsass.get("state") == "read" and LSASS not in kinds:
        quiet.append("Only Windows' own programs and Defender held a handle that opens a way to LSASS's memory." if any(h["can_read"] for h in holders) else
                     "No other process held a handle that opens a way to LSASS's memory.")
    note = [f"{_num(m.get('processes_read'))} of {_num(m.get('processes_listed'))} processes were read at {at}, without reading any memory."]
    for rows, words in (([x for x in refused if x.get("state") == "denied"], "refused"),
                        ([x for x in refused if x.get("state") == "time"], "not reached in the time given"),
                        ([x for x in refused if x.get("state") not in ("denied", "time", "skipped")], "could not be read")):
        if rows:
            note.append(f"{len(rows)} {words}: {', '.join(who(x) for x in rows[:15])}{' and others' if len(rows) > 15 else ''}. Nothing is said about them.")
    if part:
        note.append(f"{len(part)} process(es) were read only in part, or their threads were not all read: {', '.join(who(p) for p in part[:10])}.")
    if freed:
        note.append(f"{freed} thread(s) started in memory that had been freed since, so where they started is not known.")
    if unnamed:
        note.append(f"{unnamed} mapped program file(s) have no name that Windows would give.")
    if bad:
        note.append(f"{bad} damaged row(s) in live_memory.json were not judged.")
    if lsass.get("state") != "read":
        note.append(f"Handles to LSASS were not all listed ({lsass.get('state') or 'not recorded'}: {str(lsass.get('detail') or 'no detail').rstrip('.')}).")
    return {**base, "present": True, "count": len(items), "items": items, "holders": holders, "not_read": refused, "engines": engines,
            "read_at": at, "processes_read": _num(m.get("processes_read")), "processes_listed": _num(m.get("processes_listed")),
            "quiet": " ".join(quiet), "note": " ".join(note)}


def injection_ev(ev) -> list[str]:
    """Evidence lines for T1055: findings only, dated by Sysmon's record."""
    if not getattr(ev, "live_memory", None):
        return []
    return [f"{i['evidence'][0]}; and at collection, {next(x for x in i['evidence'] if 'live_memory.json: ' in x).split('live_memory.json: ')[-1]}"
            for i in live_memory(ev)["items"] if i["level"] == "finding"]
