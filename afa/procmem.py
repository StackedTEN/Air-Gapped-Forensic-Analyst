"""What reading process memory showed: was code put there, or changed, that no program file explains?

`process_memory.json` (collector 2.13+, only with -ProcessMemorySeconds) holds what each check
found: addresses, sizes, hashes and names, never the memory itself. LSASS is not in it.

A finding (each one a check that nothing ordinary explains):
  T1055.012  the place where Windows says a process's own program file is holds another program,
             in memory that belongs to no file
  T1055      a long stretch of code of one of Windows' own files was replaced in this process,
             and a thread of the process starts in the replaced part

Everything else is a lead, because security products, packers, copy protection and hot patches
change memory every day. Short jumps from a function into a program file from an installed
folder are what those products do: they are listed as patches and not counted.
"""

from __future__ import annotations

import re

from . import coverage
from .findings import file_name, item
from .livemem import _damaged, _engine, _in_windows, _low, _mb, _num, _rows, _vals

LONG = 256          # bytes in one change; a hook or a hot patch is a jump, far shorter. A judgment.
SHOWN = 20
RUNTIMES = {"clr.dll", "coreclr.dll", "mscorwks.dll"}     # .NET rewrites a few of its own functions in every process that uses it
OWN, CODE, OTHER, HIDDEN, START, DATA = ("own program replaced in memory", "changed program code", "another program than the file on disk",
                                         "program in memory no file explains", "code that finds its own way", "data that can be run")
# functions that report to Windows' own watchers; changing their first bytes silences the report
WATCH = {"amsiscanbuffer": "the antimalware scan of scripts", "amsiscanstring": "the antimalware scan of scripts", "amsiopensession": "the antimalware scan of scripts",
         "amsiinitialize": "the antimalware scan of scripts", "etweventwrite": "event tracing", "etweventwritefull": "event tracing", "etweventwriteex": "event tracing",
         "etweventwritetransfer": "event tracing", "nttraceevent": "event tracing", "zwtraceevent": "event tracing"}
LIMITS = [
    "It is one moment. Code that had ended or cleaned up after itself is not in it.",
    "LSASS was not read, so nothing is said about code inside it.",
    "Only code is compared. Changed data, such as a table of function addresses, does not show.",
    "Memory that was not executable at that moment, as code that hides while it sleeps, was not read unless it belongs to a program file.",
    "The comparison trusts the file on disk. If that was replaced too, compare its hash and signature.",
]
NOT_ASKED = ("Process memory was not read on this host (it is off unless the collector is given -ProcessMemorySeconds), "
             "so nothing is said about injected or changed code. That is not a clean result.")


def _installed(path: str) -> bool:
    p = _low(path)[1:]
    return p.startswith((":\\program files\\", ":\\program files (x86)\\")) or _in_windows(path)


def _sure(name: str) -> str:
    return re.split(r"\+", str(name or ""))[0]


def process_memory(ev) -> dict:
    """What reading process memory showed: programs replaced in memory, code that no longer matches its file on disk, and what unexplained executable memory starts like, as findings and leads."""
    m = getattr(ev, "process_memory", None) or {}
    base = {"count": 0, "items": [], "engines": [], "patches": [], "runtime": [], "starts": [], "not_read": [], "present": False, "quiet": "", "limits": LIMITS,
            "read_at": "", "processes_read": 0, "processes_listed": 0}
    if not m:
        state = coverage.source_state(ev, "process memory")
        why = next((str(r.get("detail") or "") for r in coverage.source_rows(ev) if r.get("source") == "process memory"), "")
        note = NOT_ASKED if state in ("skipped", coverage.NOT_COLLECTED) else (
            f"Reading process memory was asked for and did not happen ({state}: {why.rstrip('.')}), so nothing is said about injected or changed code. That is not a clean result.")
        return {**base, "note": note}
    at = str(m.get("read_at") or "")
    where = f"{at} {ev.host} process_memory.json"
    procs = _rows(m.get("processes"))
    engine: dict[int, str] = {}
    for x in _rows((getattr(ev, "live_memory", None) or {}).get("modules")):
        e = _engine(str(x.get("path") or ""))
        for pid in _vals(x.get("pids")) if e else []:
            engine.setdefault(_num(pid), e)

    def who(p):
        return f"{p.get('name') or 'a process with no name'} ({p.get('pid')})"

    def some(ps, n=5):
        ps = list({_num(p.get("pid")): p for p in ps}.values())
        return ", ".join(who(p) for p in ps[:n]) + (f" and {len(ps) - n} more" if len(ps) > n else "")

    def line(p, text):
        return f"{where}: {who(p)}, {p.get('path') or 'path not read'}: {text}"

    def run_line(p, f, r):
        name = f" ({r['function']})" if r.get("function") else ""
        to = f", now a jump to {r.get('jumps_to_file')} at {r.get('jumps_to')}" if r.get("jumps_to") else ""
        return line(p, f"{f.get('path')} at {r.get('address')}{name}: {_num(r.get('length'))} byte(s) differ from the file{to}")
    items: list[dict] = []

    def add(kind, p, level, statement, evidence, caveat="", needs=(), technique="", threads=0, path=None):
        items.append(item(kind, technique, level, at, statement, evidence, caveat, list(needs), pid=p.get("pid"), process=str(p.get("name") or ""),
                          path=str(p.get("path") or "") if path is None else path, threads=threads))
    dump = "the memory itself: an image of the host, read with Volatility"
    starts, patches, short, big, header, hidden, data = [], {}, {}, {}, {}, {}, {}
    for p in procs:
        main, regions = p.get("main") if isinstance(p.get("main"), dict) else {}, _rows(p.get("regions"))
        if main.get("state") == "not a program file":
            text = f"its own program file should be at {main.get('address')}; there is {main.get('holds')}, which starts like {'a program file' if main.get('starts_like') == 'program file' else 'something else'}"
            if main.get("starts_like") == "program file":
                add(OWN, p, "finding", f"{who(p)} does not run its own program file: another program is in its place, in memory that belongs to no file.", [line(p, text)], technique="T1055.012", threads=1)
            else:
                add(OWN, p, "lead", f"{who(p)} has no program file where Windows says its own program is.", [line(p, text)],
                    "Some packed programs clear their own first page.", [dump])
        elif main.get("state") in ("another file", "nothing there"):
            add(OWN, p, "lead", f"{who(p)} has {main.get('holds')} where Windows says its own program is.", [line(p, f"at {main.get('address')}: {main.get('holds')}")],
                "A program that was renamed while it ran, as updaters do, looks the same.", ["whether the file was renamed at that time", dump])
        odd_starts = _rows(p.get("thread_starts"))
        for r in regions:
            replaced = main.get("state") == "not a program file" and r.get("base") == main.get("address")      # already said above
            if str(r.get("starts_like") or "").startswith("program file") and not replaced:
                inside = [t for t in odd_starts if _num(r.get("base")) <= _num(t.get("start")) < _num(r.get("base")) + _num(r.get("size"))]
                hidden.setdefault((_low(p.get("path")), bool(inside)), []).append((p, r, inside))
        for t in odd_starts:
            looks = (f"starts with a jump to {t.get('jumps_to_file')} at {t.get('jumps_to')}" if t.get("jumps_to") else
                     "starts in memory that holds only zeros" if t.get("looks") == "zeros" else "starts with code of its own" if t.get("looks") == "code" else str(t.get("state") or "not read"))
            starts.append({"process": who(p), "tid": t.get("tid"), "start": str(t.get("start") or ""), "looks": looks, "reads_process_block": bool(t.get("reads_process_block"))})
        finds = [t for t in odd_starts if t.get("reads_process_block")]
        if finds:
            add(START, p, "lead", f"{who(p)} has {len(finds)} thread(s) whose first code asks for the process's own list of loaded files.",
                [line(p, f"thread {t.get('tid')} starts at {t.get('start')}, in memory no program file explains") for t in finds[:10]],
                "Compiled programs leave that to Windows. Injected code has to do it, and so do some protectors and security products.", [dump, "a Sysmon 8 record of that thread"], threads=len(finds))
        for f in _rows(p.get("changed")):
            path, runs = str(f.get("path") or ""), _rows(f.get("runs"))
            if f.get("header") == "differs":
                header.setdefault((path.lower(), "|".join(map(str, _vals(f.get("header_differs"))))), []).append((p, f))
            if _rows(f.get("runnable_data")):
                data.setdefault(path.lower(), []).append((p, f))
            if not _num(f.get("pages_changed")):
                continue
            inside = [t for t in _rows(f.get("threads")) if _num(t.get("length")) >= LONG]
            if inside and _in_windows(path) and f.get("header") == "same" and not f.get("main"):
                add(CODE, p, "finding", f"{who(p)} has {_num(f.get('longest')):,} bytes of {file_name(path)}'s code replaced in memory, and {len(inside)} of its threads start in the replaced part.",
                    [line(p, f"thread {t.get('tid')} starts at {t.get('start')}, in {t.get('length')} replaced bytes of {path}") for t in inside[:10]] + [run_line(p, f, r) for r in runs[:3]],
                    technique="T1055", threads=len(inside), path=path)
                continue
            if _num(f.get("longest")) >= LONG:
                big.setdefault((path.lower(), bool(inside)), []).append((p, f, inside))
                continue
            jumps = {_low(r.get("jumps_to_file")) for r in runs}
            if runs and all(_installed(j) for j in jumps) and _num(f.get("changes")) <= len(runs):
                patches.setdefault((path.lower(), tuple(sorted(jumps))), []).append((p, f))
            else:
                short.setdefault((path.lower(), tuple(sorted({_sure(r.get("function")) or str(r.get("rva")) for r in runs}))), []).append((p, f))

    for (_, inside), group in hidden.items():
        p, r, _t = group[0]
        n = sum(len(t) for _, _, t in group)
        e = engine.get(_num(p.get("pid")))
        erased = any("erased" in str(r.get("starts_like")) for _, r, _ in group)
        add(HIDDEN, p, "lead", f"{some([g[0] for g in group])} {'has' if len({g[0].get('pid') for g in group}) == 1 else 'have'} executable memory that starts like a program file and belongs to no file"
            + (", in part with its first mark erased" if erased and len(group) > 1 else ", with its first mark erased" if erased else "") + (f"; {n} thread(s) start in it" if n else "") + ".",
            [line(p, f"memory at {r.get('base')}, {_mb(r.get('size'))}, {r.get('protect')}, starts like a {r.get('starts_like')}; SHA-256 of its first {_mb(r.get('read'))}: {r.get('sha256') or 'not taken'}") for p, r, _ in group[:SHOWN]],
            (f"This process has {e} loaded, which can load programs from memory." if e else "Some packers, plug-in loaders and one-file programs load a program from memory themselves."),
            ["whether the program is known to do this", dump, "a Sysmon 8 record of a thread started there from another process"], threads=n)
    for (_, inside), group in big.items():
        p, f, _t = group[0]
        path = str(f.get("path"))
        add(CODE, p, "lead", f"In {some([g[0] for g in group])}, {max(_num(g[1].get('longest')) for g in group):,} bytes in one place of {path} differ from the file on disk"
            + ("; a thread starts in them" if inside else "") + ".", [run_line(g[0], g[1], r) for g in group[:5] for r in _rows(g[1].get("runs"))[:4]],
            "Packed and protected programs unpack themselves over their own code." if f.get("main") or not _in_windows(path) else "A security product or a hot patch can replace code, though rarely this much of it.",
            ["whether the same file looks the same in memory on another host", "the file's signature", dump], threads=sum(len(g[2]) for g in group), path=path)
    runtime = []
    for (_, names), group in short.items():
        p, f = group[0]
        path = str(f.get("path"))
        same = {(_num(g[1].get("changes")), _num(g[1].get("longest"))) for g in group}
        if file_name(path) in RUNTIMES and _engine(path) and len(group) > 1 and len(same) == 1:
            runtime.append({"file": path, "places": _num(f.get("changes")), "processes": len(group)})      # the same in each of them
            continue
        quieted = sorted({WATCH[n.lower()] for n in names if n.lower() in WATCH})
        named = [n for n in names if n and not n.startswith("0x")]
        into = sorted({str(r.get("jumps_to_file")) for _, f in group for r in _rows(f.get("runs")) if r.get("jumps_to_file")})
        add(CODE, p, "lead", f"In {some([g[0] for g in group])}, {_num(f.get('changes'))} place(s) in {path} were changed in memory"
            + (f": {', '.join(named[:8])}{' and more' if len(named) > 8 else ''}" if named else "") + (f". They now jump to {', '.join(into[:3])}" if into else "")
            + (f". That can silence {' and '.join(quieted)}" if quieted else "") + ".", [run_line(g[0], g[1], r) for g in group[:5] for r in _rows(g[1].get("runs"))[:6]][:SHOWN],
            ".NET rewrites a few of its own functions as it starts. In only one process there is nothing to compare that with." if file_name(path) in RUNTIMES else
            "Security products and compatibility fixes change functions this way.", ["which product on this host does this", "whether other hosts with that product show the same change"],
            threads=0, path=path)
        items[-1]["silences"] = quieted
    for (_, what), group in header.items():
        p, f = group[0]
        path = str(f.get("path"))
        add(OTHER, p, "lead", f"In {some([g[0] for g in group])}, what is loaded as {path} is not the file that is on disk: {what.replace('|', ', ')} differ{'' if '|' in what else 's'}.",
            [line(g[0], f"{path} at {g[1].get('base')}: {what.replace('|', ', ')}") for g in group[:SHOWN]],
            "An update that put a new file in place while the old one was in use leaves the same trace. Packers change their own header.",
            ["the file's time and hash on disk", "an update at that time"], path=path)
    for _, group in data.items():
        p, f = group[0]
        path = str(f.get("path"))
        add(DATA, p, "lead", f"In {some([g[0] for g in group])}, a part of {path} that is not code in the file can be run in memory.",
            [line(g[0], f"{path}: section {d.get('section')}, {_mb(d.get('size'))}") for g in group[:5] for d in _rows(g[1].get("runnable_data"))[:4]],
            "Packed and protected programs do this to themselves.", ["whether the program is packed", dump], path=path)
    order = {OWN: 0, CODE: 1, HIDDEN: 2, START: 3, OTHER: 4, DATA: 5}
    items.sort(key=lambda i: (i["level"] != "finding", not i["threads"], not i.get("silences"), order[i["kind"]], _num(i["pid"]), i["statement"]))

    hooks = [{"file": str(g[0][1].get("path")), "into": ", ".join(sorted({str(r.get("jumps_to_file")) for r in _rows(g[0][1].get("runs"))})), "processes": len(g),
              "functions": sorted({_sure(r.get("function")) for _, f in g for r in _rows(f.get("runs")) if r.get("function")})[:12]} for g in patches.values()]
    refused = [x for x in _rows(m.get("not_read")) if x.get("state") not in ("gone", "skipped")]
    part = [p for p in procs if not p.get("complete", True) or _num(p.get("reads_refused")) or _num(p.get("threads_unread"))]
    missing, total = _rows(m.get("files_not_compared")), m.get("totals") if isinstance(m.get("totals"), dict) else {}
    note = [f"{_num(m.get('processes_read'))} of {_num(m.get('processes_listed'))} processes that the live memory tier had listed were read at {at}: {_mb(total.get('bytes_read'))} in {_num(total.get('reads')):,} reads. LSASS was not read."]
    for rows, words in (([x for x in refused if x.get("state") == "denied"], "refused"), ([x for x in refused if x.get("state") == "time"], "not reached in the time given"),
                        ([x for x in refused if x.get("state") not in ("denied", "time")], "could not be read")):
        if rows:
            note.append(f"{len(rows)} {words}: {some(rows, 15)}. Nothing is said about them.")
    if part:
        note.append(f"{len(part)} process(es) were read only in part: {some(part, 10)}.")
    if missing:
        note.append(f"{len(missing)} loaded file(s) could not be compared with the disk: {', '.join(str(x.get('path')) + ' (' + str(x.get('why')) + ')' for x in missing[:5])}{' and others' if len(missing) > 5 else ''}.")
    if hooks:
        note.append("Patched the way security products do it, and not counted: " + "; ".join(
            f"{', '.join(h['functions'][:4]) or 'code'} in {file_name(h['file'])} jumps to {h['into']} in {h['processes']} process(es)" for h in hooks[:6]) + ".")
    if runtime:
        note.append("Changed by .NET itself, the same way in every process listed here, and not counted: " + "; ".join(f"{x['places']} place(s) in {file_name(x['file'])} in {x['processes']} processes" for x in runtime) + ".")
    bad = _damaged(m)
    if bad:
        note.append(f"{bad} damaged row(s) in process_memory.json were not judged.")
    kinds, quiet = {i["kind"] for i in items}, []
    if procs and not kinds & {CODE, OTHER, OWN}:
        quiet.append(f"In what was read of {len(procs)} process(es), every loaded program file that was compared matched its file on disk" + (", apart from the changes named above." if hooks or runtime else "."))
    if procs and not kinds & {HIDDEN, START}:
        quiet.append("No executable memory outside a program file started like a program.")
    return {**base, "present": True, "count": len(items), "items": items, "patches": hooks, "runtime": runtime, "starts": starts, "not_read": refused, "read_at": at,
            "processes_read": _num(m.get("processes_read")), "processes_listed": _num(m.get("processes_listed")), "quiet": " ".join(quiet), "note": " ".join(note)}


def evidence_for(ev, technique: str) -> list[str]:
    """Evidence lines for a technique: findings only."""
    if not getattr(ev, "process_memory", None):
        return []
    return [i["evidence"][0] for i in process_memory(ev)["items"] if i["technique"] == technique]
