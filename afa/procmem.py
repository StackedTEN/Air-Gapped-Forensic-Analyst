"""What reading process memory showed: was code put there, or changed, that no program file explains?

`process_memory.json` (collector 2.13+, only with -ProcessMemorySeconds) holds what each check
found: addresses, sizes, hashes and names, never the memory itself. Of LSASS (collector 2.15+)
only code and the first page of each loaded file were read, never a data page, so this can say
whether its code was changed and never whether credentials were taken.

A finding (security products, packers and hot patches explain neither):
  T1055.012  the place where Windows says a process's own program file is holds another program,
             in memory that belongs to no file
  T1055      the code of a file that is signed as part of Windows was replaced in this process
             right where one of its threads starts (at least 256 of the 512 bytes from there)

Everything else is a lead, because security products, packers, copy protection and hot patches
change memory every day. Short jumps from a function into a program file from an installed
folder are what those products do: they are listed as patches and not counted, unless the function
is one that reports to Windows' own watchers.

Nothing here is dated: when the code was changed is not known, only when it was seen.
"""

from __future__ import annotations

import re
from bisect import bisect_left

from . import coverage
from .findings import file_name, item
from .joined import each
from .livemem import _damaged, _engine, _in_windows, _low, _mb, _num, _rows, _vals

LONG = 256          # bytes in one change, or changed within 512 bytes of a thread's start. A judgment.
JUMP = 16           # bytes; the longest jump a security product writes over a function's start is 14
SHOWN = 20
RUNTIMES = {"clr.dll", "coreclr.dll", "mscorwks.dll"}     # .NET rewrites a few of its own functions in every process that uses it
OWN, CODE, OTHER, HIDDEN, START, DATA, SHUT, IN_LSASS, SLEEPS, UNLISTED = ("own program replaced in memory", "changed program code", "another program than the file on disk",
                                         "program in memory no file explains", "code that finds its own way", "data that can be run", "loaded file that cannot be read", "code in LSASS that no program file explains", "code in LSASS that cannot run or can be written", "loaded file missing from the process's own list")
# functions that report to Windows' own watchers; changing their first bytes silences the report
WATCH = {"amsiscanbuffer": "the antimalware scan of scripts", "amsiscanstring": "the antimalware scan of scripts", "amsiopensession": "the antimalware scan of scripts",
         "amsiinitialize": "the antimalware scan of scripts", "etweventwrite": "event tracing", "etweventwritefull": "event tracing", "etweventwriteex": "event tracing",
         "etweventwritetransfer": "event tracing", "nttraceevent": "event tracing", "zwtraceevent": "event tracing"}
LIMITS = [
    "It is one moment. Code that had ended or cleaned up after itself is not in it.",
    "Windows says which pages of code a process no longer shares with the file, and those are compared. A page it still shares is compared only where a program starts, and once for each library at each address, so other content mapped under a file's name can be missed.",
    "Only code is compared. Changed data, such as a table of function addresses, does not show.",
    "Memory that was not executable at that moment, as code that hides while it sleeps, was not read unless it belongs to a program file (in LSASS, not even then).",
    "The comparison trusts the file on disk. If that was replaced too, compare its hash and signature.",
]
LSASS_READ = ("In LSASS only code and the first page of each loaded file were read, never a data page. What was put into data does not show, a changed table of function addresses among it, nor does a change on "
              "a page that Windows still shares with the file. Whether credentials were taken does not show either: that comes from who opened LSASS.")
LSASS_NOT_READ = "LSASS was not read, so nothing is said about code inside it."
NOT_ASKED = ("Process memory was not read on this host (it is off unless the collector is given -ProcessMemorySeconds), "
             "so nothing is said about injected or changed code. That is not a clean result.")


def _installed(path: str) -> bool:
    return _low(path)[1:].startswith((":\\program files\\", ":\\program files (x86)\\"))


def _sure(name) -> str:
    return re.split(r"\+", str(name or ""))[0]


def _runs_from_users(path: str) -> bool:
    return bool(re.match(r"(?i)[a-z]:\\(?:users|programdata|windows\\temp|perflogs)\\|\\\\", str(path or "")))


def _bad(m: dict) -> int:
    """Damaged rows: not judged, and counted."""
    n = _damaged(m)
    for p in _rows(m.get("processes")):
        lists = [p.get("files_unlisted"), p.get("thread_starts"), p.get("changed"), p.get("loaded_files"), p.get("left_out")] + [f.get(k) for f in _rows(p.get("changed")) for k in ("runs", "threads", "runnable_data")]
        n += sum(len(_vals(v)) - len(_rows(v)) for v in lists)
    return n


@each("process_memory")
def process_memory(ev) -> dict:
    """What reading process memory showed: programs replaced in memory, code that no longer matches its file on disk, and what unexplained executable memory starts like, as findings and leads."""
    m = getattr(ev, "process_memory", None) or {}
    lsass = next((p for p in _rows(m.get("processes")) if p.get("code_only") is True), None)
    limits = LIMITS[:1] + [LSASS_READ if lsass else LSASS_NOT_READ] + LIMITS[1:]
    base = {"count": 0, "items": [], "engines": [], "patches": [], "runtime": [], "starts": [], "files_not_compared": [], "not_read": [], "present": False, "quiet": "", "limits": limits, "lsass_read": bool(lsass),
            "read_at": "", "processes_read": 0, "processes_listed": 0}
    if not m:
        state = coverage.source_state(ev, "process memory")
        why = next((str(r.get("detail") or "") for r in coverage.source_rows(ev) if r.get("source") == "process memory"), "")
        note = NOT_ASKED if state in ("skipped", coverage.NOT_COLLECTED) else (
            f"Reading process memory was asked for and did not happen ({state}: {why.rstrip('.')}), so nothing is said about injected or changed code. That is not a clean result.")
        return {**base, "note": note}
    at = str(m.get("read_at") or "")
    where = f"{ev.host} process_memory.json, seen at {at}"
    procs = [{**p, "pid": _num(p.get("pid"))} for p in _rows(m.get("processes"))]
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
        items.append(item(kind, technique, level, "", statement, evidence, caveat, list(needs), pid=p.get("pid"), process=str(p.get("name") or ""),
                          path=str(p.get("path") or "") if path is None else path, threads=threads))
    dump = "the memory itself: an image of the host, read with Volatility"
    from .tools import _odd_place
    unlisted, loose = {}, 0
    starts, patches, short, big, header, hidden, data, shut = [], {}, {}, {}, {}, {}, {}, {}
    for p in procs:
        main, regions = p.get("main") if isinstance(p.get("main"), dict) else {}, _rows(p.get("regions"))
        if main.get("state") == "not a program file":
            text = f"its own program file should be at {main.get('address')}; there is {main.get('holds')}, which starts like {'a program file' if main.get('starts_like') == 'program file' else 'something else'}"
            if main.get("starts_like") == "program file":
                add(OWN, p, "finding", f"{who(p)} does not run its own program file: another program is in its place, in memory that belongs to no file.", [line(p, text)],
                    "A few products that pack a whole application into one file can run it this way.", technique="T1055.012", threads=1)
            else:
                add(OWN, p, "lead", f"{who(p)} has no program file where Windows says its own program is.", [line(p, text)],
                    "Some packed programs clear their own first page.", [dump])
        elif main.get("state") in ("nothing there", "a file with no name"):
            add(OWN, p, "lead", f"{who(p)} has {'nothing' if main.get('state') == 'nothing there' else 'a program file that Windows can give no name for'} where Windows says its own program is.", [line(p, str(main.get("state")))],
                "A program file that was deleted while it ran can lose its name.", ["whether the program's file is still on disk", dump])
        elif main.get("state") == "another file":
            add(OWN, p, "lead", f"{who(p)} has {main.get('holds')} where Windows says its own program is.", [line(p, f"at {main.get('address')}: {main.get('holds')}")],
                "A program that was renamed while it ran, as updaters do, looks the same.", ["whether the file was renamed at that time", dump])
        elif main.get("state") == "not loaded":
            add(OWN, p, "lead", f"{who(p)} has no file loaded from the path of its own program.", [line(p, "no loaded file has the name Windows gives for this process")],
                "A program file that was renamed while it ran looks the same.", ["whether the file was renamed at that time", dump])
        odd_starts = _rows(p.get("thread_starts"))
        for f in _rows(p.get("files_unlisted")):
            path = str(f.get("path") or "")
            if f.get("runnable") is True and (not path or _odd_place(path)):
                unlisted.setdefault(path.lower(), []).append((p, f))
            else:
                loose += 1
        if p.get("code_only") is True and (_num(p.get("regions_total")) or odd_starts):       # the live tier left LSASS alone, so this is said here
            n = _num(p.get("regions_total"))
            add(IN_LSASS, p, "lead", f"{who(p)} has {n} region(s) of executable memory that no program file explains" + (f", and {len(odd_starts)} of its threads start outside every program file" if odd_starts else "") + ".",
                [line(p, f"memory at {r.get('base')}, {_mb(r.get('size'))}, {r.get('type')}, {r.get('protect')}, starts like: {r.get('starts_like') or 'not read'}") for r in regions[:10]]
                + [line(p, f"thread {t.get('tid')} starts at {t.get('start')}: {t.get('looks') or t.get('state') or 'not read'}") for t in odd_starts[:10]],
                "LSASS compiles no code of its own. Security products do put small pieces of code into it.", ["which product on this host does this", "a Sysmon 8 or 10 record of a process that opened LSASS", dump], threads=len(odd_starts))
        places = sorted((_num(t.get("start")), n) for n, t in enumerate(odd_starts))
        for r in regions:
            replaced = main.get("state") == "not a program file" and r.get("base") == main.get("address")      # already said above
            if str(r.get("starts_like") or "").startswith("program file") and not replaced:
                low = _num(r.get("base"))
                inside = [odd_starts[n] for _, n in places[bisect_left(places, (low, -1)):bisect_left(places, (low + _num(r.get("size")), -1))]]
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
            if _num(f.get("unreadable")):
                shut.setdefault(path.lower(), []).append((p, f))
            if _rows(f.get("odd_protection")):
                odd = _rows(f.get("odd_protection"))
                add(SLEEPS, p, "lead", f"In {who(p)}, code of {path} is not plain code at the moment: {', '.join(sorted({str(o.get('protect')) for o in odd}))}. It was not read.",
                    [line(p, f"{path}: section {o.get('section')}, {_mb(o.get('size'))}, {o.get('protect')}") for o in odd[:6]],
                    "Security products change this for a moment while they patch a function. Code that hides while it sleeps does it too.", ["whether a second run shows the same", dump], path=path)
            if _rows(f.get("runnable_data")):
                data.setdefault(path.lower(), []).append((p, f))
            if not _num(f.get("pages_changed")):
                continue
            # the same file still, whatever else was touched in its header
            same_file = f.get("header") == "same" or f.get("header") == "differs" and set(map(str, _vals(f.get("header_differs")))) <= {"other bytes", "first mark erased", "entry point"}
            inside = [t for t in _rows(f.get("threads")) if _num(t.get("changed")) >= LONG]
            if inside and f.get("windows_own") is True and _in_windows(path) and same_file and not f.get("main"):
                add(CODE, p, "finding", f"{who(p)} has code of Windows' own {file_name(path)} replaced in memory right where {len(inside)} of its threads start.",
                    [line(p, f"thread {t.get('tid')} starts at {t.get('start')} in {path}, and {t.get('changed')} of the {t.get('of')} bytes from there differ from the file") for t in inside[:10]] + [run_line(p, f, r) for r in runs[:3]],
                    technique="T1055", threads=len(inside), path=path)
                continue
            if inside or _num(f.get("longest")) >= LONG:
                big.setdefault((path.lower(), bool(inside)), []).append((p, f, inside))
                continue
            jumps = {_low(r.get("jumps_to_file")) for r in runs}
            named = {_sure(r.get("function")).lower() for r in runs}
            if (runs and all(_installed(j) for j in jumps) and _num(f.get("changes")) <= len(runs) and _num(f.get("pages_changed")) <= _num(f.get("described"))
                    and _num(f.get("longest")) <= JUMP and not named & set(WATCH) and not _rows(f.get("threads"))):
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
            [line(p, f"memory at {r.get('base')}, {_mb(r.get('size'))}, {r.get('protect')}, starts like a {r.get('starts_like')}{' (header at ' + str(r.get('header_at')) + ')' if r.get('header_at') else ''}; SHA-256 of its first {_mb(r.get('read'))}: {r.get('sha256') or 'not taken'}") for p, r, _ in group[:SHOWN]],
            (f"This process has {e} loaded, which can load programs from memory." if e else "Some packers, plug-in loaders and one-file programs load a program from memory themselves."),
            ["whether the program is known to do this", dump, "a Sysmon 8 record of a thread started there from another process"], threads=n)
    for (_, inside), group in big.items():
        p, f, _t = group[0]
        path = str(f.get("path"))
        add(CODE, p, "lead", f"In {some([g[0] for g in group])}, {max(_num(g[1].get('longest')) for g in group):,} bytes in one place of {path} differ from the file on disk"
            + ("; a thread starts there" if inside else "") + f" ({_num(f.get('pages_changed'))} page(s) of code changed).", [run_line(g[0], g[1], r) for g in group[:5] for r in _rows(g[1].get("runs"))[:4]],
            "Packed and protected programs unpack themselves over their own code." if f.get("main") or not _in_windows(path) else "A security product or a hot patch can replace code, though rarely this much of it."
            + (" The file's signature was not checked." if inside and f.get("windows_own") is None else ""),
            ["whether the same file looks the same in memory on another host", "the file's signature", dump], threads=sum(len(g[2]) for g in group), path=path)
    runtime = []
    for (_, names), group in short.items():
        p, f = group[0]
        path = str(f.get("path"))
        # .NET's own changes: the same places, no jump out of it, and in every process that uses it
        same = {(_num(f.get("changes")), tuple(sorted(str(r.get("rva")) for r in _rows(f.get("runs"))))) for _, f in group}
        users = {pid for x in _rows((getattr(ev, "live_memory", None) or {}).get("modules")) if _low(x.get("path")) == path.lower() for pid in map(_num, _vals(x.get("pids")))} & {p["pid"] for p in procs}
        if (file_name(path) in RUNTIMES and _engine(path) and len(group) > 1 and len(same) == 1 and users and users <= {g[0]["pid"] for g in group}
                and not any(r.get("jumps_to") for _, f in group for r in _rows(f.get("runs"))) and not any(_rows(f.get("threads")) for _, f in group)):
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
            threads=sum(len(_rows(f.get("threads"))) for _, f in group), path=path)
        items[-1]["silences"] = quieted
    for (_, what), group in header.items():
        p, f = group[0]
        path = str(f.get("path"))
        add(OTHER, p, "lead", f"In {some([g[0] for g in group])}, what is loaded as {path} is not the file that is on disk: {what.replace('|', ', ')} differ{'' if '|' in what else 's'}.",
            [line(g[0], f"{path} at {g[1].get('base')}: {what.replace('|', ', ')}") for g in group[:SHOWN]],
            "An update that put a new file in place while the old one was in use leaves the same trace. Packers change their own header." + (f" Note: {f.get('note')}." if f.get("note") else ""),
            ["the file's time and hash on disk", "an update at that time"], path=path)
    for _, group in data.items():
        p, f = group[0]
        path = str(f.get("path"))
        add(DATA, p, "lead", f"In {some([g[0] for g in group])}, a part of {path} that is not code in the file can be run in memory.",
            [line(g[0], f"{path}: section {d.get('section')}, {_mb(d.get('size'))}") for g in group[:5] for d in _rows(g[1].get("runnable_data"))[:4]],
            "Packed and protected programs do this to themselves.", ["whether the program is packed", dump], path=path)
    for group in unlisted.values():
        p, f = group[0]
        path = str(f.get("path") or "")
        add(UNLISTED, p, "lead", f"In {some([g[0] for g in group])}, {path or 'a program file with no name'} is loaded and can run, and the process's own list of loaded files does not have it.",
            [line(g[0], f"{path or 'no name'} at {g[1].get('base')}") for g in group[:SHOWN]], "A file that is just being loaded or unloaded, or was mapped by hand by its own program, looks the same.",
            ["the file itself, and who signed it", dump], path=path)
    nameless = [p for p in procs if _num(p.get("files_unnamed"))]
    if nameless:
        add(OTHER, nameless[0], "lead", f"{some(nameless)} {'has' if len(nameless) == 1 else 'have'} loaded program files that Windows can give no name for, so they were not compared.",
            [line(p, f"{_num(p.get('files_unnamed'))} loaded file(s) with no name") for p in nameless[:SHOWN]], "A file that was deleted or replaced while it was loaded can lose its name.",
            ["what was deleted on this host at that time", dump])
    for group in shut.values():
        p, f = group[0]
        path = str(f.get("path"))
        add(SHUT, p, "lead", f"In {some([g[0] for g in group])}, {_num(f.get('unreadable'))} page(s) of {path} that hold its header or code could not be read, because the process has closed them to reading.",
            [line(g[0], f"{path} at {g[1].get('base')}: {_num(g[1].get('unreadable'))} page(s) not readable") for g in group[:SHOWN]],
            "Copy protection does this. So does code that hides while it sleeps.", ["whether the program is known to do this", dump], path=path)
    order = {OWN: 0, CODE: 1, IN_LSASS: 1, SLEEPS: 1, HIDDEN: 2, START: 3, OTHER: 4, SHUT: 5, DATA: 6, UNLISTED: 2}
    items.sort(key=lambda i: (i["level"] != "finding", not i["threads"], not i.get("silences"), order[i["kind"]], _num(i["pid"]), i["statement"]))

    hooks = [{"file": str(g[0][1].get("path")), "into": ", ".join(sorted({str(r.get("jumps_to_file")) for r in _rows(g[0][1].get("runs"))})), "processes": len(g),
              "functions": sorted({_sure(r.get("function")) for _, f in g for r in _rows(f.get("runs")) if r.get("function")})[:12]} for g in patches.values()]
    left = [{**x, "pid": _num(x.get("pid"))} for x in _rows(m.get("not_read"))]
    refused = [x for x in left if x.get("state") != "gone"]
    part = [p for p in procs if not p.get("complete", True) or p.get("error") or _num(p.get("reads_refused")) or _num(p.get("threads_unread"))]
    unseen = sum(max(0, _num(p.get("regions_total")) - _num(p.get("regions_looked_at"))) + _num(p.get("regions_unread")) for p in procs)
    missing = sorted(_rows(m.get("files_not_compared")), key=lambda x: (not x.get("main"), not _runs_from_users(x.get("path")), str(x.get("path"))))
    total = m.get("totals") if isinstance(m.get("totals"), dict) else {}
    note = [f"{_num(m.get('processes_read'))} of {_num(m.get('processes_listed'))} processes were read at {at}: {_mb(total.get('bytes_read'))} in {_num(total.get('reads')):,} reads. " + (
        f"In LSASS code and file headers were read, never its data: {_num(lsass.get('files_compared'))} of {_num(lsass.get('files_loaded'))} loaded files were compared." if lsass else "LSASS was not read.")]
    if at and items:
        note.append("When any of this was done is not known, only that it was there at that time.")
    out = _rows(lsass.get("left_out")) if lsass else []
    if out:
        note.append(f"Not compared in LSASS: {', '.join(str(x.get('path')) + ' (' + str(x.get('why')) + ')' for x in out[:5])}{f' and {len(out) - 5} more' if len(out) > 5 else ''}.")
    if lsass and _num(lsass.get("reads_withheld")):
        note.append(f"{_num(lsass.get('reads_withheld'))} read(s) in LSASS were not made or not kept, because the page is not plain code.")
    for rows, words in (([x for x in refused if x.get("state") == "denied"], "refused"), ([x for x in refused if x.get("state") == "time"], "not reached in the time given"),
                        ([x for x in left if x.get("state") == "skipped"], "left alone on purpose"),
                        ([x for x in left if x.get("state") == "gone"], "ended before they were read"), ([x for x in refused if x.get("state") not in ("denied", "time", "skipped")], "could not be read")):
        if rows:
            note.append(f"{len(rows)} {words}: {some(rows, 15)}. Nothing is said about them.")
    if part:
        note.append(f"{len(part)} process(es) were read only in part: {some(part, 10)}.")
    errors = [p for p in procs if p.get("error")]
    if errors:
        note.append(f"The read broke off in {some(errors, 10)}: {errors[0].get('error')}.")
    if unseen:
        note.append(f"{unseen} region(s) of executable memory could not be read or were not reached.")
    if loose:
        note.append(f"{loose} other mapped file(s) are not in their process's own list. Files mapped for their resources, .NET images and Windows' own second loader are not, so they are only counted.")
    if missing:
        note.append(f"{len(missing)} loaded file(s) could not be compared with the disk: {', '.join(str(x.get('path')) + ' (' + str(x.get('why')) + ')' for x in missing[:5])}{f' and {len(missing) - 5} more, which the result lists' if len(missing) > 5 else ''}.")
    if hooks:
        note.append("Patched the way security products do it, and not counted: " + "; ".join(
            f"{', '.join(h['functions'][:4]) or 'code'} in {file_name(h['file'])} jumps to {h['into']} in {h['processes']} process(es)" for h in hooks[:6]) + ".")
    if runtime:
        note.append("Changed by .NET itself, the same way in every process listed here, and not counted: " + "; ".join(f"{x['places']} place(s) in {file_name(x['file'])} in {x['processes']} processes" for x in runtime) + ".")
    bad = _bad(m)
    if bad:
        note.append(f"{bad} damaged row(s) in process_memory.json were not judged.")
    kinds, quiet = {i["kind"] for i in items}, []
    if any(_num(p.get("files_compared")) for p in procs) and not bad and not kinds & {CODE, OTHER, OWN, SHUT}:
        quiet.append(f"In what was read of {len(procs)} process(es), the code that was compared matched its files on disk" + (", apart from the changes named above." if hooks or runtime else "."))
    # from LSASS's own row: a lead about several processes carries the number of the first one only
    patched = {id(f) for g in patches.values() for _, f in g}
    stands_out = lsass and ([f for f in _rows(lsass.get("changed")) if id(f) not in patched] or _num(lsass.get("regions_total")) or _rows(lsass.get("thread_starts"))
                            or _num(lsass.get("files_unnamed")) or (lsass.get("main") or {}).get("state") != "its own file")
    if lsass and not bad and not stands_out and _num(lsass.get("files_compared")) and not lsass.get("error"):
        whole = lsass.get("complete") is True and _num(lsass.get("files_compared")) == _num(lsass.get("files_loaded")) and not _num(lsass.get("threads_unread")) and not _num(lsass.get("files_unnamed"))
        but = ", apart from the patches named above" if _rows(lsass.get("changed")) else ""
        quiet.append(f"In the code of LSASS that was compared, nothing was changed{but}, and no executable memory or thread was outside its program files." if whole else
                     f"In the part of LSASS's code that was read, nothing stood out{but}. Not all of it could be read.")
    asked = [p for p in procs if p.get("list_read") is True]
    if asked and not bad and UNLISTED not in kinds:
        quiet.append(f"No program file from a place where users can write was missing from its process's own list of loaded files, in {len(asked)} process(es).")
    if procs and not bad and not kinds & {HIDDEN, START}:
        quiet.append("No executable memory outside a program file that was looked at started like a program" + (f"; {unseen} region(s) were not looked at." if unseen else "."))
    return {**base, "present": True, "count": len(items), "items": items, "patches": hooks, "runtime": runtime, "starts": starts, "not_read": left, "files_not_compared": missing, "read_at": at,
            "processes_read": _num(m.get("processes_read")), "processes_listed": _num(m.get("processes_listed")), "quiet": " ".join(quiet), "note": " ".join(note)}


def evidence_for(ev, technique: str) -> list[str]:
    """Evidence lines for a technique: findings only."""
    if not getattr(ev, "process_memory", None):
        return []
    r = process_memory(ev)              # the time it was seen would be read as the time it happened, so it stays out
    return [i["evidence"][0].replace(f", seen at {r['read_at']}", ", seen at collection") for i in r["items"] if i["technique"] == technique]
