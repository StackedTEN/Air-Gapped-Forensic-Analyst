"""What a reboot erases, beside the memory checks (v2.15): lists that disagree, programs that run
without their file, loaded drivers, and who and what was connected at collection.

`volatile.json` (collector 2.15+, always) holds:
  lists           every process and thread number asked for by itself, compared with the system's own
                  lists from before and after and with WMI's. What answers and is in no list is hidden.
  program_files   running programs whose file is gone, or was made after the program started
  drivers         the kernel's own list of loaded drivers, with each file and its signature
  udp, neighbors, pipes, smb_sessions, smb_open_files, logon_sessions
  read_order      what was read when, the shortest-lived first

Everything here is a lead or a fact and maps to no technique. Updaters replace programs that run,
drivers without a file can belong to Windows, and a list is one moment.
"""

from __future__ import annotations

import re

from . import coverage
from .findings import file_name, item
from .joined import each
from .livemem import _num, _rows, _vals

PROCESS, THREAD, WMI, GONE, REPLACED, DRIVER, PIPE = (
    "process missing from the system's list", "thread missing from the system's list", "process missing from WMI's list", "running program without its file",
    "running program whose file is newer", "loaded driver that stands out", "named pipe of a remote-execution tool")
LIMITS = [
    "It is one moment, read while the host worked. What had already ended is not in it.",
    "A program in the kernel can lie to every list a program asks for. If one is suspected, take an image of the whole memory: the field guide says how.",
    "A program file counts as newer only by the time it was created. One that was moved into place with an older time does not show.",
    "The lists of loaded files inside each process are not compared here. Volatility's ldrmodules does that from an image.",
]
NOT_COLLECTED = "Volatile data (what a reboot erases) was not collected on this host, so nothing is said about hidden processes or drivers. That is not a clean result. A new collection brings it, as the host is then."
# Windows keeps a second copy of its disk drivers, named dump_*, to write a crash dump with. They have no file of that name: the
# original, without dump_, has to be loaded and on disk. These two have no original that is loaded (seen on Windows Server 2022).
_CRASH_OWN = {"dump_diskdump.sys", "dump_dumpfve.sys", "dump_dumpstorport.sys"}


@each("volatile")
def volatile_state(ev) -> dict:
    """What a reboot erases: hidden processes and threads, programs running without their file, loaded drivers that stand out, and the connections, pipes and sessions at collection, as leads and facts."""
    from .sysmon import _LATERAL_PIPES
    from .tools import _odd_place
    v = getattr(ev, "volatile", None) or {}
    base = {"count": 0, "items": [], "present": False, "quiet": "", "limits": LIMITS, "engines": [], "read_order": [], "drivers_loaded": 0, "udp": [], "neighbors": [], "pipes": [], "smb_sessions": [], "smb_open_files": [], "logon_sessions": []}
    if not v:
        return {**base, "note": NOT_COLLECTED}
    where, items = f"{ev.host} volatile.json", []
    bad = sum(len(_vals(x)) - len(_rows(x)) for x in [v.get("drivers"), v.get("program_files"), v.get("logon_sessions")] + [(v.get("lists") if isinstance(v.get("lists"), dict) else {}).get(k) for k in ("processes", "threads", "not_in_wmi")])
    lists = v.get("lists") if isinstance(v.get("lists"), dict) else {}
    names = {_num(p.get("pid")): str(p.get("name") or "") for p in ev.processes}
    image = "an image of the whole memory, read with Volatility (psxview)"

    def add(kind, statement, evidence, caveat, needs, **more):
        items.append(item(kind, "", "lead", "", statement, evidence, caveat, needs, **more))
    for p in _rows(lists.get("processes")):
        add(PROCESS, f"A process with the number {p.get('pid')} answers and is in none of the lists Windows gives" + (f": {p.get('path')}." if p.get("path") else ". Its path is not known."),
            [f"{where}: process {p.get('pid')} {'refused to be opened' if p.get('refused') else 'could be opened'}, and the system's list did not have it before or after"],
            "A security product can hide its own process." if not p.get("refused") else "The number was refused, not opened, so only that something has it is known.", [image, "which product on this host hides a process"], pid=_num(p.get("pid")), path=str(p.get("path") or ""))
    for pid, rows in _group(_rows(lists.get("threads")), "pid").items():
        cut = _num(lists.get("threads_found")) > len(_rows(lists.get("threads")))
        add(THREAD, f"{'At least ' if cut else ''}{len(rows)} thread(s) of {rows[0].get('process') or 'a process with no name'} ({pid}) run and are not in the system's list.",
            [f"{where}: thread {t.get('tid')} of process {pid}" for t in rows[:10]], "The lists are taken one after the other. A thread that started and ended again in between was asked for a second time to rule that out.", [image], pid=_num(pid), path="")
    for p in _rows(lists.get("not_in_wmi")):
        add(WMI, f"{p.get('name')} ({p.get('pid')}) is in the system's list and WMI does not name it, asked twice.", [f"{where}: process {p.get('pid')}, {p.get('name')}"],
            "WMI can fail on its own.", ["whether WMI answers for other processes of this kind", image], pid=_num(p.get("pid")), path="")
    for f in _rows(v.get("program_files")):
        path, who = str(f.get("path") or ""), f"{f.get('name')} ({f.get('pid')})"
        if f.get("state") == "gone":
            add(GONE, f"{who} runs, and its file {path} is not on disk any more.", [f"{where}: {path}, started {f.get('created')}, no file there at collection"],
                "Updaters and one-time installers remove or rename a program while it runs.", ["what the change journal says about the file", "the program's copy in memory, from an image"], pid=_num(f.get("pid")), path=path)
        elif f.get("state") == "replaced":
            add(REPLACED, f"{who} runs, and the file at {path} was made after it started, so it can be another one.", [f"{where}: {path}, started {f.get('created')}, file created {f.get('file_created')}"],
                "An update puts a new file in place while the old program still runs.", ["whether an update ran at that time", "the file's signature"], pid=_num(f.get("pid")), path=path)
    drivers = _rows(v.get("drivers"))
    listed = {file_name(str(d.get("path") or "")) for d in ev.drivers}
    there = {file_name(str(d.get("path") or "")) for d in drivers if d.get("on_disk") is True}
    copies, blind, unclear = [], 0, 0
    for d in drivers:
        path, name = str(d.get("path") or ""), file_name(str(d.get("path") or ""))
        if str(d.get("base")) == "0x0" and not path:
            blind += 1
            continue
        why = []
        if not path and d.get("raw"):
            unclear += 1
        elif not path:
            why.append("Windows gives no file name for it")
        elif d.get("on_disk") is False:
            if name.startswith("dump_") and re.fullmatch(r"(?i)[a-z]:\\windows\\system32\\drivers\\[^\\]+", path) and (name in _CRASH_OWN or name[5:] in there):
                copies.append(name)
                continue
            why.append("its file is not on disk")
        status = str(d.get("signature") or "")
        if status and status not in ("Valid", "not reached", "not read"):
            why.append(f"its signature is {status}")
        if path and _odd_place(path):
            why.append("it was loaded from a place where users can write")
        if why:
            add(DRIVER, f"The driver {path or 'at ' + str(d.get('base'))} is loaded, and {' and '.join(why)}.", [f"{where}: loaded at {d.get('base')}, {d.get('raw') or 'no name'}; signature {status or 'not checked'}, signer {d.get('signer') or 'none'}; "
                + ("registered in drivers.json" if name and name in listed else "not registered under that file name")],
                "Hardware tools and older products load drivers this way too. A driver runs with all rights, so it is worth a look.", ["which product brought it", "its hash against a list of known vulnerable drivers"], pid=None, path=path)
    odd_pipes = [str(p) for p in _vals(v.get("pipes")) if isinstance(p, str) and any(x in p.lower() for x in _LATERAL_PIPES)]
    if odd_pipes:
        add(PIPE, f"A named pipe with the name of a remote-execution or attack tool was open: {', '.join(odd_pipes[:5])}.", [f"{where}: \\\\.\\pipe\\{p}" for p in odd_pipes[:10]],
            "Administrators use PsExec too, and other programs can choose such a name.", ["the program that made the pipe", "a service install at that time"], pid=None, path="")
    order = {PROCESS: 0, THREAD: 1, DRIVER: 2, GONE: 3, WMI: 4, PIPE: 5, REPLACED: 6}
    items.sort(key=lambda i: (order[i["kind"]], not _odd_place(i["path"]), i["path"].lower()))
    seen, quiet, note = {i["kind"] for i in items}, [], []
    if lists:
        asked, answered = _num(lists.get("control_asked")), _num(lists.get("control_answered"))
        works = asked > 0 and answered >= 0.8 * asked
        if lists.get("complete") is True and works and not bad and not _num(lists.get("refused_threads")) and _num(lists.get("processes_listed")) and _num(lists.get("threads_listed")) and not seen & {PROCESS, THREAD}:
            quiet.append(f"The lists of {_num(lists.get('processes_listed'))} processes and {_num(lists.get('threads_listed')):,} threads agree with what answered.")
        note.append(f"Process and thread numbers were asked for up to {_num(lists.get('asked_up_to')):,}{'' if lists.get('complete') is True else ', which is not all of them'}. Nothing is said about higher ones.")
        if not works:
            note.append(f"Only {answered} of {asked} listed processes and threads answered when asked, so a hidden one could have stayed silent too.")
        if _num(lists.get("refused_threads")):
            note.append(f"{_num(lists.get('refused_threads'))} thread number(s) that no list has refused to be opened.")
        if _num(lists.get("threads_not_listed_for")):
            note.append(f"The threads of {_num(lists.get('threads_not_listed_for'))} process(es) could not be listed and were not compared.")
        if lists.get("wmi_compared") is not True:
            note.append("WMI's list of processes was not whole, so it was not compared.")
    else:
        note.append("The lists of processes and threads were not compared.")
    if drivers and DRIVER not in seen and not blind and not bad and not unclear:
        quiet.append(f"Each of the {len(drivers)} loaded drivers has its file" + (f", apart from {len(copies)} copies that Windows keeps for writing a crash dump ({', '.join(sorted(copies))})" if copies else "") + ", and no signature that was checked is bad.")
    if unclear:
        note.append(f"The path of {unclear} loaded driver(s) is in a form that was not understood, so whether the file is there is not known.")
    checked, open_ = _num(v.get("program_files_checked")), sum(f.get("state") == "not known" for f in _rows(v.get("program_files")))
    if checked:
        if not seen & {GONE, REPLACED} and not open_ and not bad:
            quiet.append(f"Each of the {checked} running programs that were checked has its file, and none of the files is newer than its program.")
        if open_ or _num(v.get("program_files_skipped")):
            note.append(f"Whether the file is still there is not known for {open_ + _num(v.get('program_files_skipped'))} running process(es): Windows gave no path or start time, or the folder could not be read.")
    if bad:
        note.append(f"{bad} damaged row(s) in volatile.json were not judged.")
    late = [d for d in drivers if d.get("signature") in ("not reached", "not read")]
    if late:
        note.append(f"The signature of {len(late)} driver(s) was not checked.")
    if blind:
        note.append(f"Windows withheld the address and name of {blind} loaded driver(s).")
    if not drivers:
        note.append("The kernel's list of loaded drivers was not read.")
    unread = [r for r in coverage.source_rows(ev) if r.get("source") in ("UDP endpoints", "local network addresses", "file-share sessions", "open shared files", "named pipes", "logon sessions") and r.get("state") not in ("read", "absent")]
    if unread:
        note.append("Not read, or only in part: " + ", ".join(f"{r['source']} ({r['state']})" for r in unread) + ".")
    started = _rows(v.get("read_order"))
    if started:
        note.append(f"Read from {started[0].get('at')} to {started[-1].get('at')}, before anything slow.")
    users = [s for s in _rows(v.get("logon_sessions")) if not re.match(r"(?i)(?:window manager|font driver host)\\|\\?$", str(s.get("user") or ""))]
    nameless = sum(not str(s.get("user") or "").strip("\\ ") for s in _rows(v.get("logon_sessions")))
    if nameless:
        note.append(f"{nameless} logon session(s) have no account name and are not listed.")
    return {**base, "present": True, "count": len(items), "items": items, "quiet": " ".join(quiet), "note": " ".join(note), "read_order": started, "drivers_loaded": len(drivers), "udp": _rows(v.get("udp")),
            "neighbors": _rows(v.get("neighbors")), "pipes": [p for p in _vals(v.get("pipes")) if isinstance(p, str)], "smb_sessions": _rows(v.get("smb_sessions")), "smb_open_files": _rows(v.get("smb_open_files")), "logon_sessions": users}


def _group(rows: list[dict], key: str) -> dict:
    out: dict = {}
    for r in rows:
        out.setdefault(str(r.get(key)), []).append(r)
    return out
