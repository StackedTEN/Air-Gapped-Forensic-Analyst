"""Memory analysis the operator already ran: the JSON output of Volatility 3 plugins, read offline.

AFA takes no memory image and runs no memory tool here. It reads what `vol -r json` (or `-r jsonl`)
wrote for windows.malfind, windows.ldrmodules and windows.netscan (also under their newer names,
windows.malware.*), and since v2.15 windows.psxview (processes that one way of looking finds and another does
not), windows.drivermodule (drivers without a module), windows.callbacks and windows.ssdt (who is asked
when the kernel does something). It hashes each file before using it, and cites the file and the row.

Volatility's output does not name the machine it came from. That is the operator's statement, so AFA
compares process numbers and names with the package and says how many agree.

Executable private memory is normal in programs that compile code as they run (.NET, Java, browsers,
script engines), and so are mapped files that no module list names. Either is a LEAD, and so are both
together. It is a finding only when the region starts like a program file AND Sysmon recorded a thread
started in that same process from another one.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .findings import item

# a plugin is known by its own columns, never by the file's name
PLUGINS = {"malfind": {"PID", "Start VPN", "Protection"}, "ldrmodules": {"Pid", "InLoad", "InInit", "InMem"},
           "netscan": {"Proto", "ForeignAddr", "Owner"},
           "psxview": {"PID", "pslist", "psscan", "thrdscan", "csrss"}, "drivermodule": {"Known Exception", "Driver Name", "Service Key"},
           "callbacks": {"Type", "Callback", "Module", "Symbol"}, "ssdt": {"Index", "Address", "Module", "Symbol"}}
USUAL = ("malfind", "ldrmodules", "netscan")            # named when they are missing; the others are named only as an offer
KERNEL = {"ntoskrnl", "ntkrnlmp", "ntkrnlpa", "nt", "win32k", "win32kfull", "win32kbase", "win32ksgd"}      # where Windows' own system calls live
JIT = "Programs that compile code while they run (.NET, Java, browsers, script engines) have such memory in ordinary use."
LIMITS = [
    "A memory image is one moment. What had ended, or was paged out to disk, may be missing.",
    "malfind only lists executable memory that looks out of place. Injected code in memory with ordinary protection is not in it.",
    "ldrmodules compares lists a process keeps about itself with what Windows has mapped. Some files are mapped without being loaded as modules.",
    "The kernel plugins are only as good as Volatility's symbols for this Windows. A driver it cannot name is not proof of a rootkit.",
    "netscan can show leftovers of connections that were already closed, sometimes without a process or a time.",
]


def _decode(raw: bytes) -> str:
    # Windows PowerShell 5.1 writes redirected output as UTF-16 with a byte order mark
    return raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig")


def _parse(text: str) -> list[dict]:
    text = text.strip()
    if not text:
        raise ValueError("the file is empty, which is not the same as a plugin that found nothing")
    try:
        data = json.loads(text)
    except ValueError:
        data = [json.loads(x) for x in text.splitlines() if x.strip()]      # jsonl
    rows = data if isinstance(data, list) else [data]
    if not all(isinstance(r, dict) for r in rows):
        raise ValueError("not a list of rows")
    return rows


def _name_of(path: Path) -> str:
    low = path.name.lower()
    return next((p for p in PLUGINS if p in low), "")


def load(paths: list, skip: Path | None = None) -> dict:
    """{"files": [...], "rows": {plugin: [...]}}; every row keeps the file and the row number."""
    out = {"files": [], "rows": {}}
    files, loaded = [], {}
    for p in map(Path, paths):
        if not p.exists():
            raise FileNotFoundError(f"no such file or folder: {p}")
        files += sorted(f for f in p.iterdir() if f.suffix.lower() in (".json", ".jsonl")) if p.is_dir() else [p]
    for f in files:
        if skip and f.resolve() == Path(skip).resolve():
            continue                    # the evidence register itself, kept in the same folder
        raw = f.read_bytes()
        entry = {"name": f.name, "path": str(f), "sha256": hashlib.sha256(raw).hexdigest().upper(), "plugin": "", "rows": 0, "error": ""}
        out["files"].append(entry)
        if raw.strip() and entry["sha256"] in loaded and _name_of(f) in ("", _name_of(Path(loaded[entry["sha256"]]))):
            entry["error"] = f"the same file as {loaded[entry['sha256']]}, counted once"
            continue
        try:
            rows = _parse(_decode(raw))
        except (ValueError, UnicodeError, RecursionError) as exc:
            entry["error"] = f"could not be read: {exc}"
            continue
        plugins = {next((p for p, need in PLUGINS.items() if need <= set(r)), "") for r in rows}
        if len(plugins) > 1 or plugins == {""}:
            entry["error"] = ("its rows do not all have the columns of one plugin" if len(plugins) > 1 else
                              "not the output of a plugin AFA reads (" + ", ".join(PLUGINS) + ")")
            continue
        # an empty list has no columns: only then does the file's name say which plugin it was
        plugin = plugins.pop() if plugins else _name_of(f)
        if not plugin:
            entry["error"] = "an empty list, and its name does not say which plugin wrote it"
            continue
        entry.update(plugin=plugin, rows=len(rows))
        loaded[entry["sha256"]] = f.name
        out["rows"].setdefault(plugin, []).extend({**r, "_at": f"{f.name} row {i}"} for i, r in enumerate(rows, 1))
    return out


def _int(v):
    try:
        return int(v, 0) if isinstance(v, str) else None if v is None or isinstance(v, bool) else int(v)
    except (TypeError, ValueError, OverflowError):
        return None


def _hex(v) -> str:
    n = _int(v)
    return f"0x{n:x}" if n is not None else str(v or "?")


def _starts_like_a_program(r: dict) -> bool:
    dump = str(r.get("Hexdump") or "").strip().lower().split()
    return dump[:2] == ["4d", "5a"] or str(r.get("Notes") or "") == "MZ header"


def same_host(ev) -> dict:
    """How far the image's processes agree with the package's, by number and name together."""
    live = {(_int(p.get("pid")), str(p.get("name") or "").lower()[:14]) for p in ev.processes}
    seen = {(_int(r.get("PID", r.get("Pid"))), str(r.get("Process") or r.get("Owner") or r.get("Name") or "").lower()[:14])
            for rows in ev.memory["rows"].values() for r in rows}
    seen = {x for x in seen if x[0] is not None and x[1]}
    n = len(seen & live)
    text = (f"{n} of the {len(seen)} processes in this output are also in the package, by number and name. "
            "The output does not name its host, so which machine it came from is the operator's statement.")
    if seen and not n:
        text += " None agree: check that the image is from this host, or from the same start of it."
    return {"in_both": n, "in_memory_output": len(seen), "text": text}


def memory_analysis(ev) -> dict:
    """What an existing Volatility 3 run shows: executable private memory, modules missing from the loader lists and connections, as findings and leads with file and row."""
    from .tools import _is_external
    mem = getattr(ev, "memory", None) or {}
    if not mem.get("files"):
        return {"count": 0, "items": [], "connections": [], "ended": [], "files": [], "present": False, "limits": LIMITS, "same_host": {},
                "note": "No memory analysis was given (afa memory --package <package> --vol <files>), so nothing is said about memory. That is not a clean result."}
    rows = mem["rows"]
    who = lambda r, pid, name: (_int(r.get(pid)), str(r.get(name) or "").lower()[:14])     # noqa: E731
    hidden: dict = {}
    unclear = 0
    for r in rows.get("ldrmodules", []):
        flags = [r.get(k) for k in ("InLoad", "InInit", "InMem")]
        if not all(isinstance(x, bool) for x in flags):
            unclear += 1
        elif not any(flags):
            hidden.setdefault(who(r, "Pid", "Process"), []).append(r)
    remote: dict = {}
    for s in ev.sysmon:
        if s.get("event_id") == 8 and _int(s.get("target_pid")) is not None:
            remote.setdefault((_int(s["target_pid"]), str(s.get("target_image") or "").split("\\")[-1].lower()[:14]), []).append(s)
    items = []
    by_pid: dict = {}
    for r in rows.get("malfind", []):
        by_pid.setdefault(who(r, "PID", "Process"), []).append(r)
    for key, regions in by_pid.items():
        pid, name = key[0], str(regions[0].get("Process") or "with no name recorded")
        number = "no process number recorded" if pid is None else pid
        image = [r for r in regions if _starts_like_a_program(r)]
        support = [f"{s.get('ts', '')} {ev.host} Sysmon 8: {s.get('detail', '')}" for s in remote.get(key, [])] if key[1] else []
        finding = bool(image and support)
        what = ("holds what starts like a program file in private executable memory" if image else
                f"has {len(regions)} region(s) of executable memory that malfind picked out")
        beside = len(hidden.get(key, [])) if pid is not None else 0
        items.append(item(
            "injected code", "T1055", "finding" if finding else "lead", "", f"Process {name} ({number}) {what}.",
            [f"[{r['_at']}] {_hex(r.get('Start VPN'))} to {_hex(r.get('End VPN'))}, {r.get('Protection') or 'protection not recorded'}"
             + (", starts with MZ" if _starts_like_a_program(r) else "") for r in (image or regions)[:10]],
            ("The thread and the image have no common clock, so check that the Sysmon record belongs to this run of the process." if finding else
             JIT + (f" ldrmodules also lists {beside} mapped file(s) of this process outside its module lists, which is ordinary too." if beside else "")),
            [] if finding else ["what the memory holds (dump the region from the image and examine it)",
                                "whether this program compiles code as it runs", "a Sysmon 8 record of a thread started in this process from another one"],
            support, pid=pid, process=name, starts_like_program=bool(image)))
    for key, mods in hidden.items():
        items.append(item("module missing from the lists", "", "lead", "",
                          f"Process {mods[0].get('Process') or 'with no name recorded'} ({'no process number recorded' if key[0] is None else key[0]}) "
                          f"has {len(mods)} mapped program file(s) that none of its module lists names.",
                          [f"[{r['_at']}] {_hex(r.get('Base'))} {r.get('MappedPath') or 'no path'}" for r in mods[:10]],
                          "Files mapped only to be read, .NET native images and modules being unloaded look the same.",
                          ["the file on disk, its hash and signature"], pid=key[0], process=str(mods[0].get("Process") or ""), starts_like_program=False))
    ended, unsure = [], 0
    for r in rows.get("psxview", []):
        pid, name, left = _int(r.get("PID")), str(r.get("Name") or "with no name recorded"), str(r.get("Exit Time") or "")
        flags = {k: r.get(k) for k in ("pslist", "psscan", "thrdscan", "csrss")}
        if left and left.lower() not in ("n/a", "none", "-"):
            ended.append({"pid": pid, "process": name, "ended": left, "source": r["_at"]})
        elif not all(isinstance(x, bool) for x in flags.values()):
            unsure += 1
        elif not flags["pslist"] and any(flags.values()):
            items.append(item("hidden process", "", "lead", "", f"Process {name} ({'no process number recorded' if pid is None else pid}) is in memory and not in the list Windows keeps of running processes, and no end is recorded for it.",
                              [f"[{r['_at']}] " + ", ".join(f"{k}: {'yes' if v is True else 'no' if v is False else 'not known'}" for k, v in flags.items())],
                              "A process that was just starting or ending when the image was taken looks the same.", ["the process's own memory, dumped from the image", "whether other plugins find its threads or files"], pid=pid, process=name, starts_like_program=False))
    for r in rows.get("drivermodule", []):
        if r.get("Known Exception") is True:
            continue
        items.append(item("driver without a module", "", "lead", "", f"The driver {r.get('Driver Name') or 'with no name recorded'} works from memory that no loaded kernel module covers.",
                          [f"[{r['_at']}] driver object at {_hex(r.get('Offset'))}, service key {r.get('Service Key') or 'not recorded'}, other name {r.get('Alternative Name') or 'not recorded'}"],
                          "Volatility's own list of exceptions is short. Some drivers of Windows and of security products do this too.", ["the memory at that place, from the image", "which product the driver belongs to"], pid=None, process="", starts_like_program=False))
    for plugin, what, where in (("callbacks", "Callback", "is called when the kernel does something"), ("ssdt", "Address", "answers a system call")):
        for r in rows.get(plugin, []):
            module = str(r.get("Module") or "").strip()
            unknown = module.lower() in ("", "unknown", "n/a", "-", "none")
            if not unknown and (plugin == "callbacks" or module.lower().removesuffix(".sys").removesuffix(".exe") in KERNEL):
                continue
            items.append(item("kernel hook", "", "lead", "", f"Code at {_hex(r.get(what))} {where} ({r.get('Type') or 'entry ' + str(r.get('Index'))}), and " + ("no loaded module covers it." if unknown else f"it is in {module}, not in Windows' kernel."),
                              [f"[{r['_at']}] {_hex(r.get(what))}, module {module or 'none'}, symbol {r.get('Symbol') or 'none'}"], "Volatility can lack the symbols of a module that is there." if unknown else "Older security products answer system calls themselves.",
                              ["the memory at that address, from the image", "whether windows.modules lists a driver there"], plugin=plugin, pid=None, process="", starts_like_program=False))
    # Volatility leaves out a system call whose address no module covers, so a hook into bare memory shows as a gap in the numbers
    tables: dict = {}
    for r in rows.get("ssdt", []):
        tables.setdefault(str(r["_at"]).rpartition(" row ")[0], set()).add(_int(r.get("Index")))
    for name, have in tables.items():
        have.discard(None)
        gaps = [n for n in range(max(have, default=-1) + 1) if n not in have] if max(have, default=0) < 100000 else []
        if gaps:
            items.append(item("kernel hook", "", "lead", "", f"{len(gaps)} system call(s) are missing from {name}: numbers {', '.join(map(str, gaps[:10]))}{' and more' if len(gaps) > 10 else ''}. Volatility leaves out a call that is answered from memory no module covers.",
                              [f"[{name}] {len(have)} calls listed, the highest is {max(have)}"], "A call Volatility could not read is left out as well. A gap after the last number cannot be seen.", ["the table itself, from the image (volshell)"], plugin="ssdt", pid=None, process="", starts_like_program=False))
    items.sort(key=lambda i: (i["level"] != "finding", not i["starts_like_program"], not i["kind"].startswith("injected"), i["pid"] or 0, i["process"]))
    live = {str(n.get("remote") or "") for n in ev.network}
    conns = [{"ts": str(r.get("Created") or ""), "process": str(r.get("Owner") or "not recorded"), "pid": _int(r.get("PID")),
              "remote": f"{r.get('ForeignAddr')}:{r.get('ForeignPort')}", "state": str(r.get("State") or "not recorded"),
              "in_package": f"{r.get('ForeignAddr')}:{r.get('ForeignPort')}" in live, "source": r["_at"]}
             for r in rows.get("netscan", []) if any(c.isdigit() for c in str(r.get("ForeignAddr") or "")) and _is_external(str(r["ForeignAddr"]))]
    bad = [f for f in mem["files"] if f["error"]]
    failed = {_name_of(Path(f["name"])) for f in bad if "counted once" not in f["error"]}
    missing = [p for p in USUAL if p not in rows]
    quiet = []
    said = {"malfind": "no executable memory that looked out of place", "ldrmodules": "no mapped program file missing from the module lists",
            "psxview": "no running process that Windows' own list lacks", "drivermodule": "no driver outside the loaded modules", "callbacks": "no kernel callback outside the loaded modules", "ssdt": "no system call answered outside Windows' kernel"}
    kind = {"malfind": "injected code", "ldrmodules": "module missing from the lists", "psxview": "hidden process", "drivermodule": "driver without a module"}
    for p, words in said.items():
        if p in rows and not any(i.get("plugin") == p or i["kind"] == kind.get(p) for i in items) and not (unclear and p == "ldrmodules") and not (unsure and p == "psxview"):
            quiet.append(f"{p} ran and lists {words}" + (", but another of its files could not be used" if p in failed | ({""} & failed) else "") + ".")
    if not rows:
        quiet = ["None of the files could be used, so nothing is said about memory. That is not a clean result."]
    note = " ".join(([f"Not given, or not usable: {', '.join(missing)}. Nothing is said about what they would show."] if missing else [])
                    + [f"{f['name']} {f['error']}." if f["error"].startswith("could") else f"{f['name']}: {f['error']}." for f in bad]
                    + ([f"{unclear} ldrmodules row(s) have flags that could not be read and were not judged."] if unclear else [])
                    + ([f"{unsure} psxview row(s) have flags that could not be read and were not judged."] if unsure else []))
    return {"count": len(items), "items": items, "connections": conns, "ended": ended, "files": mem["files"], "present": True, "quiet": " ".join(quiet),
            "same_host": same_host(ev), "note": note, "limits": LIMITS}


def injection_ev(ev) -> list[str]:
    """Evidence lines for T1055: findings only."""
    if not (getattr(ev, "memory", None) or {}).get("files"):
        return []
    return [f"memory image, {i['statement']} {x}" for i in memory_analysis(ev)["items"] if i["level"] == "finding" for x in i["evidence"][:2]]
