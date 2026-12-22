"""Memory analysis the operator already ran: the JSON output of Volatility 3 plugins, read offline.

AFA takes no memory image and runs no memory tool here. It reads what `vol -r json` (or `-r jsonl`)
wrote for windows.malfind, windows.ldrmodules and windows.netscan (also under their newer names,
windows.malware.*), hashes each file before using it, and cites the file and the row.

Volatility's output does not name the machine it came from. That is the operator's statement, so AFA
compares process numbers and names with the package and says how many agree.

Executable private memory is normal in programs that compile code as they run (.NET, Java, browsers,
script engines), so a malfind region is a LEAD. It is a finding only when the region starts like a
program file AND something else in the same process, from another plugin or Sysmon, points the same way.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .findings import item

# a plugin is known by its own columns, never by the file's name
PLUGINS = {"malfind": {"PID", "Start VPN", "Protection"}, "ldrmodules": {"Pid", "InLoad", "InInit", "InMem"},
           "netscan": {"Proto", "ForeignAddr", "Owner"}}
JIT = "Programs that compile code while they run (.NET, Java, browsers, script engines) have such memory in ordinary use."
LIMITS = [
    "A memory image is one moment. What had ended, or was paged out to disk, may be missing.",
    "malfind only lists executable memory that looks out of place. Injected code in memory with ordinary protection is not in it.",
    "ldrmodules compares lists a process keeps about itself with what Windows has mapped. Some files are mapped without being loaded as modules.",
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


def load(paths: list) -> dict:
    """{"files": [...], "rows": {plugin: [...]}}; every row keeps the file and the row number."""
    out = {"files": [], "rows": {}}
    files = []
    for p in map(Path, paths):
        if not p.exists():
            raise FileNotFoundError(f"no such file or folder: {p}")
        files += sorted(f for f in p.iterdir() if f.suffix.lower() in (".json", ".jsonl")) if p.is_dir() else [p]
    for f in files:
        raw = f.read_bytes()
        entry = {"name": f.name, "path": str(f), "sha256": hashlib.sha256(raw).hexdigest().upper(), "plugin": "", "rows": 0, "error": ""}
        out["files"].append(entry)
        try:
            rows = _parse(_decode(raw))
        except (ValueError, UnicodeError) as exc:
            entry["error"] = f"could not be read: {exc}"
            continue
        plugins = {next((p for p, need in PLUGINS.items() if need <= set(r)), "") for r in rows}
        if len(plugins) > 1 or plugins == {""}:
            entry["error"] = "not the output of malfind, ldrmodules or netscan"
            continue
        # an empty list has no columns: only then does the file's name say which plugin it was
        plugin = plugins.pop() if plugins else _name_of(f)
        if not plugin:
            entry["error"] = "an empty list, and its name does not say which plugin wrote it"
            continue
        entry.update(plugin=plugin, rows=len(rows))
        out["rows"].setdefault(plugin, []).extend({**r, "_at": f"{f.name} row {i}"} for i, r in enumerate(rows, 1))
    return out


def _int(v):
    try:
        return int(v, 0) if isinstance(v, str) else None if v is None or isinstance(v, bool) else int(v)
    except (TypeError, ValueError):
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
    seen = {(_int(r.get("PID", r.get("Pid"))), str(r.get("Process") or r.get("Owner") or "").lower()[:14])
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
        return {"count": 0, "items": [], "connections": [], "files": [], "present": False, "limits": LIMITS, "same_host": {},
                "note": "No memory analysis was given (afa memory --package <package> --vol <files>), so nothing is said about memory. That is not a clean result."}
    rows = mem["rows"]
    hidden: dict = {}
    for r in rows.get("ldrmodules", []):
        if r.get("InLoad") is False and r.get("InInit") is False and r.get("InMem") is False:
            hidden.setdefault(_int(r.get("Pid")), []).append(r)
    remote: dict = {}
    for s in ev.sysmon:
        if s.get("event_id") == 8 and _int(s.get("target_pid")) is not None:
            remote.setdefault((_int(s["target_pid"]), str(s.get("target_image") or "").split("\\")[-1].lower()[:14]), []).append(s)
    items, backed = [], set()
    by_pid: dict = {}
    for r in rows.get("malfind", []):
        by_pid.setdefault((_int(r.get("PID")), str(r.get("Process") or "?")), []).append(r)
    for (pid, name), regions in sorted(by_pid.items(), key=lambda x: (x[0][0] or 0, x[0][1])):
        image = [r for r in regions if _starts_like_a_program(r)]
        bases = {_int(r.get("Start VPN")) for r in image}
        support = [f"[{r['_at']}] a mapped program file at {_hex(r.get('Base'))} is in none of the process's own module lists"
                   for r in hidden.get(pid, []) if _int(r.get("Base")) not in bases]
        support += [f"{s.get('ts', '')} {ev.host} Sysmon 8: {s.get('detail', '')}" for s in remote.get((pid, name.lower()[:14]), [])]
        finding = bool(image and support)
        if finding:
            backed.add(pid)
        chosen = image or regions
        what = ("holds a program file in private executable memory" if image else
                f"has {len(regions)} region(s) of executable memory that no file on disk explains")
        items.append(item(
            "injected code", "T1055", "finding" if finding else "lead", "", f"Process {name} ({pid}) {what}.",
            [f"[{r['_at']}] {_hex(r.get('Start VPN'))} to {_hex(r.get('End VPN'))}, {r.get('Protection')}"
             + (", starts with MZ" if _starts_like_a_program(r) else "") for r in chosen[:10]],
            JIT if not finding else "It does not show who put it there.",
            [] if finding else ["what the memory holds (dump the region from the image and examine it)",
                                "whether this program compiles code as it runs", "a Sysmon 8 or 10 record naming this process as the target"],
            support, pid=pid, process=name))
    for pid, mods in sorted(hidden.items(), key=lambda x: x[0] or 0):
        if pid in backed:
            continue
        items.append(item("module missing from the lists", "", "lead", "",
                          f"Process {mods[0].get('Process')} ({pid}) has {len(mods)} mapped program file(s) that none of its module lists names.",
                          [f"[{r['_at']}] {_hex(r.get('Base'))} {r.get('MappedPath') or 'no path'}" for r in mods[:10]],
                          "Files mapped only to be read, and modules being unloaded, look the same.",
                          ["the file on disk, its hash and signature"], pid=pid, process=str(mods[0].get("Process") or "")))
    items.sort(key=lambda i: (i["level"] != "finding", not i["kind"].startswith("injected"), i["pid"] or 0))
    live = {str(n.get("remote") or "") for n in ev.network}
    conns = [{"ts": str(r.get("Created") or ""), "process": str(r.get("Owner") or "not recorded"), "pid": _int(r.get("PID")),
              "remote": f"{r.get('ForeignAddr')}:{r.get('ForeignPort')}", "state": str(r.get("State") or "not recorded"),
              "in_package": f"{r.get('ForeignAddr')}:{r.get('ForeignPort')}" in live, "source": r["_at"]}
             for r in rows.get("netscan", []) if any(c.isdigit() for c in str(r.get("ForeignAddr") or "")) and _is_external(str(r["ForeignAddr"]))]
    missing = [p for p in PLUGINS if p not in rows]
    bad = [f for f in mem["files"] if f["error"]]
    note = " ".join(([f"Not given: {', '.join(missing)}. Nothing is said about what they would show."] if missing else [])
                    + [f"{f['name']} {f['error']}." if f["error"].startswith("could") else f"{f['name']}: {f['error']}." for f in bad])
    return {"count": len(items), "items": items, "connections": conns, "files": mem["files"], "present": True,
            "same_host": same_host(ev), "note": note, "limits": LIMITS}


def injection_ev(ev) -> list[str]:
    """Evidence lines for T1055: findings only."""
    if not (getattr(ev, "memory", None) or {}).get("files"):
        return []
    return [f"memory image, {i['statement']} {x}" for i in memory_analysis(ev)["items"] if i["level"] == "finding" for x in i["evidence"][:2]]
