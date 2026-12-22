"""Program execution and traffic on servers: Amcache, SRUM and Shimcache (v2.9).

Windows Server ships with Prefetch off, so on the machines that matter most the usual proof
that a program ran does not exist. This module reads what is there instead, from the files
the collector copied whole into the package's raw/ folder, and says what each one proves:

  Amcache     Windows inventoried the file: it was present. Not proof that it ran.
  Shimcache   the compatibility cache checked the file: it was present. Not proof that it ran.
  SRUM        Windows measured the running program about once an hour: it ran, in the hour
              before the record. A program that ran and ended between measurements can be missing.
  Prefetch    the program ran. Off by default on Windows Server, where an empty result means
              "off", never "no execution".

SRUM's bytes sent are everything a program sent, to any address, internal ones included. They
are not proof of what was taken, or that anything was.

Each source's own state (read, off, absent, denied, locked, failed, skipped, not collected)
comes from the collector's record in coverage.json, and every quiet result carries it.
"""

from __future__ import annotations

import re
import struct
from pathlib import Path

from . import coverage as _cov
from . import timeutil
from .ese import Database, EseError, ole_time
from .regf import Hive, HiveError, filetime

SRUM_NETWORK = "{973F5D5C-1D90-4944-BE8E-24B94231A174}"      # Windows Network Data Usage Monitor
SRUM_RESOURCE = "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}"     # Application Resource Usage
_AMCACHE_HASH_LIMIT = 31_457_280     # Amcache hashes only the first 30 MiB of a file

PROVES = {
    "amcache": "present: Windows inventoried the file; not proof that it ran",
    "shimcache": "present: the compatibility cache recorded the file; not proof that it ran",
    "srum": "ran: Windows measured the running program in the hour before the record",
    "prefetch": "ran: Windows wrote a prefetch file when the program started",
    "event 4688": "ran: the process creation was logged",
    "sysmon 1": "ran: Sysmon logged the process creation",
    "file scan": "present: the file was on disk at collection; not proof that it ran",
    "running": "ran: the process was running at collection",
}
SRUM_LIMITS = ("SRUM counts everything a program sent or received on any network, internal addresses "
               "included. It names no destination and is not proof of what was taken.")
_WELL_KNOWN = {"S-1-5-18": "SYSTEM", "S-1-5-19": "LOCAL SERVICE", "S-1-5-20": "NETWORK SERVICE"}


def _base(p: str) -> str:
    return re.split(r"[\\/]", (p or "").strip().strip('"'))[-1]


def _date(s: str) -> str:
    """Amcache writes some dates as MM/DD/YYYY hh:mm:ss (UTC)."""
    m = re.match(r"^(\d\d)/(\d\d)/(\d{4})(?: (\d\d):(\d\d):(\d\d))?$", str(s or ""))
    if not m:
        return ""
    mo, d, y, h, mi, sec = m.groups()
    return f"{y}-{mo}-{d}T{h}:{mi}:{sec}Z" if h else f"{y}-{mo}-{d}"


def _sha1(file_id) -> str:
    s = str(file_id or "").strip().lower()
    return s[4:] if re.fullmatch(r"0000[0-9a-f]{40}", s) else ""


# --------------------------------------------------------------------------
# Amcache.hve
# --------------------------------------------------------------------------
def parse_amcache(data: bytes, logs: list[bytes] | None = None) -> tuple[list[dict], dict]:
    """(rows, about) from an Amcache.hve: files and drivers, each with the key it came from."""
    hive = Hive(data, logs)
    root = hive.key("Root")
    if root is None:
        raise HiveError("no Root key: not an Amcache hive")
    rows: list[dict] = []

    def add(kind: str, path: str, key: str, recorded: str, **more) -> None:
        row = {"kind": kind, "name": _base(path), "path": path, "sha1": "", "size": "", "publisher": "",
               "product": "", "version": "", "link_date": "", "recorded": recorded, "signed": "",
               "service": "", "key": key}
        row.update({k: v for k, v in more.items() if v not in (None, b"")})
        rows.append(row)

    def n(v):                                     # a size is a number or it is not stated
        return v if isinstance(v, int) else (int(v) if isinstance(v, str) and v.isdigit() else "")

    def s(v) -> str:
        return v if isinstance(v, str) else ("" if v is None or isinstance(v, (bytes, list)) else str(v))

    for top in root.subkeys():
        if top.name == "InventoryApplicationFile":              # Windows 10, Server 2016 and later
            for k in top.subkeys():
                v = k.values()
                path = s(v.get("LowerCaseLongPath")) or s(v.get("Name"))
                if path:
                    add("file", path, f"Root\\InventoryApplicationFile\\{k.name}", k.last_write,
                        sha1=_sha1(v.get("FileId")), size=n(v.get("Size")), publisher=s(v.get("Publisher")),
                        product=s(v.get("ProductName")), version=s(v.get("Version")),
                        link_date=_date(s(v.get("LinkDate"))))
        elif top.name == "InventoryDriverBinary":
            for k in top.subkeys():
                v = k.values()
                signed = {"1": "yes", "0": "no"}.get(s(v.get("DriverSigned")), "")
                add("driver", k.name.replace("/", "\\"), f"Root\\InventoryDriverBinary\\{k.name}", k.last_write,
                    sha1=_sha1(v.get("DriverId")), size=n(v.get("ImageSize")),
                    publisher=s(v.get("DriverCompany")), product=s(v.get("Product")),
                    version=s(v.get("DriverVersion")), signed=signed, service=s(v.get("Service")))
        elif top.name == "File":                                # Windows 8.1, Server 2012 and 2012 R2
            for vol in top.subkeys():
                for k in vol.subkeys():
                    v = k.values()
                    path = s(v.get("15"))
                    if path:
                        add("file", path, f"Root\\File\\{vol.name}\\{k.name}", k.last_write,
                            sha1=_sha1(v.get("101")), size=n(v.get("6")), publisher=s(v.get("1")),
                            product=s(v.get("0")), version=s(v.get("5")))
    rows.sort(key=lambda r: r["recorded"], reverse=True)
    return rows, {"hive": hive.log_state, "damaged_cells": hive.skipped,
                  "newest_missing": hive.dirty and not hive.applied,
                  "files": sum(r["kind"] == "file" for r in rows),
                  "drivers": sum(r["kind"] == "driver" for r in rows)}


# --------------------------------------------------------------------------
# Shimcache (the AppCompatCache registry value)
# --------------------------------------------------------------------------
def parse_shimcache(data: bytes) -> tuple[list[dict], dict]:
    """(rows, about) from the AppCompatCache value. Newest entry first, as Windows keeps it.
    Handles Windows 8.1 / Server 2012 R2 and Windows 10 / Server 2016 and later."""
    if len(data) < 8:
        raise ValueError("the value is too short")
    head = struct.unpack_from("<I", data, 0)[0]
    if head in (0x30, 0x34) and data[head:head + 4] == b"10ts":
        old, pos = False, head
    elif len(data) > 0x84 and data[0x80:0x84] == b"10ts":
        old, pos = True, 0x80
    else:
        raise ValueError("this Windows version's shimcache format is not supported (Server 2012 and older)")
    rows, damaged = [], False
    while pos + 14 <= len(data) and data[pos:pos + 4] == b"10ts":
        size, plen = struct.unpack_from("<IH", data, pos + 8)
        body, end = pos + 14, pos + 12 + size
        if end > len(data):
            damaged = True
            break
        at = body + plen
        if old and at + 2 <= end:         # package name, then insert flags and shim flags
            at += 2 + struct.unpack_from("<H", data, at)[0] + 8
        if at + 8 > end:                  # the path and its date must fit inside their own entry
            damaged = True
            break
        path = data[body:body + plen].decode("utf-16-le", "replace")
        mod = filetime(struct.unpack_from("<Q", data, at)[0])
        if path:
            packaged = "\t" in path       # a store app is listed by its package fields, not a path
            rows.append({"position": len(rows) + 1, "name": path.split("\t")[-1] if packaged else _base(path),
                         "path": path.replace("\t", " ").strip(), "last_modified": mod,
                         "executed": None, "sha1": ""})
        pos = end
    if data[pos:].strip(b"\0"):            # something other than padding follows: entries were lost
        damaged = True
    return rows, {"format": "Windows 8.1 / Server 2012 R2" if old else "Windows 10 / Server 2016 or later",
                  "damaged": damaged}


# --------------------------------------------------------------------------
# SRUDB.dat
# --------------------------------------------------------------------------
def sid_text(b: bytes) -> str:
    """A binary SID as S-1-…; '' when it is not one."""
    if not b or len(b) < 8 or len(b) < 8 + 4 * b[1]:
        return ""
    return "-".join(["S", str(b[0]), str(int.from_bytes(b[2:8], "big"))]
                    + [str(x) for x in struct.unpack_from(f"<{b[1]}I", b, 8)])


def _account(sid: str, names: dict[str, str]) -> str:
    if sid in _WELL_KNOWN:
        return _WELL_KNOWN[sid]
    return names.get(sid, "") or sid


def _program(raw: str) -> tuple[str, str]:
    """(file name, path as recorded) from a SRUM application string."""
    if raw.startswith("!!"):                                   # !!name.exe!build time!…!service
        parts = raw[2:].split("!")
        return parts[0], raw
    m = re.match(r"^(.*?\.\w{2,4})\s+\[(.+)\]$", raw)           # …\svchost.exe [service]
    return (_base(m.group(1)) if m else _base(raw)), raw


def parse_srum(path: str | Path, names: dict[str, str] | None = None) -> tuple[list[dict], dict]:
    """(rows, about) from SRUDB.dat. One 'network' row per program, account and record time
    (interfaces added up) and one 'resource' row per program and account over the period."""
    names = names or {}
    with Database(path) as db:
        if "SruDbIdMapTable" not in db.tables:
            raise EseError("no SruDbIdMapTable: not a SRUM database")
        ids: dict[int, str] = {}
        for r in db.rows("SruDbIdMapTable"):
            blob, kind, idx = r.get("IdBlob"), r.get("IdType"), r.get("IdIndex")
            if not blob or idx is None:
                continue
            ids[idx] = sid_text(blob) if kind == 3 else blob.decode("utf-16-le", "replace").rstrip("\0")

        def who(r: dict) -> tuple[str, str, str, str]:
            raw = ids.get(r.get("AppId"), "")
            name, prog = _program(raw) if raw else (f"(unresolved program id {r.get('AppId')})", "")
            sid = ids.get(r.get("UserId"), "")
            return name, prog, sid, _account(sid, names)

        errors: dict[str, str] = {}

        def table(which: str, guid: str, cols: set[str], need: set[str]):
            """The rows of one table, or none and the reason when its layout is not certain."""
            t = db.tables.get(guid)
            if t is None:
                return
            missing = need - {name for name, _typ in t.columns.values()}
            if missing:
                errors[which] = f"column(s) {', '.join(sorted(missing))} missing from its description"
                return
            try:
                t.layout()
            except EseError as exc:
                errors[which] = str(exc)
                return
            yield from db.rows(guid, cols)

        base = {"TimeStamp", "AppId", "UserId"}
        net: dict[tuple, dict] = {}
        for r in table("network", SRUM_NETWORK, base | {"BytesSent", "BytesRecvd"},
                       base | {"BytesSent", "BytesRecvd"}):
            ts = ole_time(r.get("TimeStamp"))
            if not ts:
                continue
            k = (ts, r.get("AppId"), r.get("UserId"))
            row = net.get(k)
            if row is None:
                name, prog, sid, acct = who(r)
                row = net[k] = {"kind": "network", "ts": ts, "program": name, "path": prog, "sid": sid,
                                "account": acct, "bytes_sent": 0, "bytes_received": 0}
            row["bytes_sent"] += r.get("BytesSent") or 0
            row["bytes_received"] += r.get("BytesRecvd") or 0

        use: dict[tuple, dict] = {}
        cols = base | {"ForegroundBytesRead", "ForegroundBytesWritten",
                       "BackgroundBytesRead", "BackgroundBytesWritten"}
        for r in table("resource", SRUM_RESOURCE, cols, base):
            ts = ole_time(r.get("TimeStamp"))
            if not ts:
                continue
            k = (r.get("AppId"), r.get("UserId"))
            row = use.get(k)
            if row is None:
                name, prog, sid, acct = who(r)
                row = use[k] = {"kind": "resource", "first": ts, "last": ts, "program": name, "path": prog,
                                "sid": sid, "account": acct, "records": 0, "disk_read": 0, "disk_written": 0}
            row["first"], row["last"] = min(row["first"], ts), max(row["last"], ts)
            row["records"] += 1
            row["disk_read"] += (r.get("ForegroundBytesRead") or 0) + (r.get("BackgroundBytesRead") or 0)
            row["disk_written"] += (r.get("ForegroundBytesWritten") or 0) + (r.get("BackgroundBytesWritten") or 0)

        times = [r["ts"] for r in net.values()]
        used = [t for r in use.values() for t in (r["first"], r["last"])]
        about = {
            "database_state": db.state, "damaged_pages": db.problems,
            "catalog_damaged": bool(db.catalog_problems), "table_errors": errors,
            "network_table": SRUM_NETWORK in db.tables, "resource_table": SRUM_RESOURCE in db.tables,
            "network_from": min(times, default=""), "network_to": max(times, default=""),
            "resource_from": min(used, default=""), "resource_to": max(used, default=""),
        }
        rows = sorted(net.values(), key=lambda r: (r["ts"], r["program"].lower(), r["sid"]))
        rows += sorted(use.values(), key=lambda r: (r["first"], r["program"].lower(), r["sid"]))
        return rows, about


# --------------------------------------------------------------------------
# loading from a package
# --------------------------------------------------------------------------
def load_raw(root: Path, manifest: dict, ev) -> None:
    """Parse the copied files of a verified package into the evidence. Only a copy the custody
    list covers is read. A file that cannot be parsed is reported, never dropped in silence."""
    listed = {f.get("name") for f in manifest.get("files", []) or [] if isinstance(f, dict)}
    good = {}
    ev.raw_files = [dict(r) for r in manifest.get("raw_files", []) or [] if isinstance(r, dict)]
    for r in ev.raw_files:
        name = str(r.get("name", ""))
        if r.get("sha256") and not r.get("error") and name in listed and (root / name).is_file():
            good[name] = r
    names = {str(p.get("sid", "")): _base(str(p.get("path", "")))
             for p in (manifest.get("host", {}) or {}).get("profiles", []) or []
             if isinstance(p, dict) and p.get("sid")}
    about: dict[str, dict] = {}

    def run(key: str, file: str, fn) -> list[dict]:
        if file not in good:
            return []
        try:
            rows, info = fn(root / file)
        except Exception as exc:  # noqa: BLE001 - one damaged file never stops the rest of a package
            about[key] = {"file": file, "parsed": False, "error": f"{type(exc).__name__}: {exc}"}
            return []
        about[key] = {"file": file, "parsed": True, "sha256": good[file].get("sha256", ""),
                      "copied": good[file].get("method", ""), "note": good[file].get("note", ""),
                      "count": len(rows), **info}
        return rows

    def amcache(p: Path):
        logs = [(root / n).read_bytes() for n in ("raw/Amcache.hve.LOG1", "raw/Amcache.hve.LOG2") if n in good]
        return parse_amcache(p.read_bytes(), logs)

    ev.amcache = run("amcache", "raw/Amcache.hve", amcache)
    ev.srum = run("srum", "raw/SRUDB.dat", lambda p: parse_srum(p, names))
    shim = run("shimcache", "raw/AppCompatCache.bin", lambda p: parse_shimcache(p.read_bytes()))
    if shim and not ev.shimcache:
        ev.shimcache = shim
    ev.parsed_files = about


# --------------------------------------------------------------------------
# tools
# --------------------------------------------------------------------------
def source_note(ev, key: str, label: str) -> str:
    """Why a source has nothing to show ('' when it was read and parsed)."""
    about = (ev.parsed_files or {}).get(key) or {}
    if about and not about.get("parsed"):
        return (f"{label} was collected but could not be parsed ({about.get('error', '')}): nothing here is "
                f"not a clean result. The file is in the package ({about.get('file', '')}) for another tool.")
    if about:
        return ""
    return _cov.source_note(ev, key, label)


def file_notes(ev, key: str, label: str) -> list[str]:
    """What is known to be missing from a file that was parsed: said beside any answer from it."""
    about = (ev.parsed_files or {}).get(key) or {}
    if not about.get("parsed"):
        return []
    out = []
    lost = about.get("damaged_cells") or about.get("damaged_pages") or 0
    if lost:
        out.append(f"{label}: {lost} part(s) of the file could not be read, so entries may be missing.")
    if about.get("damaged"):
        out.append(f"{label}: the value is damaged part way, so entries may be missing.")
    if about.get("newest_missing"):
        out.append(f"{label}: {about.get('hive')}.")
    if about.get("database_state") not in (None, "clean shutdown"):
        out.append(f"{label}: the database was in use ({about['database_state']}), so the newest records may be missing.")
    if "moved" in str(about.get("note") or ""):
        out.append(f"{label}: {about['note']}.")
    return out


def _match(text: str, *values) -> bool:
    t = (text or "").lower()
    return not t or any(t in str(v or "").lower() for v in values)


def amcache_entries(ev, contains: str | None = None) -> dict:
    """Amcache: programs and drivers Windows inventoried on this host, with SHA-1, publisher and when each was recorded. Shows presence, not proof that a program ran."""
    items = [r for r in ev.amcache if _match(contains, r["path"], r["sha1"], r["publisher"], r["product"])]
    from .tools import _is_suspicious_path
    unsigned = [r for r in items if r["kind"] == "driver" and r["signed"] == "no"]
    about = (ev.parsed_files or {}).get("amcache") or {}
    return {"count": len(items), "items": items, "proves": PROVES["amcache"],
            "suspicious": [r for r in items if _is_suspicious_path(r["path"])],
            "unsigned_drivers": unsigned, "state": _cov.source_state(ev, "amcache"), "about": about,
            "hash_note": ("Amcache's SHA-1 covers only the first 30 MiB of a file, so it differs from the "
                          "file's real SHA-1 above that size"),
            "note": " ".join(n for n in [source_note(ev, "amcache", "Amcache") if not ev.amcache else "",
                                         *file_notes(ev, "amcache", "Amcache")] if n)}


def large_file(row: dict) -> bool:
    """Whether an Amcache SHA-1 covers only part of the file."""
    try:
        return int(row.get("size") or 0) > _AMCACHE_HASH_LIMIT
    except (TypeError, ValueError):
        return False


def srum_usage(ev, program: str | None = None, start: str | None = None, end: str | None = None) -> dict:
    """SRUM: bytes sent and received per program and account, and which programs Windows measured running, with the period covered. A program's network total, never proof of what was taken."""
    lo, hi = timeutil.parse(start) if start else None, timeutil.parse(end) if end else None
    net: dict[tuple, dict] = {}
    for r in ev.srum:
        if r["kind"] != "network" or not _match(program, r["program"], r["path"]):
            continue
        t = timeutil.parse(r["ts"])
        if (lo and (t is None or t < lo)) or (hi and (t is None or t > hi)):
            continue
        g = net.setdefault((r["path"], r["sid"]), {"program": r["program"], "path": r["path"],
                                                   "account": r["account"], "sid": r["sid"], "bytes_sent": 0,
                                                   "bytes_received": 0, "records": 0, "first": r["ts"],
                                                   "last": r["ts"], "peak_sent": 0, "peak_at": ""})
        g["bytes_sent"] += r["bytes_sent"]
        g["bytes_received"] += r["bytes_received"]
        g["records"] += 1
        g["last"] = r["ts"]
        if r["bytes_sent"] > g["peak_sent"]:
            g["peak_sent"], g["peak_at"] = r["bytes_sent"], r["ts"]
    about = (ev.parsed_files or {}).get("srum") or {}
    ran = [r for r in ev.srum if r["kind"] == "resource" and _match(program, r["program"], r["path"])]
    items = sorted(net.values(), key=lambda g: (-g["bytes_sent"], g["program"].lower()))
    # taken from the rows, so the period follows a case's clock correction
    times = [r["ts"] for r in ev.srum if r["kind"] == "network"]
    used = [r[k] for r in ev.srum if r["kind"] == "resource" for k in ("first", "last")]
    covers = {"network_from": timeutil.earliest(times), "network_to": max(times, key=timeutil.key, default=""),
              "resource_from": timeutil.earliest(used), "resource_to": max(used, key=timeutil.key, default="")}
    notes = []
    if not about.get("parsed"):
        notes.append(source_note(ev, "srum", "SRUM"))
    else:
        bad = about.get("table_errors") or {}
        if "network" in bad:
            notes.append(f"SRUM's network table is damaged ({bad['network']}): no byte count was taken from it. "
                         "That is not zero traffic.")
        elif not about.get("network_table") and about.get("catalog_damaged"):
            notes.append("SRUM's list of tables is damaged and names no network table, so whether this host "
                         "recorded bytes per program is not known. That is not zero traffic.")
        elif not about.get("network_table"):
            notes.append("SRUM on this host keeps no network table, so bytes per program were never "
                         "recorded here. That is not zero traffic.")
        elif not about.get("network_from"):
            notes.append("SRUM's network table exists on this host and holds no rows.")
        if "resource" in bad:
            notes.append(f"SRUM's resource table is damaged ({bad['resource']}) and was not used.")
        notes += file_notes(ev, "srum", "SRUM")
    return {"count": len(items), "items": items, "ran": ran, "ran_count": len(ran),
            "state": _cov.source_state(ev, "srum"),
            "covers": covers,
            "total_sent": sum(g["bytes_sent"] for g in items), "proves": PROVES["srum"],
            "limits": SRUM_LIMITS, "about": about, "note": " ".join(n for n in notes if n)}


_DEVICE = re.compile(r"^\\device\\harddiskvolume\d+(?=\\)", re.I)


def _place(path: str) -> tuple[str, str]:
    """(volume, rest) of a path in lower case: 'c:' and the path below it, 'device' for a path
    that names its volume by number, or two empty strings when it is only a file name."""
    p = (path or "").strip().strip('"').lower().replace("/", "\\")
    p = re.sub(r"^\\(?:\?\?|\\\?)\\", "", p)
    m = _DEVICE.match(p)
    if m:
        return "device", p[m.end():]
    if re.match(r"^[a-z]:\\", p):
        return p[:2], p[2:]
    return "", ""


def execution_evidence(ev, program: str | None = None) -> dict:
    """Which programs ran and which were only present, from every source on the host, with what each source proves and which sources could not answer (Prefetch off, a file denied or locked)."""
    # One entry per file path. Two files with one name are two programs: a copy of svchost.exe
    # in a user folder did not run because the real one did. A source that records only the
    # name (4688 here, Prefetch, some SRUM rows) gets its own entry that says so.
    found: dict[tuple, dict] = {}

    def add(name: str, path: str, source: str, ts: str, detail: str) -> None:
        if not name or not _match(program, name, path):
            return
        vol, rest = _place(path)
        key = (vol, rest) if rest else ("name", name.lower())
        g = found.setdefault(key, {"program": name, "path": path if rest else "", "evidence": []})
        g["evidence"].append({"source": source, "ts": ts, "proves": PROVES[source], "detail": detail})

    for r in ev.prefetch:
        add(r.get("name", ""), r.get("path", ""), "prefetch", r.get("last_run") or r.get("first_run") or "",
            r.get("prefetch_file", "") or f"run count {r.get('run_count') or 'unknown'}")
    measured = set()
    for r in ev.srum:
        if r["kind"] == "resource":
            measured.add(r["path"])
            add(r["program"], r["path"], "srum", r["first"],
                f"{r['records']} record(s) {r['first']} to {r['last']}, account {r['account'] or 'unknown'}")
    for r in ev.srum:
        if r["kind"] == "network" and r["path"] not in measured and (r["bytes_sent"] or r["bytes_received"]):
            measured.add(r["path"])
            add(r["program"], r["path"], "srum", r["ts"], f"network use recorded, account {r['account'] or 'unknown'}")
    for e in ev.events:
        if e.get("event_id") == 4688 and e.get("process"):
            add(e["process"], "", "event 4688", e.get("ts", ""),
                (e.get("cmdline") or "") + (f" [{e['source']}]" if e.get("source") else ""))
    for s in ev.sysmon:
        if s.get("event_id") == 1 and s.get("image"):
            add(_base(s["image"]), s["image"], "sysmon 1", s.get("ts", ""), s.get("command_line", ""))
    for p in ev.processes:
        add(p.get("name") or "", p.get("path") or "", "running", p.get("created") or "", p.get("cmdline") or "")
    for r in ev.amcache:
        add(r["name"], r["path"], "amcache", r["recorded"],
            f"recorded {r['recorded'] or 'at an unknown time'}" + (f", SHA-1 {r['sha1']}" if r["sha1"] else ""))
    for r in ev.shimcache:
        add(r.get("name", ""), r.get("path", ""), "shimcache", r.get("last_modified", ""),
            f"position {r.get('position', '')}, file last modified {r.get('last_modified') or 'unknown'}")

    for r in (ev.file_scan or {}).get("named") or []:
        if str(r.get("name", "")).lower().endswith((".exe", ".com")):
            add(r.get("name", ""), r.get("path", ""), "file scan", r.get("created", ""), f"{r.get('size', '?')} bytes on disk")

    # SRUM names a volume by number. It is the same file as a drive-letter path only when
    # exactly one drive holds that path in this evidence; otherwise it stays its own entry.
    drives: dict[str, list[tuple]] = {}
    for vol, rest in found:
        if vol not in ("name", "device"):
            drives.setdefault(rest, []).append((vol, rest))
    for key in [k for k in found if k[0] == "device"]:
        same = drives.get(key[1], [])
        if len(same) == 1:
            found[same[0]]["evidence"] += found.pop(key)["evidence"]

    items = []
    for key, g in found.items():
        g["ran"] = any(PROVES[e["source"]].startswith("ran") for e in g["evidence"])
        g["path_known"] = key[0] != "name"
        g["sources"] = sorted({e["source"] for e in g["evidence"]})
        order = sorted(g["evidence"], key=lambda e: (not PROVES[e["source"]].startswith("ran"), timeutil.key(e["ts"])))
        g["evidence_count"] = len(order)
        g["evidence"] = order[:12]
        if not g["ran"]:
            g["statement"] = "present on the host; no collected source shows that it ran"
        elif g["path_known"]:
            g["statement"] = "ran"
        else:
            g["statement"] = "a program with this name ran; the source does not record which file"
        items.append(g)
    items.sort(key=lambda g: (not g["ran"], not g["path_known"], g["program"].lower(), g["path"].lower()))
    blind = [n for n in (_cov.source_note(ev, "prefetch", "Prefetch") if not ev.prefetch else "",
                         source_note(ev, "srum", "SRUM") if not ev.srum else "",
                         source_note(ev, "amcache", "Amcache") if not ev.amcache else "",
                         source_note(ev, "shimcache", "Shimcache") if not ev.shimcache else "") if n]
    for k, label in (("srum", "SRUM"), ("amcache", "Amcache"), ("shimcache", "Shimcache")):
        blind += file_notes(ev, k, label)
    ran = [g for g in items if g["ran"]]
    return {"count": len(items), "ran_count": len(ran), "present_only_count": len(items) - len(ran),
            "items": items, "blind_spots": blind, "proves": PROVES}
