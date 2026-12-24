"""What the file system itself recorded: the change journal ($UsnJrnl), and $MFT where it was given.

AFA's own collector (2.14+) saves the journal's records and the names of the drive's folders as Windows
gives them (raw/UsnJrnl_C.bin and raw/Folders_C.bin, USN_RECORD_V2), and from_package() reads them.

A Velociraptor collection is an optional extra source. The operator runs its offline collector; AFA reads
what it wrote and neither bundles nor downloads it. From a collection (the .zip, or its folder) these are read:

  results of Windows.Forensics.Usn   Timestamp, OSPath, Filename, Reason, MFTId, Sequence, ParentMFTId, Usn ...
  results of Windows.NTFS.MFT        EntryNumber, InUse, OSPath, Created0x10, Created0x30 ...
  a raw $UsnJrnl:$J                  USN_RECORD_V2 and V3 (Microsoft, winioctl.h); names only, no folders

A result file is known by its columns, never by its name. Column names are those in Velociraptor's
artifact reference: docs.velociraptor.app/artifact_references/pages/windows.forensics.usn and .../windows.ntfs.mft.

The journal gives each change its own time, written by Windows when it happened. That settles what file
times cannot: when files were renamed. It is short (about 30 to 40 MB, often days on a busy server), so
every answer says how far back it reaches, and nothing found before that is not a clean result.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import struct
import zipfile
import zlib
from bisect import bisect_right
from collections import Counter, deque
from functools import lru_cache
from pathlib import Path
from urllib.parse import unquote

from . import coverage, timeutil
from .joined import each

REASONS = {0x1: "DATA_OVERWRITE", 0x2: "DATA_EXTEND", 0x4: "DATA_TRUNCATION", 0x10: "NAMED_DATA_OVERWRITE", 0x20: "NAMED_DATA_EXTEND",
           0x40: "NAMED_DATA_TRUNCATION", 0x100: "FILE_CREATE", 0x200: "FILE_DELETE", 0x400: "EA_CHANGE", 0x800: "SECURITY_CHANGE", 0x1000: "RENAME_OLD_NAME",
           0x2000: "RENAME_NEW_NAME", 0x4000: "INDEXABLE_CHANGE", 0x8000: "BASIC_INFO_CHANGE", 0x10000: "HARD_LINK_CHANGE", 0x20000: "COMPRESSION_CHANGE",
           0x40000: "ENCRYPTION_CHANGE", 0x80000: "OBJECT_ID_CHANGE", 0x100000: "REPARSE_POINT_CHANGE", 0x200000: "STREAM_CHANGE", 0x400000: "TRANSACTED_CHANGE",
           0x800000: "INTEGRITY_CHANGE", 0x80000000: "CLOSE"}
USN_COLUMNS, MFT_COLUMNS = {"Usn", "Reason", "Timestamp"}, {"EntryNumber", "InUse", "Created0x10"}
PROGRAMS = (".exe", ".dll", ".sys", ".scr", ".com", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".js", ".jse", ".wsf", ".hta", ".msi", ".lnk")
ARCHIVES = (".zip", ".7z", ".rar", ".tar", ".gz", ".cab", ".iso")
# the same three rules as the collector's file scan (a test compares them): a ransom note is a small text
# file, only a document can gain an extension that matters, and ordinary software adds these ones itself
NOTES = (".txt", ".hta", ".html", ".htm", ".rtf", ".url")
DOCUMENTS = ("docx?|xlsx?|pptx?|pdf|rtf|csv|jpe?g|png|tiff?|psd|dwg|dxf|pst|ost|msg|eml|mdb|accdb|mdf|ldf|ndf|sql|sqlite|db|bak|vhdx?|vmdk|vbk|vib|qbw|"
             "zip|rar|7z|txt")
ORDINARY_SECOND = frozenset(
    "lnk bak old orig tmp temp part partial crdownload download gz bz2 xz zst zip 7z rar tar sig asc p7s p7m md5 sha1 sha256 sha512 json xml yml yaml config cfg "
    "ini log txt md html htm url website map js ts cs py ps1 php resx resources template tmpl in dist sample example default j2 mui manifest meta metadata lock swp "
    "exe dll msi cab cat pdf png jpg jpeg gif svg csv sql docx doc xlsx xls pptx webp avif heic import thumb thumbnail preview cache cached copy idx index dat bin "
    "desc info snap snapshot received verified approved expected actual baseline nupkg props targets".split())
_DOCUMENT = re.compile(rf"\.(?:{DOCUMENTS})$", re.I)
_APPENDED = re.compile(rf"^(.+\.(?:{DOCUMENTS}))\.((?:.*\.)?([^.\s\\]{{2,40}}))$", re.I)
ANY = "*"                           # documents renamed to names that show no common extension
MAX_LINE = 4 << 20                  # bytes: a longer row is not a row
MAX_LIST = 256 << 20                # bytes: a result written as one JSON list is read at once
_DUMP_NAME = re.compile(r"\.[mh]?dmp$|lsass(?!\.exe(?:\.mui)?$|srv)[^\\]{0,80}\.\w{1,8}$", re.I)       # a name that says memory dump, or a file named after LSASS
KEEP = 2000                         # rows kept per list; the rest are counted
MAX_FOLDERS, MAX_NAMES = 5000, 50000
LIMITS = [
    "The journal keeps only its newest records, so what came before its first one is unknown.",
    "It records that a name changed or a file was deleted, never by which program or account.",
    "A raw $UsnJrnl:$J has no folders in it, only names.",
    "Only the files listed here are searched for indicators. The names of ordinary files are counted and not kept.",
]
OWN_LIMITS = LIMITS[:2] + [
    "A folder has the name it had when the change happened, as far as the journal reaches, and otherwise the one it had at collection.",
    "The records that deleted files leave in $MFT are not read, only what the journal says of them.",
    LIMITS[3]]
# control characters, and the marks that turn text round on screen
_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_STAGING = re.compile(r"(?i)^[a-z]:\\windows\\temp\\afa-[0-9a-f]{12}\\")
_EARLIEST, _LATEST = 125_911_584_000_000_000, 157_469_184_000_000_000        # 2000 and 2100 as FILETIMEs: a time outside is damage
_ISO = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d")


def _text(v) -> str:
    """A name as text that can be shown and written anywhere: a name on disk may hold anything."""
    if v is None:
        return ""
    if not isinstance(v, str):
        raise TypeError("not a text")
    if v.isprintable():                 # none of the characters below, nor half a surrogate pair
        return v
    v = v.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")
    return _CONTROL.sub(lambda m: f"\\x{ord(m.group()):02x}", v)


def _suffix(name: str) -> str:
    stem, dot, ext = name.rpartition(".")
    return f".{ext.lower()}" if dot and stem else ""


def _reasons(v) -> set[str]:
    """The reasons of a record, from a list, a joined text or the number itself."""
    if isinstance(v, bool) or v is None:
        return set()
    if isinstance(v, str) and v.strip().isdigit():
        v = int(v)
    if isinstance(v, int):
        return _reason_names(v)
    words = v if isinstance(v, list) else re.split(r"[\s,|;]+", str(v))
    return {str(w).upper().removeprefix("USN_REASON_") for w in words if w}


@lru_cache(maxsize=4096)
def _reason_names(v: int) -> frozenset[str]:
    return frozenset(n for bit, n in REASONS.items() if v & bit)


def _utc(ts: str) -> str:
    """The same instant written with a Z, so that minutes and days can be cut from it."""
    if ts.endswith("Z") or not ts:
        return ts
    d = timeutil.parse(ts)
    from datetime import timezone
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z" if d else ""


def _span(row: dict, first: str, last: str, ts: str) -> None:
    """Widen a row's first and last time, compared as instants. Records come nearly in order, so the
    cheap comparison of the whole seconds settles almost all of them. Two times written alike, in UTC with
    as many digits, are in the order of their text."""
    if len(ts) == len(row[first]) == len(row[last]) and ts[-1:] == row[first][-1:] == row[last][-1:] == "Z":
        row[first], row[last] = min(row[first], ts), max(row[last], ts)
        return
    if ts[:19] < row[first][:19] or (ts[:19] == row[first][:19] and timeutil.key(ts) < timeutil.key(row[first])):
        row[first] = ts
    if ts[:19] > row[last][:19] or (ts[:19] == row[last][:19] and timeutil.key(ts) > timeutil.key(row[last])):
        row[last] = ts


def _parent(path: str) -> str:
    return path.replace("/", "\\").rpartition("\\")[0]


class _Journal:
    """Adds up one collection's change records without keeping them."""

    def __init__(self) -> None:
        self.records = self.deleted = self.renamed = self.skipped = self.repeated = self.shadow = 0
        self.drives: dict[str, dict] = {}
        self.pending: dict[tuple, tuple] = {}
        self.ext: dict[str, dict] = {}
        self.made: dict[str, dict] = {}
        self.lists: dict[str, dict[str, list]] = {"deletions": {}, "renames": {}, "creations": {}, "dumps": {}}
        self.newest: dict[tuple, deque] = {}
        self.over = Counter()
        self.staging = 0
        self.seen: set = set()
        self.capped: set[str] = set()
        self.ranges: dict[str, list] = {}           # per drive, the record numbers that earlier files held
        self.here: dict[str, list] = {}

    def next_file(self) -> None:
        for d, span in self.here.items():
            self.ranges.setdefault(d, []).append(tuple(span))
        self.here = {}

    def keep(self, drive: str, which: str, row: dict) -> None:
        """For each drive, half of the room for the oldest rows and half for the newest ones."""
        oldest = self.lists[which].setdefault(drive, [])
        if len(oldest) < KEEP // 2:
            oldest.append(row)
            return
        newest = self.newest.setdefault((which, drive), deque(maxlen=KEEP - KEEP // 2))
        self.over[which] += len(newest) == newest.maxlen
        newest.append(row)

    def add(self, r: dict, at: str) -> None:
        from .tools import _odd_place
        ts, name = _utc(_text(r.get("Timestamp"))), _text(r.get("Filename"))
        path = _text(r.get("OSPath") or r.get("FullPath") or name).removeprefix("\\\\.\\")
        name = name or path.replace("/", "\\").rpartition("\\")[2]
        if not name or not _ISO.match(ts):
            raise ValueError("no name or no time")
        why = _reasons(r.get("Reason"))
        if "harddiskvolumeshadowcopy" in path[:80].lower():
            self.shadow += 1                          # a snapshot repeats the drive's own journal
            return
        drive = str(r.get("Drive") or "").upper() or (path[:2].upper() if path[1:2] == ":" else "")
        usn = r.get("Usn")
        if isinstance(usn, int):
            if any(lo <= usn <= hi for lo, hi in self.ranges.get(drive, ())):
                self.repeated += 1                    # the same records in a second result file
                return
            span = self.here.setdefault(drive, [usn, usn])
            span[0], span[1] = min(span[0], usn), max(span[1], usn)
        self.records += 1
        d = self.drives.setdefault(drive, {"drive": drive, "records": 0, "first_created": ts, "last_created": ts})
        d["records"] += 1
        _span(d, "first_created", "last_created", ts)
        file = (drive, r.get("MFTId"), r.get("Sequence"))
        hash(file)
        cite = f"{at}, USN {usn}"
        parent = r.get("ParentMFTId")
        folder = (drive, parent) if isinstance(parent, (int, str)) else _parent(path).lower()
        low, ext = name.lower(), _suffix(name)
        wanted = ext in PROGRAMS or ext in ARCHIVES
        dump = bool(_DUMP_NAME.search(name))
        if dump and "FILE_DELETE" in why and "RENAME_OLD_NAME" not in why and (file, "x") not in self.seen:
            self.keep(drive, "dumps", {"ts": ts, "path": path, "what": "deleted", "source": cite})
        if dump and "FILE_CREATE" in why and (file, "c") not in self.seen:
            self.keep(drive, "dumps", {"ts": ts, "path": path, "what": "created", "source": cite})
        if "FILE_DELETE" in why and "RENAME_OLD_NAME" not in why:
            if file[1] is None or (file, "x") not in self.seen:
                self._once((file, "x"))
                self.deleted += 1
                if _STAGING.search(path):             # what an earlier run of the collector cleaned up, or something that uses its name
                    self.staging += 1
                elif wanted and _odd_place(path) or ext == ".evtx":
                    self.keep(drive, "deletions", {"ts": ts, "path": path, "source": cite})
        # one rename is an old name, then a new name; the closing record repeats the new one
        if "RENAME_OLD_NAME" in why and "RENAME_NEW_NAME" not in why:
            if len(self.pending) >= 200000:
                self.pending.clear()
                self.capped.add("renames whose second half came late")
            self.pending[file] = (name, path)
        elif "RENAME_NEW_NAME" in why and file in self.pending:
            old, old_path = self.pending.pop(file)
            self.renamed += 1
            if (dump or _DUMP_NAME.search(old)) and old.lower() != low:
                self.keep(drive, "dumps", {"ts": ts, "path": old_path, "new_path": path, "what": "renamed", "source": cite})
            if _DOCUMENT.search(old):
                self._document(old, old_path, name, path, ts, folder, cite)
            elif (_suffix(old) in PROGRAMS or wanted) and (_odd_place(path) or _odd_place(old_path)) and old.lower() != low:
                self.keep(drive, "renames", {"ts": ts, "path": old_path, "new_path": path, "source": cite})
        if "FILE_CREATE" in why and (file[1] is None or (file, "c") not in self.seen):
            self._once((file, "c"))
            if ext in PROGRAMS and _odd_place(path):
                self.keep(drive, "creations", {"ts": ts, "path": path, "source": cite})
            elif ext in NOTES:
                self._note(low, name, path, folder, ts, cite)
            elif m := _APPENDED.match(name):        # written as a new file beside the original, which is then deleted
                old = m.group(1)
                self._document(old, path[:len(path) - len(name)] + old, name, path, ts, folder, cite)

    def add_others(self, drive: str, others: dict) -> None:
        """Records that were only counted (usn_records)."""
        if not others:
            return
        first, last = map(_filetime, others["when"])
        self.records += others["n"]
        d = self.drives.setdefault(drive, {"drive": drive, "records": 0, "first_created": first, "last_created": last})
        d["records"] += others["n"]
        _span(d, "first_created", "last_created", first)
        _span(d, "first_created", "last_created", last)

    def _note(self, low, name, path, folder, ts, cite) -> None:
        if low not in self.made and len(self.made) >= MAX_NAMES:
            for k in [k for k, m in self.made.items() if len(m["folders"]) == 1]:
                del self.made[k]
            self.capped.add("names of small text files")
            if len(self.made) >= MAX_NAMES:
                return
        m = self.made.setdefault(low, {"name": name, "folders": set(), "first_created": ts, "last_created": ts, "sample": path, "source": cite})
        if len(m["folders"]) < MAX_FOLDERS:
            m["folders"].add(folder)
        _span(m, "first_created", "last_created", ts)

    def _document(self, old, old_path, name, path, ts, folder, cite) -> None:
        """A document that got another name: one more extension, another one in place of its own, or neither."""
        low, was = name.lower(), old.lower()
        how, ext = "", ""
        if low.startswith(was + "."):
            how, tail = "added", low[len(was) + 1:]
            # `docx.id-4F.[box@example.org].abc` counts as .abc, and `docx.[box@example.org]` as the bracket
            ext = tail[tail.rfind("["):] if tail.endswith("]") and "[" in tail else tail.rpartition(".")[2]
        elif name.rpartition(".")[0].lower() == old.rpartition(".")[0].lower() and "." in name:
            how, ext = "replaced", low.rpartition(".")[2]
        if _DOCUMENT.search(name) or ext in ORDINARY_SECOND or _suffix(name)[1:] in ORDINARY_SECOND or len(ext) > 60:
            return
        for key, kind in ((ext, how), (ANY, "renamed")):
            if not kind or (key == ANY and not _suffix(old)):
                continue
            if key not in self.ext and len(self.ext) >= MAX_NAMES:
                self.capped.add("extensions")
                continue
            e = self.ext.setdefault(key, {"extension": key, "how": kind, "count": 0, "folders": set(), "first_modified": ts, "last_modified": ts, "samples": [], "minutes": Counter()})
            e["count"] += 1
            if len(e["folders"]) < MAX_FOLDERS:
                e["folders"].add(folder)
            _span(e, "first_modified", "last_modified", ts)
            e["minutes"][ts[:16] + "Z"] += 1
            if len(e["samples"]) < 3:
                e["samples"].append({"ts": ts, "path": old_path, "new_name": name, "source": cite})

    def _once(self, key) -> None:
        if len(self.seen) < 2_000_000:
            self.seen.add(key)
        else:
            self.capped.add("repeats of one file's record")

    def result(self) -> dict:
        ext = sorted(self.ext.values(), key=lambda e: -e["count"])[:50]
        made = sorted((m for m in self.made.values() if len(m["folders"]) >= 5), key=lambda m: -len(m["folders"]))[:50]
        return {"records": self.records, "skipped": self.skipped, "deleted": self.deleted, "renamed": self.renamed,
                "drives": sorted(self.drives.values(), key=lambda d: d["drive"]),
                "appended_extensions": [{**e, "folders": len(e["folders"]), "minutes": [{"minute": m, "count": c} for m, c in sorted(e["minutes"].items())]} for e in ext],
                "repeated_files": [{**m, "folders": len(m["folders"])} for m in made], **{k: [x for d, rows in v.items() for x in (*rows, *self.newest.get((k, d), ()))] for k, v in self.lists.items()}, "own_staging": self.staging, "not_listed": dict(self.over),
                "capped": sorted(self.capped), "repeated_rows": self.repeated, "shadow_rows": self.shadow}


class _Mft:
    """Adds up $MFT rows; keeps the ones in places where ordinary users can write."""

    def __init__(self) -> None:
        self.records = self.in_use = self.skipped = 0
        self.rows: list[dict] = []
        self.over = 0

    def next_file(self) -> None:
        pass

    def add(self, r: dict, at: str) -> None:
        from .tools import _odd_place
        path = _text(r.get("OSPath") or r.get("FullPath")).removeprefix("\\\\.\\")
        used = {"true": True, "false": False}.get(str(r.get("InUse")).lower())
        if not path or used is None:
            raise ValueError("no path, or not known whether it is in use")
        self.records += 1
        self.in_use += used
        name = _text(r.get("FileName")) or path.rpartition("\\")[2]
        if str(r.get("IsDir")).lower() == "true" or _suffix(name) not in PROGRAMS + ARCHIVES or not _odd_place(path):
            return
        if len(self.rows) >= KEEP:
            self.over += 1
            return

        def t(k):
            v = _utc(_text(r.get(k)))
            return v if _ISO.match(v) else ""
        size = r.get("FileSize")
        self.rows.append({"path": path, "name": name, "created": t("Created0x10"), "modified": t("LastModified0x10"), "mft_modified": t("LastRecordChange0x10"),
                          "fn_created": t("Created0x30"), "fn_modified": t("LastModified0x30"), "fn_record_change": t("LastRecordChange0x30"),
                          "size": size if isinstance(size, int) else 0, "is_directory": False, "deleted": not used, "source": f"{at}, record {r.get('EntryNumber')}"})

    def result(self) -> dict:
        return {"records": self.records, "skipped": self.skipped, "not_in_use": self.records - self.in_use, "rows": self.rows, "not_listed": self.over}


def _filetime(v: int) -> str:
    """A FILETIME (100 ns since 1601) as ISO text with all seven digits."""
    second = _second(v // 10_000_000)
    return f"{second}.{v % 10_000_000:07d}Z" if second else ""


@lru_cache(maxsize=4096)
def _second(n: int) -> str:
    from datetime import datetime, timedelta, timezone
    try:
        return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=n)).strftime("%Y-%m-%dT%H:%M:%S")
    except OverflowError:
        return ""


_NOT_ZERO = re.compile(rb"[^\0]")


NAMED = 0x3300                      # created, deleted, or either half of a rename: the only changes that are looked into


def usn_records(stream, others: dict | None = None):
    """The records of a raw $UsnJrnl:$J, skipping the empty start of the sparse file. Records are 8-byte
    aligned and never cross a 4096-byte page boundary. With `others`, records of any other change (written,
    closed) are only added up there: how many, and the first and last time and record number."""
    buf = b""
    while chunk := stream.read(1 << 20):
        buf += chunk
        pos = 0
        while pos + 8 <= len(buf):
            size, major = struct.unpack_from("<IH", buf, pos)
            head = {2: 60, 3: 76}.get(major)
            if not head or size < head or size > 4096 or size % 8:
                if size == 0:                        # padding, or the empty start: on to the next bytes that are not zero
                    nxt = _NOT_ZERO.search(buf, pos)
                    pos = (nxt.start() & ~7) if nxt and (nxt.start() & ~7) > pos else pos + 8 if nxt else len(buf) & ~7
                else:
                    pos += 8
                continue
            if pos + size > len(buf):
                break
            if major == 2:
                ref, parent, usn, when, why, _, _, _, n, at = struct.unpack_from("<QQqqIIIIHH", buf, pos + 8)
                refs = (ref & 0xFFFFFFFFFFFF, ref >> 48, parent & 0xFFFFFFFFFFFF)
            else:
                usn, when, why, _, _, _, n, at = struct.unpack_from("<qqIIIIHH", buf, pos + 40)
                ref, parent = int.from_bytes(buf[pos + 8:pos + 24], "little"), int.from_bytes(buf[pos + 24:pos + 40], "little")
                refs = (ref & 0xFFFFFFFFFFFF, (ref >> 48) & 0xFFFF, parent & 0xFFFFFFFFFFFF)
            if at >= head and at + n <= size and n and not n % 2 and when > 0:
                if others is not None and not why & NAMED and _EARLIEST < when < _LATEST:
                    if others:
                        others["n"] += 1
                        others["when"] = (min(others["when"][0], when), max(others["when"][1], when))
                        others["usn"] = (min(others["usn"][0], usn), max(others["usn"][1], usn))
                    else:
                        others.update(n=1, when=(when, when), usn=(usn, usn))
                    pos += size
                    continue
                yield {"Timestamp": _filetime(when) if _EARLIEST < when < _LATEST else "", "Filename": buf[pos + at:pos + at + n].decode("utf-16-le", "replace"), "Reason": why,
                       "MFTId": refs[0], "Sequence": refs[1], "ParentMFTId": refs[2], "ParentSequence": parent >> 48 & 0xFFFF, "Usn": usn}
                pos += size
            else:
                pos += 8
        buf = buf[pos:] if pos < len(buf) else b""


def _json_rows(stream):
    """(row number, row) of a result file: JSON Lines, as Velociraptor writes it, one JSON list, or text in
    UTF-16. None for a line that is not a row."""
    head = stream.read(4)
    stream.seek(0)
    if head[:2] in (b"\xff\xfe", b"\xfe\xff"):
        lines = iter(io.TextIOWrapper(stream, encoding="utf-16", errors="replace").readline, "")
    else:
        if head.lstrip(b"\xef\xbb\xbf \r\n\t")[:1] == b"[":
            data = stream.read(MAX_LIST + 1)
            if len(data) > MAX_LIST:
                raise ValueError("a result file is one JSON list and too large to read at once: export it as JSON Lines")
            rows = json.loads(data.decode("utf-8-sig"))
            yield from ((n, r if isinstance(r, dict) else None) for n, r in enumerate(rows if isinstance(rows, list) else [rows], 1))
            return
        lines = iter(lambda: stream.readline(MAX_LINE), b"")
    n = 0
    for line in lines:
        if not line.strip():
            continue
        n += 1
        try:
            row = json.loads(line if isinstance(line, str) else line.decode("utf-8-sig"))
        except (ValueError, RecursionError):
            row = None
        yield n, row if isinstance(row, dict) else None


def _csv_rows(stream):
    csv.field_size_limit(MAX_LINE)
    text = io.TextIOWrapper(stream, encoding="utf-8-sig", errors="replace", newline="")
    for n, row in enumerate(csv.DictReader(text), 1):
        row.pop(None, None)
        yield n, {k: int(v) if k in ("Usn", "MFTId", "Sequence", "ParentMFTId", "FileSize", "EntryNumber") and (v or "").isdigit() else v for k, v in row.items()}


def _members(p: Path):
    """(name inside the collection, a function that opens it) for a folder, a zip or one file."""
    if p.is_dir():
        for f in sorted(x for x in p.rglob("*") if x.is_file()):
            yield f.relative_to(p).as_posix(), (lambda f=f: f.open("rb"))
    elif zipfile.is_zipfile(p):
        with zipfile.ZipFile(p) as z:
            for i in z.infolist():
                if i.is_dir():
                    continue
                if i.flag_bits & 1:
                    raise ValueError("it is protected with a password. Unpack it first and give AFA the folder")
                yield i.filename.replace("\\", "/"), (lambda i=i: z.open(i))
    else:
        yield p.name, (lambda: p.open("rb"))


def _is_journal(name: str) -> bool:
    base = unquote(name).rpartition("/")[2].lower()
    return base in ("$j", "$usnjrnl:$j", "$usnjrnl_$j", "$usnjrnl%3a$j", "usnjrnl_j") or base.endswith("$usnjrnl:$j")


def load(path: str | Path) -> dict:
    """One collection: {"file", "sha256", "host", "read": [...], "journal": {...}, "mft": {...}, "error"}."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"no such file or folder: {p}")
    out = {"file": _text(p.name), "path": str(p), "sha256": "", "host": "", "read": [], "unread": [], "journal": {}, "mft": {}, "error": ""}
    if p.is_file():
        h = hashlib.sha256()
        with p.open("rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        out["sha256"] = h.hexdigest().upper()
    usn, mft = _Journal(), _Mft()
    whole = p.is_dir() or zipfile.is_zipfile(p)
    try:
        for name, opened in _members(p):
            parts = unquote(name).split("/")
            base, low = parts[-1], parts[-1].lower()
            # what the host's own files say is not what Velociraptor says: uploads are evidence, never results
            if whole and "uploads" in [x.lower() for x in parts[:-1]]:
                continue
            if low == "client_info.json":
                with opened() as f:
                    info = next((row for _, row in _json_rows_or_object(f) if isinstance(row, dict)), {})
                names = {str(k).lower(): v for k, v in info.items()}
                out["host"] = _text(next((v for v in (names.get("hostname"), names.get("fqdn")) if isinstance(v, str) and v), ""))
            elif low.endswith((".json", ".jsonl", ".csv")) and low not in ("log.json", "uploads.json", "requests.json", "collection_context.json", "metadata.json"):
                kind, n, bad = _read_result(opened, low.endswith(".csv"), f"{_text(p.name)}: {_text(base)}", usn, mft)
                if kind:
                    out["read"].append({"name": _text(unquote(name)), "kind": "change journal" if kind == "usn" else "$MFT", "rows": n})
                if bad or (not kind and re.search(r"usn|mft", low)):
                    out["unread"].append(f"{_text(unquote(name))} {bad or 'has none of the columns AFA reads'}")
        if not usn.records:                 # the parsed result has the folders; a raw file is read only without it
            for name, opened in _members(p):
                if _is_journal(name):
                    usn.next_file()
                    before, drive = usn.records, re.search(r"(?:^|[\\/])([A-Za-z]):", unquote(name))
                    with opened() as f:
                        for row in usn_records(f):
                            if drive:
                                row["Drive"] = drive.group(1) + ":"
                            _add(usn, row, f"{_text(p.name)}: {_text(unquote(name).rpartition('/')[2])}")
                    out["read"].append({"name": _text(unquote(name)), "kind": "change journal, raw (names without folders)", "rows": usn.records - before})
    except (ValueError, OSError, zipfile.BadZipFile, zlib.error, EOFError, RuntimeError, NotImplementedError) as exc:
        if not usn.records and not mft.records:
            out["error"] = f"could not be read: {exc}"
            return out
        out["unread"].append(f"a part of the collection could not be read ({exc})")
    out["journal"] = usn.result() if usn.records else {}
    out["mft"] = mft.result() if mft.records else {}
    if not usn.records and not mft.records:
        out["error"] = "holds no rows of Windows.Forensics.Usn or Windows.NTFS.MFT, and no $UsnJrnl:$J" + (f" ({'; '.join(out['unread'])})" if out["unread"] else "")
    return out


def _add(into, row, at: str) -> None:
    """One row; a damaged one is counted and never stops the rest."""
    try:
        if row is None:
            raise ValueError("not a row")
        into.add(row, at)
    except (ValueError, TypeError, OverflowError, AttributeError):
        into.skipped += 1


def _read_result(opened, is_csv: bool, at: str, usn, mft) -> tuple[str, int, str]:
    """(usn, mft or "", rows, what went wrong) for one result file, known by the columns of its first good rows."""
    into, first, n = None, [], 0
    try:
        with opened() as f:
            for n, row in (_csv_rows if is_csv else _json_rows)(f):
                if into is None:
                    into = usn if row and USN_COLUMNS <= set(row) else mft if row and MFT_COLUMNS <= set(row) else None
                    if into is None:
                        first.append(row)
                        if len(first) >= 20:
                            return "", n, ""
                        continue
                    into.next_file()
                    into.skipped += len(first)
                _add(into, row, f"{at} row {n}")
    except (ValueError, OSError, zipfile.BadZipFile, zlib.error, EOFError, csv.Error, RecursionError) as exc:
        return ("usn" if into is usn else "mft" if into is mft else ""), n, f"could not be read to its end ({exc})"
    return ("usn" if into is usn else "mft" if into is mft else ""), n, ""


def _json_rows_or_object(f):
    """client_info.json is one object, written over several lines or as one row."""
    raw = f.read(MAX_LINE)
    try:
        data = json.loads(raw.decode("utf-8-sig", "replace"))
        return [(1, data[0] if isinstance(data, list) and data else data)] if data else []
    except (ValueError, RecursionError):
        return list(_json_rows(io.BytesIO(raw)))


def _short(host: str) -> str:
    return (host or "").split(".")[0].strip().lower()


def names_host(given: dict, host: str) -> bool:
    return bool(given["host"]) and _short(given["host"]) == _short(host)


def merge(have: dict, more: dict) -> bool:
    """Take from a second collection of the same host what the first lacks. False when it adds nothing."""
    added = [k for k in ("journal", "mft") if more.get(k) and not have.get(k)]
    for k in added:
        have[k] = more[k]
    if added:
        have.update(file=f"{have['file']} and {more['file']}", sha256=f"{have['sha256']} and {more['sha256']}", read=have["read"] + more["read"],
                    unread=have["unread"] + more["unread"])
    return bool(added)


def attach(ev, given: dict) -> bool:
    """Put a collection beside a host's package. A collection that names another host is refused. It comes
    before the journal in the package itself, which then only fills what the collection lacks.
    False when nothing of the collection is used."""
    if given["host"] and not names_host(given, ev.host):
        raise ValueError(f"{given['file']} says it is from {given['host']}, and the package is from {ev.host}")
    own = ev.journal if (ev.journal or {}).get("own") else None
    if own:
        ours, theirs = ({d["drive"] for d in (g.get("journal") or {}).get("drives") or []} for g in (own, given))
        if given.get("error"):
            own["unread"].append(f"{given['file']} {given['error']}")
            return False
        raw = any("raw" in str(x.get("kind")) for x in given.get("read") or [])
        if ours and (raw or not theirs or not ours <= theirs):
            # no journal, one without folders, or not of every drive the package has: the package's own stays
            if theirs:
                own["unread"].append(f"The change journal in {given['file']} {'has no folders in it' if raw else 'covers ' + (', '.join(sorted(theirs)) or 'a drive it does not name') + ' only'}, so the package's own was used instead")
            if merge(own, {**given, "journal": {}}):
                own["beside"] = {"file": given["file"], "host": given["host"]}
                return True
            return False
        given["unread"] += [x for x in own["unread"] if not any(f"journal of {d} " in x for d in theirs) or raw]      # drives that neither read stay said
        if ours:
            given["unread"].append(f"{own['file']}, the journal in the package itself, was set aside for this collection's, which covers the same drives")
    ev.journal = given
    return True


# --------------------------------------------------------------------------
# the journal AFA's own collector saved
# --------------------------------------------------------------------------
UNKNOWN = "(folder not known)"
MAX_PATHS = 300 << 20               # characters of all remembered paths together
ROOT = 5                            # the record number of every NTFS drive's own top folder


def _folders(data: bytes, into: dict, changes: dict | None = None) -> None:
    """Folders among USN_RECORD_V2 records: number and sequence -> (name, parent's number and sequence). With
    `changes`, from the journal: what each of its records says a folder was called, by record number, because a
    folder that was renamed or moved had another path when something happened in it."""
    pos = 0
    while pos + 60 <= len(data):
        size, major = struct.unpack_from("<IH", data, pos)
        if major != 2 or size < 60 or size % 8 or pos + size > len(data):
            pos += 8
            continue
        if data[pos + 52] & 0x10:
            ref, parent, usn = struct.unpack_from("<QQq", data, pos + 8)
            why = struct.unpack_from("<I", data, pos + 40)[0]
            n, at = struct.unpack_from("<HH", data, pos + 56)
            if n and not n % 2 and at >= 60 and at + n <= size:
                is_ = (_text(data[pos + at:pos + at + n].decode("utf-16-le", "replace")), parent)
                if changes is None:
                    into[ref] = is_
                else:
                    changes.setdefault(ref, []).append((usn, bool(why & 0x1000 and not why & 0x2000), is_))
        pos += size


class _Paths:
    """The path a folder had when a record was written. Folders that never changed are climbed once and remembered."""

    def __init__(self, drive: str, names: dict, changes: dict) -> None:
        self.names, self.drive, self.room = names, drive, MAX_PATHS
        self.moved = {}
        for ref, said in changes.items():
            now = {is_ for _, _, is_ in said} | ({names[ref]} if ref in names else set())
            if len(now) > 1:
                self.moved[ref] = sorted(said)
            else:
                names[ref] = said[0][2]
        self.known: dict[int, str] = {}
        self.turns = sorted({usn for said in self.moved.values() for usn, _, _ in said})
        self.turn, self.now, self.held = -1, {}, 0                           # paths that hold until the next change of any folder

    def _was(self, ref: int, usn: int):
        said = self.moved.get(ref)
        if not said:
            return self.names.get(ref)
        n = bisect_right(said, usn, key=lambda x: x[0])
        if n and not said[n - 1][1]:
            return said[n - 1][2]
        return said[n][2] if n < len(said) else self.names.get(ref) or said[-1][2]     # its first record after this one tells what it was

    def of(self, ref: int, usn: int) -> str:
        if self.moved and (turn := bisect_right(self.turns, usn)) != self.turn:
            self.turn, self.now, self.held = turn, {}, 0
        climbed, at, fixed = [], ref, True
        while True:
            if at in self.known:
                path = self.known[at]
                break
            if at in self.now:
                path, fixed = self.now[at], False
                break
            if at & 0xFFFFFFFFFFFF == ROOT:
                path = self.drive
                break
            was = self._was(at, usn)
            if was is None or len(climbed) > 255:           # not known, or a loop
                path, fixed = f"{self.drive}\\{UNKNOWN}", fixed and was is None
                break
            climbed.append((at, was[0], at in self.moved))
            at = was[1]
        for at, name, moves in reversed(climbed):
            path = f"{path}\\{name}" if len(path) < 32000 else f"{self.drive}\\{UNKNOWN}"
            fixed = fixed and not moves
            if fixed and self.room > 0:
                self.known[at] = path
                self.room -= len(path)
            else:
                if self.held > MAX_PATHS // 4:
                    self.now, self.held = {}, 0
                self.now[at] = path
                self.held += len(path)
        return path


def from_package(root: Path, manifest: dict, host: str) -> dict:
    """The change journals in a verified package, in the shape load() gives; {} when it has none. Only files
    the custody list covers are read."""
    fp = root / "journal.json"
    if not fp.is_file():
        return {}
    listed = {f.get("name") for f in manifest.get("files") or [] if isinstance(f, dict)}
    good = {str(r.get("name")): r for r in manifest.get("raw_files") or []
            if isinstance(r, dict) and r.get("sha256") and not r.get("error") and r.get("name") in listed and (root / str(r.get("name"))).is_file()}
    rows = json.loads(fp.read_text(encoding="utf-8-sig"))
    out = {"file": "", "path": str(root), "sha256": "", "host": host, "read": [], "unread": [], "journal": {}, "mft": {}, "error": "", "own": True, "part": []}
    usn, unknown, files = _Journal(), 0, []
    for r in rows if isinstance(rows, list) else [rows]:
        if not isinstance(r, dict) or not re.fullmatch(r"[A-Za-z]:", str(r.get("drive") or "")):
            continue
        drive, name = str(r["drive"]).upper(), f"raw/{r.get('file')}"
        if r.get("state") != "read":
            out["part" if r.get("state") == "partial" else "unread"].append(f"The change journal of {drive} was {'read in part' if r.get('state') == 'partial' else 'not read'} ({_text(str(r.get('state')))}: {_text(str(r.get('detail') or 'no detail'))})")
        if not r.get("file"):
            continue
        if name not in good:
            out["unread"].append(f"The copy of the change journal of {drive} did not arrive intact")
            continue
        names: dict = {}
        dirs = f"raw/{r.get('folders_file')}"
        if dirs in good:
            _folders((root / dirs).read_bytes(), names)
        elif r.get("folders_file"):
            out["part"].append(f"The copy of the folder names of {drive} did not arrive intact, so most paths are not known")
        data = (root / name).read_bytes()
        changes: dict = {}
        _folders(data, names, changes)              # folders that are gone or were renamed, from the journal's own records
        paths, before = _Paths(drive, names, changes), usn.records
        usn.next_file()
        others: dict = {}
        for row in usn_records(io.BytesIO(data), others):
            row["Drive"] = drive
            folder = paths.of(row["ParentSequence"] << 48 | row["ParentMFTId"], row["Usn"])
            unknown += folder.endswith(UNKNOWN) or f"{UNKNOWN}\\" in folder
            row["OSPath"] = f"{folder}\\{row['Filename']}"
            _add(usn, row, name)
        usn.add_others(drive, others)
        if data and usn.records == before:
            out["unread"].append(f"The copy of the change journal of {drive} holds no valid record")
        files.append(name)
        out["read"].append({"name": name, "kind": "change journal", "rows": usn.records - before})
    out["file"], out["sha256"] = " and ".join(files), " and ".join(str(good[f]["sha256"]).upper() for f in files)
    out["journal"] = usn.result() if usn.records else {}
    if unknown:
        out["part"].append(f"{unknown:,} change(s) were in a folder whose name is not known any more, and are shown as {UNKNOWN}")
    out["parsed"] = bool(usn.records) or not any((root / f).stat().st_size for f in files)
    return out if files or out["unread"] else {}


def collections(path: str | Path | list) -> list[dict]:
    """Every collection in a folder of them; one collection's own folder or .zip is a list of one. Several paths are read one after the other."""
    if isinstance(path, (list, tuple)):
        return [c for p in path for c in collections(p)]
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"no such file or folder: {p}")
    if p.is_dir() and not any((p / x).exists() for x in ("client_info.json", "results", "uploads")):
        return [load(c) for c in sorted(p.iterdir()) if c.is_dir() or c.suffix.lower() == ".zip"]
    return [load(p)]


@each("journal")
def file_journal(ev) -> dict:
    """What the file system's own change journal shows, and $MFT where a Velociraptor collection was given: how far back they reach, deleted, renamed and new programs in places users can write, and files that gained an extension."""
    g = getattr(ev, "journal", None) or {}
    base = {"count": 0, "present": False, "deletions": [], "renames": [], "creations": [], "dumps": [], "appended": [], "mft_rows": [], "drives": [], "file": {}, "limits": LIMITS}
    if g.get("own"):
        base["limits"] = [x for x in OWN_LIMITS if not (g.get("mft") and "$MFT" in x)]
    if not g:
        state = coverage.source_state(ev, "change journal")
        if state in ("skipped", "failed", "denied", "off", "absent", "locked"):
            why = "; ".join(f"{r.get('location')}: {r.get('state')}, {str(r.get('detail') or 'no detail').rstrip('.')}" for r in coverage.source_rows(ev) if r.get("source") == "change journal")
            return {**base, "note": f"The change journal was not read ({why}), so nothing is said about deleted and renamed files. That is not a clean result."}
        return {**base, "note": "No file system journal is in this package, and none was given beside it, so nothing is said about deleted "
                                "and renamed files. That is not a clean result. A new collection of this host brings it, or a Velociraptor collection can be added."}
    file = {k: g.get(k, "") for k in ("file", "sha256", "host", "error", "read")}
    if g.get("error"):
        return {**base, "file": file, "note": f"{g['file']} {g['error']}. Nothing is said about deleted and renamed files. That is not a clean result."}
    j, m = g.get("journal") or {}, g.get("mft") or {}
    if g.get("own") and not j and not m:
        return {**base, "file": file, "note": f"{'. '.join(g.get('unread') or ['The change journal holds no records'])}. Nothing is said about deleted and renamed files. That is not a clean result."}
    notes = [f"Read from the host itself by AFA's collector ({', '.join(x['name'] for x in g.get('read') or [] if str(x['name']).startswith('raw/')) or 'no drive'})." if g.get("own") else f"{g['file']} says it is from {g['host']}." if g.get("host") else
             f"{g['file']} does not name its host: that it is from {ev.host} is the operator's statement."]
    if j:
        notes.append("The change journal covers " + "; ".join(f"{d['drive'] or 'one drive (not named)'} {d['first_created']} to {d['last_created']} ({d['records']:,} records)"
                                                             for d in j["drives"]) + ". What happened before that is not known from it.")
    else:
        notes.append("No change journal was read from it, so nothing is said about renamed files.")
    if m:
        notes.append(f"$MFT: {m['records']:,} records, {m['not_in_use']:,} of them no longer in use (deleted files whose record was not reused yet).")
    if g.get("beside"):
        notes.append(f"{g['beside']['file']} says it is from {g['beside']['host']}." if g["beside"]["host"] else f"{g['beside']['file']} does not name its host: that it is from {ev.host} is the operator's statement.")
    notes += [f"{x}." for x in g.get("part") or []]
    if j.get("own_staging"):
        notes.append(f"{j['own_staging']:,} deletion(s) under Windows\\Temp\\AFA-<12 characters>, where this collector keeps its own copies until it has fetched them, are counted here and not listed.")
    for u in g.get("unread") or []:
        notes.append(f"{u}. Nothing is said about what it holds.")
    if j.get("shadow_rows"):
        notes.append(f"{j['shadow_rows']:,} row(s) from volume shadow copies were left out: they repeat the drive's own journal, but can reach further back.")
    if j.get("repeated_rows"):
        notes.append(f"{j['repeated_rows']:,} row(s) were in two result files and were counted once.")
    if j.get("capped"):
        notes.append(f"There were too many to follow all of these, so a pattern among them can be missing: {', '.join(j['capped'])}.")
    skipped = (j.get("skipped") or 0) + (m.get("skipped") or 0)
    if skipped:
        notes.append(f"{skipped:,} row(s) could not be read and were not judged.")
    more = {**(j.get("not_listed") or {}), **({"$MFT rows": m["not_listed"]} if m.get("not_listed") else {})}
    if any(more.values()):
        notes.append("Too many to list, counted only: " + ", ".join(f"{v:,} more {k}" for k, v in more.items() if v) + ".")
    deletions, renames, creations = j.get("deletions") or [], j.get("renames") or [], j.get("creations") or []
    return {**base, "present": True, "count": len(deletions) + len(renames) + len(creations) + len(m.get("rows") or []), "file": file, "deletions": deletions,
            "renames": renames, "creations": creations, "dumps": j.get("dumps") or [], "appended": j.get("appended_extensions") or [], "mft_rows": m.get("rows") or [], "drives": j.get("drives") or [],
            "totals": {"records": j.get("records", 0), "deleted": j.get("deleted", 0), "renamed": j.get("renamed", 0)}, "note": " ".join(notes)}
