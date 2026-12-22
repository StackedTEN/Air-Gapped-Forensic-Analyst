"""A small read-only reader for ESE databases (Extensible Storage Engine), used for SRUDB.dat.

Standard library only, so it runs on an isolated host. It opens the file for reading, walks
one table at a time and never writes. SRUDB.dat copied from a running host is normally in
the "dirty shutdown" state: rows Windows had not flushed yet are missing from it. The
reader takes what is in the database file, does not replay the transaction logs, and
reports the state so the caller can say so. A damaged page is skipped and counted in
`problems`, never guessed at.

Written from Microsoft's published source for the engine (MIT licence,
https://github.com/microsoft/Extensible-Storage-Engine) and Joachim Metz's "Extensible
Storage Engine (ESE) Database File (EDB) format" description. No code is copied from either.
"""

from __future__ import annotations

import struct
from datetime import datetime, timedelta, timezone
from pathlib import Path

_SIGNATURE = 0x89ABCDEF
_OLE_EPOCH = datetime(1899, 12, 30, tzinfo=timezone.utc)
_CATALOG_PAGE = 4
_STATES = {1: "just created", 2: "dirty shutdown", 3: "clean shutdown", 4: "being converted",
           5: "force detach"}
_LEAF, _PARENT, _EMPTY, _SPACE, _INDEX, _LONG = 0x2, 0x4, 0x8, 0x20, 0x40, 0x80
# column type -> (fixed size, struct format)
_FIXED = {1: (1, "<B"), 2: (1, "<B"), 3: (2, "<h"), 4: (4, "<i"), 5: (8, "<q"), 6: (4, "<f"),
          7: (8, "<d"), 8: (8, "<d"), 14: (4, "<I"), 15: (8, "<q"), 16: (16, None), 17: (2, "<H")}
_CATALOG_FIXED = [("ObjidTable", 4), ("Type", 3), ("Id", 4), ("ColtypOrPgnoFDP", 4), ("SpaceUsage", 4),
                  ("Flags", 4), ("PagesOrLocale", 4)]


class EseError(ValueError):
    pass


def ole_time(days: float) -> str:
    """An OLE automation date (days since 1899-12-30) as ISO UTC; '' when out of range."""
    try:
        if not 1 <= days < 109_575:          # 1900 .. 2199
            return ""
        d = _OLE_EPOCH + timedelta(seconds=round(days * 86400))
    except (OverflowError, ValueError, TypeError):
        return ""
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


def _seven_bit(data: bytes) -> bytes:
    """The engine's 7-bit packing: 8 values in 7 bytes, least significant bits first."""
    bits = ((data[0] & 7) + 1) + 8 * (len(data) - 2) if len(data) > 1 else 0
    acc = int.from_bytes(data[1:], "little")
    return bytes((acc >> (7 * i)) & 0x7F for i in range(bits // 7))


def _xpress(data: bytes, size: int) -> bytes:
    """Plain LZ77 (XPRESS) as documented in [MS-XCA] section 2.4."""
    out = bytearray()
    pos = flag_count = flags = 0
    half = None                              # position of a shared length nibble
    while len(out) < size and pos < len(data):
        if flag_count == 0:
            flags = int.from_bytes(data[pos:pos + 4], "little")
            pos += 4
            flag_count = 32
        flag_count -= 1
        if not flags >> flag_count & 1:
            if pos >= len(data):
                break
            out.append(data[pos])
            pos += 1
            continue
        if pos + 2 > len(data):
            break
        token = int.from_bytes(data[pos:pos + 2], "little")
        pos += 2
        length, back = token & 7, (token >> 3) + 1
        if length == 7:
            if half is None:
                if pos >= len(data):
                    raise EseError("compressed value is cut short")
                half = pos
                length = data[pos] & 15
                pos += 1
            else:
                length = data[half] >> 4
                half = None
            if length == 15:
                if pos >= len(data):
                    raise EseError("compressed value is cut short")
                length = data[pos]
                pos += 1
                if length == 255:
                    length = int.from_bytes(data[pos:pos + 2], "little")
                    pos += 2
                    if length == 0:
                        length = int.from_bytes(data[pos:pos + 4], "little")
                        pos += 4
                    length -= 22
                length += 15
            length += 7
        length += 3
        if back > len(out):
            raise EseError("compressed value points before its start")
        for _ in range(min(length, size - len(out))):
            out.append(out[-back])
    return bytes(out)


def decompress(data: bytes) -> bytes:
    """A compressed column value. The top five bits of the first byte name the method."""
    kind = data[0] >> 3 if data else 0
    if kind == 1:
        return _seven_bit(data)                                     # 7-bit ASCII
    if kind == 2:
        return b"".join(bytes((b, 0)) for b in _seven_bit(data))    # 7-bit, meant as UTF-16
    if kind == 3:
        return _xpress(data[3:], int.from_bytes(data[1:3], "little"))
    raise EseError(f"compression method {kind} is not supported")


class Table:
    def __init__(self, name: str, objid: int, root: int):
        self.name, self.objid, self.root = name, objid, root
        self.columns: dict[int, tuple[str, int]] = {}      # id -> (name, type)

    def layout(self) -> list[tuple[int, str, int, int]]:
        """(id, name, type, offset) of every fixed-size column, in storage order. Each column's
        place depends on every one before it, so a missing or unknown column makes the whole
        table unreadable rather than shifting the numbers of the ones after it."""
        out, off = [], 4
        ids = sorted(i for i in self.columns if i <= 127)
        if ids != list(range(1, len(ids) + 1)):
            raise EseError(f"table {self.name}: its column list is damaged")
        for cid in ids:
            name, typ = self.columns[cid]
            if typ not in _FIXED:
                raise EseError(f"table {self.name}: column {name} has an unknown type {typ}")
            out.append((cid, name, typ, off))
            off += _FIXED[typ][0]
        return out


class Database:
    def __init__(self, path: str | Path):
        self.f = open(path, "rb")
        try:
            head = self.f.read(668)
            if len(head) < 240 or struct.unpack_from("<I", head, 4)[0] != _SIGNATURE:
                raise EseError("not an ESE database (no signature)")
            self.state = _STATES.get(struct.unpack_from("<I", head, 52)[0], "unknown")
            self.revision, self.page_size = struct.unpack_from("<II", head, 232)
            if self.page_size not in (2048, 4096, 8192, 16384, 32768):
                raise EseError(f"unexpected page size {self.page_size}")
            self.large = self.page_size >= 16384
            self.f.seek(0, 2)
            self.pages = self.f.tell() // self.page_size - 2
            self.problems = 0
            self.tables = self._catalog()
            self.catalog_problems = self.problems     # a table may be missing from a damaged list
        except Exception:
            self.f.close()
            raise

    def close(self) -> None:
        self.f.close()

    def __enter__(self) -> "Database":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ---- pages ----
    def _page(self, number: int):
        """(flags, object id, [(tag flags, value bytes)]) of one page."""
        if not 1 <= number <= self.pages:
            raise EseError(f"page {number} is outside the database")
        self.f.seek((number + 1) * self.page_size)
        p = self.f.read(self.page_size)
        objid = struct.unpack_from("<I", p, 24)[0]
        count = struct.unpack_from("<H", p, 34)[0] & 0x0FFF
        flags = struct.unpack_from("<I", p, 36)[0]
        base = 80 if self.large else 40
        mask = 0x7FFF if self.large else 0x1FFF
        if base + 4 * count > self.page_size:
            raise EseError(f"page {number} is damaged")
        tags, total = [], 0
        for i in range(count):
            size, off = struct.unpack_from("<HH", p, self.page_size - 4 * (i + 1))
            start = base + (off & mask)
            total += size & mask
            if total > self.page_size:              # values never overlap on an intact page
                raise EseError(f"page {number} is damaged")
            val = p[start:start + (size & mask)]
            if self.large:
                tf = val[1] >> 5 if len(val) > 1 else 0
                if i and len(val) > 1:
                    val = bytes((val[0], val[1] & 0x1F)) + val[2:]
            else:
                tf = off >> 13
            tags.append((tf, val))
        return flags, objid, tags

    @staticmethod
    def _entry(tag_flags: int, val: bytes) -> bytes:
        """A node's data after its key."""
        pos = 2 if tag_flags & 4 else 0                      # a prefix shared with the page key
        n = struct.unpack_from("<H", val, pos)[0]
        return val[pos + 2 + n:]

    def records(self, root: int, objid: int):
        """Every live record of the B-tree that starts at `root`, in key order."""
        stack, seen = [root], set()
        while stack:
            number = stack.pop()
            if number in seen:
                self.problems += 1
                continue
            seen.add(number)
            try:
                flags, owner, tags = self._page(number)
            except (EseError, struct.error):
                self.problems += 1
                continue
            if owner != objid or flags & (_SPACE | _INDEX | _LONG):
                self.problems += 1            # the tree changed while the file was being read
                continue
            if flags & _EMPTY:
                continue
            if flags & _LEAF:
                for tf, val in tags[1:]:
                    if tf & 2 or len(val) < 4:               # deleted
                        continue
                    try:
                        yield self._entry(tf, val)
                    except struct.error:
                        self.problems += 1
            else:
                kids = []
                for tf, val in tags[1:]:
                    try:
                        kids.append(struct.unpack("<I", self._entry(tf, val)[:4])[0])
                    except struct.error:
                        self.problems += 1
                stack.extend(reversed(kids))

    # ---- catalog ----
    def _catalog(self) -> dict[str, Table]:
        by_id: dict[int, Table] = {}
        cols: list[tuple[int, int, int, str]] = []
        for rec in self.records(_CATALOG_PAGE, struct.unpack_from("<I", self._raw(_CATALOG_PAGE), 24)[0]):
            try:
                row, off = {}, 4
                for name, typ in _CATALOG_FIXED:
                    size, fmt = _FIXED[typ]
                    if off + size > len(rec):
                        raise IndexError("short catalog record")
                    row[name] = struct.unpack_from(fmt, rec, off)[0]
                    off += size
                last_var = rec[1]
                vstart = struct.unpack_from("<H", rec, 2)[0]
                if last_var < 128:
                    continue
                end = struct.unpack_from("<H", rec, vstart)[0] & 0x7FFF
                at = vstart + 2 * (last_var - 127)
                name = rec[at:at + end].decode("latin-1")
            except (struct.error, IndexError):
                self.problems += 1
                continue
            if row.get("Type") == 1:
                by_id[row["ObjidTable"]] = Table(name, row["ObjidTable"], row["ColtypOrPgnoFDP"])
            elif row.get("Type") == 2:
                cols.append((row["ObjidTable"], row["Id"], row["ColtypOrPgnoFDP"], name))
        for tid, cid, typ, name in cols:
            if tid in by_id:
                by_id[tid].columns[cid] = (name, typ)
        return {t.name: t for t in by_id.values()}

    def _raw(self, number: int) -> bytes:
        self.f.seek((number + 1) * self.page_size)
        return self.f.read(self.page_size)

    # ---- rows ----
    def rows(self, table: str, want: set[str] | None = None):
        """Each row as {column: value}. Numbers and dates come back as numbers (a date is an
        OLE automation date), everything else as bytes. A null column is left out; a value
        that could not be read is None."""
        t = self.tables.get(table)
        if t is None:
            return
        fixed = [(cid, name, struct.Struct(_FIXED[typ][1]) if _FIXED[typ][1] else None, off, _FIXED[typ][0])
                 for cid, name, typ, off in t.layout() if want is None or name in want]
        others = {cid: name for cid, (name, _t) in t.columns.items()
                  if cid > 127 and (want is None or name in want)}
        for rec in self.records(t.root, t.objid):
            try:
                last_fixed, last_var, vstart = struct.unpack_from("<BBH", rec, 0)
                nulls = vstart - (last_fixed + 7) // 8
                row = {}
                for cid, name, st, off, size in fixed:
                    if cid > last_fixed:
                        break
                    bit = cid - 1
                    if rec[nulls + (bit >> 3)] >> (bit & 7) & 1:
                        continue
                    row[name] = st.unpack_from(rec, off)[0] if st else rec[off:off + size]
                if others:
                    self._variable(rec, last_var, vstart, others, row)
            except (struct.error, IndexError):
                self.problems += 1
                continue
            yield row

    def _variable(self, rec: bytes, last_var: int, vstart: int, names: dict[int, str], row: dict) -> None:
        count = max(0, last_var - 127)
        at, prev = vstart + 2 * count, 0
        for i in range(count):
            end = struct.unpack_from("<H", rec, vstart + 2 * i)[0]
            if not end & 0x8000 and 128 + i in names:
                row[names[128 + i]] = rec[at + prev:at + end]
            prev = end & 0x7FFF
        tagged = rec[at + prev:]
        if len(tagged) < 4:
            return
        mask = 0x7FFF if self.large else 0x1FFF
        first = struct.unpack_from("<H", tagged, 2)[0] & mask
        fields = [struct.unpack_from("<HH", tagged, 4 * i) for i in range(first // 4)]
        for i, (fid, raw) in enumerate(fields):
            if fid not in names:
                continue
            start = raw & mask
            end = fields[i + 1][1] & mask if i + 1 < len(fields) else len(tagged)
            data = tagged[start:end]
            flag = 0
            if not self.large and raw & 0x2000:              # null
                continue
            if (self.large or raw & 0x4000) and data:
                flag, data = data[0], data[1:]
            if flag & 0x04 or flag & 0x18:                   # kept outside the record, or multi-valued
                row[names[fid]] = None
                continue
            if flag & 0x02:
                try:
                    data = decompress(data)
                except EseError:
                    row[names[fid]] = None
                    continue
            row[names[fid]] = data
