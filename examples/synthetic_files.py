"""Writers for the two binary files the collector copies: a registry hive (Amcache.hve) and
an ESE database (SRUDB.dat). They build small, entirely synthetic files with the layout the
real ones have, for the tests and the sample case. Nothing here comes from a real host.

The readers in afa/regf.py and afa/ese.py are also checked against real files on every
Windows run of the collector (.github/workflows/collector-live.yml), so an error shared by
a writer and its reader does not pass unnoticed.
"""

from __future__ import annotations

import struct
from datetime import datetime, timezone

PAGE = 4096


def filetime(iso: str) -> int:
    d = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    return int((d - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds()) * 10_000_000


def ole(iso: str) -> float:
    d = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    return (d - datetime(1899, 12, 30, tzinfo=timezone.utc)).total_seconds() / 86400


# --------------------------------------------------------------------------
# registry hive
# --------------------------------------------------------------------------
def build_hive(tree: dict, seq: tuple[int, int] = (7, 7)) -> bytes:
    """tree: {"name", "time" (ISO), "values": {name: str | int | bytes}, "keys": [tree, ...]}"""
    cells = bytearray(b"\0" * 32)                    # the first bin's header

    def cell(body: bytes) -> int:
        size = (len(body) + 4 + 7) & ~7
        off = len(cells)
        cells.extend(struct.pack("<i", -size) + body.ljust(size - 4, b"\0"))
        return off

    def value(name: str, v) -> int:
        if isinstance(v, int):
            data, kind = struct.pack("<I", v), 4
        elif isinstance(v, str):
            data, kind = v.encode("utf-16-le") + b"\0\0", 1
        else:
            data, kind = v, 3
        if len(data) <= 4:
            size, where = len(data) | 0x80000000, int.from_bytes(data.ljust(4, b"\0"), "little")
        else:
            size, where = len(data), cell(data)
        raw = name.encode("latin-1")
        return cell(struct.pack("<2sHIIIHH", b"vk", len(raw), size, where, kind, 1, 0) + raw)

    def key(k: dict) -> int:
        subs = [key(s) for s in k.get("keys", [])]
        vals = [value(n, v) for n, v in k.get("values", {}).items()]
        sub_list = cell(struct.pack("<2sH", b"lh", len(subs)) + b"".join(
            struct.pack("<II", o, 0) for o in subs)) if subs else 0xFFFFFFFF
        val_list = cell(struct.pack(f"<{len(vals)}I", *vals)) if vals else 0xFFFFFFFF
        raw = k["name"].encode("latin-1")
        body = struct.pack("<2sHQIIIIIIIIIIIIIIIHH", b"nk", 0x20,
                           filetime(k.get("time", "2026-05-01T00:00:00Z")), 0, 0, len(subs), 0, sub_list,
                           0xFFFFFFFF, len(vals), val_list, 0xFFFFFFFF, 0xFFFFFFFF, 0, 0, 0, 0, 0, len(raw), 0)
        return cell(body + raw)

    root = key(tree)
    size = (len(cells) + 4095) & ~4095
    left = size - len(cells)
    if left:
        cells.extend(struct.pack("<i", left).ljust(left, b"\0"))
    cells[0:32] = struct.pack("<4sIIIIQI", b"hbin", 0, size, 0, 0, 0, 0)
    return seal_hive(bytearray(4096) + cells, root, size, seq)


def seal_hive(data: bytearray, root: int, size: int, seq: tuple[int, int]) -> bytes:
    data[0:48] = struct.pack("<4sIIQIIIIIII", b"regf", seq[0], seq[1], 0, 1, 5, 0, 1, root, size, 1)
    x = 0
    for (w,) in struct.iter_unpack("<I", bytes(data[:508])):
        x ^= w
    data[508:512] = struct.pack("<I", x or 1)
    return bytes(data)


def build_log(entries: list[tuple[int, int, list[tuple[int, bytes]]]], checksum) -> bytes:
    """A transaction log: [(sequence, hive bins size, [(offset, bytes), ...]), ...].
    `checksum` is the reader's Marvin32, which is itself checked against real logs."""
    out = bytearray(b"regf".ljust(512, b"\0"))
    for seq, bins, writes in entries:
        body = b"".join(struct.pack("<II", o, len(b)) for o, b in writes) + b"".join(b for _, b in writes)
        size = (40 + len(body) + 511) & ~511
        body = body.ljust(size - 40, b"\0")
        head = struct.pack("<4sIIIIIQ", b"HvLE", size, 0, seq, bins, len(writes), checksum(body))
        out += head + struct.pack("<Q", checksum(head)) + body
    return bytes(out)


def _file_id(sha1: str) -> str:
    return "0000" + sha1.lower() if sha1 else ""


def build_amcache(files: list[dict], drivers: list[dict] | None = None, seq: tuple[int, int] = (7, 7)) -> bytes:
    """files / drivers: {"path", "sha1", "time", "size", "publisher", "signed", "service"}"""
    app = [{"name": f"{f['path'].split(chr(92))[-1].lower()}|{i:016x}", "time": f["time"], "values": {
        "LowerCaseLongPath": f["path"].lower(), "Name": f["path"].split("\\")[-1],
        "FileId": _file_id(f.get("sha1", "")), "Size": int(f.get("size", 0)),
        "Publisher": f.get("publisher", ""), "ProductName": f.get("product", ""),
        "LinkDate": "03/14/2026 08:00:00"}} for i, f in enumerate(files)]
    drv = [{"name": d["path"].lower().replace("\\", "/"), "time": d["time"], "values": {
        "DriverName": d["path"].split("\\")[-1], "DriverId": _file_id(d.get("sha1", "")),
        "DriverSigned": d.get("signed", "1"), "Service": d.get("service", ""),
        "DriverCompany": d.get("publisher", "")}} for d in drivers or []]
    return build_hive({"name": "{11517b7c-e79d-4e20-961b-75a811715add}", "keys": [{"name": "Root", "keys": [
        {"name": "InventoryApplicationFile", "keys": app}, {"name": "InventoryDriverBinary", "keys": drv}]}]}, seq)


def build_shimcache(paths: list[tuple[str, str]]) -> bytes:
    """The AppCompatCache value of Windows 10 / Server 2016 and later: [(path, last modified ISO)]"""
    out = bytearray(struct.pack("<I", 0x34).ljust(0x34, b"\0"))
    for path, mod in paths:
        raw = path.encode("utf-16-le")
        body = struct.pack("<H", len(raw)) + raw + struct.pack("<QI", filetime(mod), 0)
        out += struct.pack("<4sII", b"10ts", 0, len(body)) + body
    return bytes(out)


# --------------------------------------------------------------------------
# ESE database
# --------------------------------------------------------------------------
_SIZE = {1: 1, 2: 1, 3: 2, 4: 4, 8: 8, 15: 8, 16: 16, 17: 2}
_FMT = {1: "<B", 2: "<B", 3: "<h", 4: "<i", 8: "<d", 15: "<q", 17: "<H"}


def _record(columns: list[tuple[int, str, int]], row: dict) -> bytes:
    """One record: fixed columns, then variable, then tagged (id 256 and up)."""
    fixed = [c for c in columns if c[0] <= 127]
    last = max((c[0] for c in fixed), default=0)
    data, nulls = b"", 0
    for cid, name, typ in fixed:
        v = row.get(name)
        if v is None:
            nulls |= 1 << (cid - 1)
            data += b"\0" * _SIZE[typ]
        else:
            data += v if typ == 16 else struct.pack(_FMT[typ], v)
    data += nulls.to_bytes((last + 7) // 8, "little")
    var = [c for c in columns if 128 <= c[0] < 256]
    vstart = 4 + len(data)
    ends, blob = b"", b""
    for _cid, name, _typ in var:
        v = row.get(name)
        if v is not None:
            blob += v
        ends += struct.pack("<H", len(blob) | (0x8000 if v is None else 0))
    tagged = [(cid, row[name]) for cid, name, _ in columns if cid >= 256 and row.get(name) is not None]
    tag_head, tag_data = b"", b""
    for cid, v in tagged:
        flags = 0
        if isinstance(v, tuple):                       # (extended flags, bytes): compressed or long values
            flags, v = 0x4000, bytes((v[0],)) + v[1]
        tag_head += struct.pack("<HH", cid, (4 * len(tagged) + len(tag_data)) | flags)
        tag_data += v
    return struct.pack("<BBH", last, 127 + len(var), vstart) + data + ends + blob + tag_head + tag_data


def _page(objid: int, flags: int, entries: list[bytes], tag_flags: dict[int, int] | None = None) -> bytes:
    p = bytearray(PAGE)
    struct.pack_into("<I", p, 24, objid)
    struct.pack_into("<HI", p, 34, len(entries) + 1, flags)
    pos, tags = 0, []
    for i, e in enumerate([b"\0" * 16] + entries):
        if 40 + pos + len(e) > PAGE - 4 * (len(entries) + 1):
            raise ValueError("page is full")
        p[40 + pos:40 + pos + len(e)] = e
        tags.append((len(e), pos | ((tag_flags or {}).get(i - 1, 0) << 13)))
        pos += len(e)
    for i, (size, off) in enumerate(tags):
        struct.pack_into("<HH", p, PAGE - 4 * (i + 1), size, off)
    return bytes(p)


def _node(key: int, data: bytes) -> bytes:
    return struct.pack("<H", 4) + key.to_bytes(4, "big") + data


def build_ese(tables: dict[str, tuple[list[tuple[int, str, int]], list[dict]]], state: int = 3,
              deleted: dict[str, set[int]] | None = None) -> bytes:
    """tables: name -> (columns [(id, name, type)], rows). state 3 = clean, 2 = dirty shutdown.
    `deleted` marks row numbers of a table as deleted but still on the page."""
    pages: dict[int, bytes] = {}
    next_page = 10
    catalog: list[bytes] = []
    cat_cols = [(1, "ObjidTable", 4), (2, "Type", 3), (3, "Id", 4), (4, "ColtypOrPgnoFDP", 4),
                (5, "SpaceUsage", 4), (6, "Flags", 4), (7, "PagesOrLocale", 4), (128, "Name", 10)]

    def cat(**row) -> None:
        catalog.append(_record(cat_cols, {"SpaceUsage": 0, "Flags": 0, "PagesOrLocale": 0, **row}))

    for objid, (name, (columns, rows)) in enumerate(tables.items(), start=20):
        root, next_page = next_page, next_page + 1
        cat(ObjidTable=objid, Type=1, Id=objid, ColtypOrPgnoFDP=root, Name=name.encode())
        for cid, col, typ in columns:
            cat(ObjidTable=objid, Type=2, Id=cid, ColtypOrPgnoFDP=typ, Name=col.encode())
        gone = (deleted or {}).get(name, set())
        nodes = [(_node(i + 1, _record(columns, r)), i in gone) for i, r in enumerate(rows)]
        leaves: list[list[tuple[bytes, bool]]] = [[]]
        for n in nodes:
            if sum(len(b) + 4 for b, _ in leaves[-1]) + len(n[0]) + 4 > PAGE - 200:
                leaves.append([])
            leaves[-1].append(n)

        def leaf(group, flags):
            return _page(objid, flags, [b for b, _ in group], {i: 2 for i, (_, g) in enumerate(group) if g})
        if len(leaves) == 1:
            pages[root] = leaf(leaves[0], 0x1 | 0x2)
        else:
            kids = []
            for group in leaves:
                pages[next_page] = leaf(group, 0x2)
                kids.append(_node(len(kids) + 1, struct.pack("<I", next_page)))
                next_page += 1
            pages[root] = _page(objid, 0x1 | 0x4, kids)
    groups: list[list[bytes]] = [[]]
    for i, rec in enumerate(catalog):
        node = _node(i + 1, rec)
        if sum(len(b) + 4 for b in groups[-1]) + len(node) + 4 > PAGE - 200:
            groups.append([])
        groups[-1].append(node)
    if len(groups) == 1:
        pages[4] = _page(2, 0x1 | 0x2, groups[0])
    else:
        kids = []
        for g in groups:
            pages[next_page] = _page(2, 0x2, g)
            kids.append(_node(len(kids) + 1, struct.pack("<I", next_page)))
            next_page += 1
        pages[4] = _page(2, 0x1 | 0x4, kids)
    head = bytearray(PAGE)
    struct.pack_into("<III", head, 4, 0x89ABCDEF, 0x620, 0)
    struct.pack_into("<I", head, 52, state)
    struct.pack_into("<II", head, 232, 0xB4, PAGE)
    out = bytes(head) * 2
    for n in range(1, next_page):
        out += pages.get(n, bytes(PAGE))
    return out


_MAP = [(1, "IdType", 2), (2, "IdIndex", 4), (256, "IdBlob", 11)]
_NET = [(1, "AutoIncId", 4), (2, "TimeStamp", 8), (3, "AppId", 4), (4, "UserId", 4), (5, "InterfaceLuid", 15),
        (6, "L2ProfileId", 4), (7, "L2ProfileFlags", 4), (8, "BytesSent", 15), (9, "BytesRecvd", 15)]
_USE = [(1, "AutoIncId", 4), (2, "TimeStamp", 8), (3, "AppId", 4), (4, "UserId", 4),
        (5, "ForegroundCycleTime", 15), (6, "BackgroundCycleTime", 15), (7, "FaceTime", 15),
        (8, "ForegroundContextSwitches", 4), (9, "BackgroundContextSwitches", 4),
        (10, "ForegroundBytesRead", 15), (11, "ForegroundBytesWritten", 15),
        (12, "BackgroundBytesRead", 15), (13, "BackgroundBytesWritten", 15)]


def sid_bytes(sid: str) -> bytes:
    parts = sid.split("-")
    subs = [int(x) for x in parts[3:]]
    return bytes((int(parts[1]), len(subs))) + int(parts[2]).to_bytes(6, "big") + struct.pack(f"<{len(subs)}I", *subs)


def build_srum(network: list[dict] | None, usage: list[dict], state: int = 3) -> bytes:
    """network rows: {"ts", "app", "sid", "sent", "received"[, "luid"]}; usage rows: {"ts", "app",
    "sid"[, "read", "written"]}. network=None builds a server whose SRUM has no network table."""
    ids: dict[tuple[int, str], int] = {}

    def idx(kind: int, text: str) -> int:
        return ids.setdefault((kind, text), len(ids) + 1)

    net = [{"AutoIncId": i + 1, "TimeStamp": ole(r["ts"]), "AppId": idx(0, r["app"]), "UserId": idx(3, r["sid"]),
            "InterfaceLuid": r.get("luid", 1689399632855040), "L2ProfileId": 0, "L2ProfileFlags": 0,
            "BytesSent": r["sent"], "BytesRecvd": r["received"]} for i, r in enumerate(network or [])]
    use = [{"AutoIncId": i + 1, "TimeStamp": ole(r["ts"]), "AppId": idx(0, r["app"]), "UserId": idx(3, r["sid"]),
            "BackgroundCycleTime": 1000, "BackgroundBytesRead": r.get("read", 0),
            "BackgroundBytesWritten": r.get("written", 0)} for i, r in enumerate(usage)]
    maps = [{"IdType": k, "IdIndex": n, "IdBlob": sid_bytes(t) if k == 3 else t.encode("utf-16-le") + b"\0\0"}
            for (k, t), n in ids.items()]
    tables = {"SruDbIdMapTable": (_MAP, maps), "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}": (_USE, use)}
    if network is not None:
        tables["{973F5D5C-1D90-4944-BE8E-24B94231A174}"] = (_NET, net)
    return build_ese(tables, state)


# ---- the change journal (USN_RECORD_V2), as the collector saves it ----
USN = {"create": 0x100, "delete": 0x200, "extend": 0x2, "overwrite": 0x1, "old": 0x1000, "new": 0x2000, "close": 0x80000000}


def build_usn(rows: list[dict]) -> bytes:
    """Records one after the other. A row: name, ref and parent as (number, sequence), and with `ts` (ISO, UTC) also reason (keys of USN) and usn. Without `ts` it is a folder of the folder list."""
    from datetime import datetime, timezone
    out = b""
    for r in rows:
        raw = r["name"].encode("utf-16-le")
        when = 0
        if r.get("ts"):
            when = int((datetime.fromisoformat(r["ts"].replace("Z", "+00:00")) - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds()) * 10_000_000 + 1234567
        size = (60 + len(raw) + 7) & ~7
        number = lambda x: x[0] | x[1] << 48     # noqa: E731
        out += (struct.pack("<IHHQQqqIIIIHH", size, 2, 0, number(r["ref"]), number(r["parent"]), r.get("usn", 0), when, sum(USN[k] for k in r.get("reason", ())), 0, 0, 0x10 if r.get("folder") else 0x20, len(raw), 60) + raw).ljust(size, b"\0")
    return out
