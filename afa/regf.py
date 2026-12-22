"""A small read-only reader for Windows registry hive files (regf), used for Amcache.hve.

Standard library only, so it runs on an isolated host. It reads the hive's bytes and never
writes. A hive copied from a running host is usually "dirty": the newest changes are still
in its transaction logs (Amcache.hve.LOG1 and .LOG2). `Hive(data, logs)` applies those log
entries to a copy in memory, in sequence order and only when their own checksums hold, and
says in `log_state` what it did. Damaged cells raise HiveError for that cell only; walking
code skips them and counts them.

Format reference: "Windows registry file format specification", Maxim Suhanov
(https://github.com/msuhanov/regf), which documents the base block, hive bins, cells and
the HvLE log entries with their Marvin32 checksums.
"""

from __future__ import annotations

import struct
from datetime import datetime, timedelta, timezone

_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
_M32 = 0xFFFFFFFF
_NONE = 0xFFFFFFFF
_BASE = 4096                       # hive bins start after the base block
_MARVIN_SEED = bytes.fromhex("C5554E7A884DEF82")
_BIG_DATA = 16344                  # a value larger than this is stored in segments
_MAX_HIVE = 512 * 1024 * 1024      # no log entry may grow a hive past this
_MAX_SUBKEYS = 1_000_000           # per key


class HiveError(ValueError):
    pass


def filetime(value: int) -> str:
    """A FILETIME (100 ns since 1601, UTC) as an ISO string with 7 digits; '' for none."""
    if not value or value >= 0x7FFFFFFFFFFFFFFF:
        return ""
    try:
        d = _EPOCH + timedelta(seconds=value // 10_000_000)
    except OverflowError:
        return ""
    return d.strftime("%Y-%m-%dT%H:%M:%S") + f".{value % 10_000_000:07d}Z"


def marvin32(data: bytes) -> int:
    """The Marvin32 checksum Windows puts on each transaction log entry."""
    lo, hi = struct.unpack("<II", _MARVIN_SEED)

    def mix(lo: int, hi: int) -> tuple[int, int]:
        hi ^= lo
        lo = (((lo << 20) | (lo >> 12)) + hi) & _M32
        hi = ((hi << 9) | (hi >> 23)) & _M32
        hi ^= lo
        lo = (((lo << 27) | (lo >> 5)) + hi) & _M32
        hi = ((hi << 19) | (hi >> 13)) & _M32
        return lo, hi

    n = len(data) & ~3
    for (w,) in struct.iter_unpack("<I", data[:n]):
        lo, hi = mix((lo + w) & _M32, hi)
    tail = data[n:] + b"\x80"
    lo, hi = mix((lo + int.from_bytes(tail.ljust(4, b"\0"), "little")) & _M32, hi)
    lo, hi = mix(lo, hi)
    return (hi << 32) | lo


def _header_checksum(base: bytes) -> int:
    x = 0
    for (w,) in struct.iter_unpack("<I", base[:508]):
        x ^= w
    return 0xFFFFFFFE if x == _NONE else (x or 1)


def log_entries(log: bytes) -> list[dict]:
    """The intact HvLE entries of one .LOG1/.LOG2 file, in file order. Reading stops at the
    first entry that is not whole: what follows it is left over from an earlier use."""
    out: list[dict] = []
    if len(log) < 512 or log[:4] != b"regf":
        return out
    pos = 512
    while pos + 40 <= len(log) and log[pos:pos + 4] == b"HvLE":
        size, _flags, seq, bins, pages = struct.unpack_from("<IIIII", log, pos + 4)
        h1, h2 = struct.unpack_from("<QQ", log, pos + 24)
        if size < 512 or size % 512 or pos + size > len(log):
            break
        entry = log[pos:pos + size]
        if marvin32(entry[:32]) != h2 or marvin32(entry[40:]) != h1:
            break
        writes, at = [], 40 + 8 * pages
        for i in range(pages):
            off, length = struct.unpack_from("<II", entry, 40 + 8 * i)
            writes.append((off, entry[at:at + length]))
            at += length
        out.append({"seq": seq, "bins_size": bins, "writes": writes})
        pos += size
    return out


class Hive:
    def __init__(self, data: bytes, logs: list[bytes] | None = None):
        if len(data) < _BASE + 32 or data[:4] != b"regf":
            raise HiveError("not a registry hive (no regf signature)")
        self.skipped = 0
        self.seq1, self.seq2 = struct.unpack_from("<II", data, 4)
        self.root_offset, self.bins_size = struct.unpack_from("<II", data, 36)
        intact = struct.unpack_from("<I", data, 508)[0] == _header_checksum(data)
        self.dirty = self.seq1 != self.seq2 or not intact
        self.applied = 0
        self.log_state = "the hive was clean; no transaction log was needed"
        if self.dirty:
            data = self._replay(data, logs or [])
        self.data = data

    def _replay(self, data: bytes, logs: list[bytes]) -> bytes:
        by_seq = {e["seq"]: e for log in logs for e in log_entries(log)}
        buf = bytearray(data)
        seq = self.seq2
        # the first entry to apply is the one the hive's secondary sequence number asks for
        if seq not in by_seq:
            later = sorted(s for s in by_seq if s > seq)
            seq = later[0] if later and later[0] == seq + 1 else seq
        while seq in by_seq:
            e = by_seq[seq]
            need = _BASE + e["bins_size"]
            if need > _MAX_HIVE or any(off + len(chunk) > e["bins_size"] for off, chunk in e["writes"]):
                break                              # the entry does not fit the hive it describes
            if len(buf) < need:
                buf.extend(b"\0" * (need - len(buf)))
            for off, chunk in e["writes"]:
                buf[_BASE + off:_BASE + off + len(chunk)] = chunk
            self.bins_size = e["bins_size"]
            self.applied += 1
            seq += 1
        if self.applied:
            self.log_state = f"the hive was in use; {self.applied} transaction log entries were applied"
        else:
            self.log_state = ("the hive was in use and no usable transaction log entry was found, so its "
                              "newest changes may be missing")
        return bytes(buf)

    # ---- cells ----
    def _cell(self, offset: int) -> bytes:
        at = _BASE + offset
        if offset == _NONE or at + 4 > len(self.data):
            raise HiveError("cell outside the hive")
        size = -struct.unpack_from("<i", self.data, at)[0]
        if size < 8 or at + size > len(self.data):
            raise HiveError("cell is free or damaged")
        return self.data[at + 4:at + size]

    def root(self) -> "Key":
        return Key(self, self.root_offset)

    def key(self, path: str) -> "Key | None":
        k: Key | None = self.root()
        for part in [p for p in path.split("\\") if p]:
            k = next((s for s in k.subkeys() if s.name.lower() == part.lower()), None)
            if k is None:
                return None
        return k


class Key:
    def __init__(self, hive: Hive, offset: int):
        self.hive = hive
        c = hive._cell(offset)
        if c[:2] != b"nk" or len(c) < 76:
            raise HiveError("not a key cell")
        flags = struct.unpack_from("<H", c, 2)[0]
        self.last_write = filetime(struct.unpack_from("<Q", c, 4)[0])
        self._n_sub = struct.unpack_from("<I", c, 20)[0]
        self._subs = struct.unpack_from("<I", c, 28)[0]
        self._n_val, self._vals = struct.unpack_from("<II", c, 36)
        n = struct.unpack_from("<H", c, 72)[0]
        raw = c[76:76 + n]
        self.name = raw.decode("latin-1") if flags & 0x20 else raw.decode("utf-16-le", "replace")

    def _offsets(self, offset: int, depth: int = 0, seen: set[int] | None = None) -> list[int]:
        seen = set() if seen is None else seen
        if offset in seen:
            raise HiveError("a subkey list is used twice")
        seen.add(offset)
        c = self.hive._cell(offset)
        sig, n = c[:2], struct.unpack_from("<H", c, 2)[0]
        if sig in (b"lf", b"lh"):
            return [struct.unpack_from("<I", c, 4 + 8 * i)[0] for i in range(min(n, (len(c) - 4) // 8))]
        if sig == b"li":
            return [struct.unpack_from("<I", c, 4 + 4 * i)[0] for i in range(min(n, (len(c) - 4) // 4))]
        if sig == b"ri" and depth < 2:
            out: list[int] = []
            for i in range(min(n, (len(c) - 4) // 4)):
                out += self._offsets(struct.unpack_from("<I", c, 4 + 4 * i)[0], depth + 1, seen)
                if len(out) > _MAX_SUBKEYS:
                    raise HiveError("too many subkeys")
            return out
        raise HiveError("not a subkey list")

    def subkeys(self) -> list["Key"]:
        if not self._n_sub or self._subs == _NONE:
            return []
        try:
            offsets = self._offsets(self._subs)
        except (HiveError, struct.error):
            self.hive.skipped += 1
            return []
        out = []
        for o in offsets:
            try:
                out.append(Key(self.hive, o))
            except (HiveError, struct.error):
                self.hive.skipped += 1
        return out

    def values(self) -> dict:
        """name -> value: str for the string types, int for numbers, list for REG_MULTI_SZ,
        bytes for everything else."""
        out: dict = {}
        if not self._n_val or self._vals == _NONE:
            return out
        try:
            lst = self.hive._cell(self._vals)
        except HiveError:
            self.hive.skipped += 1
            return out
        for i in range(min(self._n_val, len(lst) // 4, 4096)):
            try:
                name, val = self._value(struct.unpack_from("<I", lst, 4 * i)[0])
                out[name] = val
            except (HiveError, struct.error):
                self.hive.skipped += 1
        return out

    def _value(self, offset: int):
        c = self.hive._cell(offset)
        if c[:2] != b"vk":
            raise HiveError("not a value cell")
        n, size, data_off, kind, flags = struct.unpack_from("<HIIIH", c, 2)
        raw = c[20:20 + n]
        name = raw.decode("latin-1") if flags & 1 else raw.decode("utf-16-le", "replace")
        if size & 0x80000000:                                # up to 4 bytes sit in the cell itself
            data = c[8:8 + min(size & 0x7FFFFFFF, 4)]
        elif size == 0:
            data = b""
        else:
            data = self.hive._cell(data_off)
            if size > _BIG_DATA and data[:2] == b"db":
                count, seg_list = struct.unpack_from("<HI", data, 2)
                if count > size // _BIG_DATA + 1:
                    raise HiveError("a segmented value is damaged")
                segs = self.hive._cell(seg_list)
                data = b"".join(self.hive._cell(struct.unpack_from("<I", segs, 4 * i)[0])[:_BIG_DATA]
                                for i in range(count))
            data = data[:size]
        if kind in (1, 2, 6):
            return name, data.decode("utf-16-le", "replace").split("\0")[0]
        if kind == 7:
            return name, [s for s in data.decode("utf-16-le", "replace").split("\0") if s]
        if kind == 4 and len(data) >= 4:
            return name, int.from_bytes(data[:4], "little")
        if kind == 5 and len(data) >= 4:
            return name, int.from_bytes(data[:4], "big")
        if kind == 11 and len(data) >= 8:
            return name, int.from_bytes(data[:8], "little")
        return name, data
