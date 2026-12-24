"""Timestamps: parse, order and shift them without comparing text.

Evidence arrives with timestamps in several shapes. The collector writes UTC with
seven fractional digits ("2026-05-02T09:12:00.1234567Z"), process start times carry
the host's local offset ("2026-05-02T04:12:00.123-05:00"), exports are often whole
seconds, and some fields are blank. Compared as strings these misorder: "09:12:00Z"
sorts after "09:12:00.5Z", and a "-05:00" time sorts by its local hour. Anything that
orders events across artifacts or hosts goes through this module instead.

Deterministic and dependency-free; no clock is read here.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

_ISO = (r"(?P<date>\d{4}-\d{2}-\d{2})(?P<sep>[T ])(?P<time>\d{2}:\d{2}:\d{2})"
        r"(?P<frac>\.\d+)?(?P<zone>Z|[+-]\d{2}:?\d{2})?")
_ISO_FULL = re.compile(_ISO)
_ISO_ANY = re.compile(r"(?<!\d)" + _ISO + r"(?![\d:])")


def _from_match(m: re.Match) -> datetime:
    frac = m.group("frac") or ""
    micro = int((frac[1:] + "000000")[:6]) if frac else 0       # 7-digit Windows fractions too
    dt = datetime.strptime(f"{m.group('date')}T{m.group('time')}", "%Y-%m-%dT%H:%M:%S")
    dt = dt.replace(microsecond=micro)
    zone = m.group("zone")
    if zone and zone != "Z":
        sign = 1 if zone[0] == "+" else -1
        digits = zone[1:].replace(":", "")
        dt -= sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
    return dt.replace(tzinfo=timezone.utc)


def parse(value) -> datetime | None:
    """A timestamp string -> an aware UTC datetime; None for blanks and non-timestamps.

    A value with no zone is taken as UTC (ingest normalizes to UTC).
    """
    if value is None or value == "":
        return None
    m = _ISO_FULL.fullmatch(str(value).strip())
    try:
        return _from_match(m) if m else None
    except (ValueError, OverflowError):           # 13th month, or a zone that leads out of the calendar
        return None


def key(value) -> tuple:
    """Sort key: real times in time order, then anything unparseable (blanks last)."""
    dt = parse(value)
    if dt is not None:
        return (0, dt, "")
    return (1 if value else 2, datetime.min.replace(tzinfo=timezone.utc), str(value or ""))


def find_all(text: str) -> list[tuple[str, datetime]]:
    """Every ISO-8601 timestamp inside a free-text string, as (text, UTC datetime)."""
    return [(m.group(0), d) for m in _ISO_ANY.finditer(text or "") if (d := parse(m.group(0))) is not None]


def earliest(values) -> str:
    """The earliest parseable value, returned exactly as written ('' if none)."""
    timed = [(parse(v), v) for v in values if v]
    timed = [(d, v) for d, v in timed if d is not None]
    return min(timed, key=lambda x: x[0])[1] if timed else ""


def seconds_between(later, earlier) -> float | None:
    """later - earlier in seconds, or None if either is not a timestamp."""
    a, b = parse(later), parse(earlier)
    return None if a is None or b is None else (a - b).total_seconds()


def shift(value, seconds: int):
    """Move a timestamp by whole seconds, keeping its exact written form.

    The fractional digits and the zone suffix are carried over unchanged, so a
    corrected time still shows the precision the host recorded (the timestomp
    check reads those digits). Values that are not timestamps come back as-is.
    """
    if not seconds or not value:
        return value
    s = str(value).strip()
    m = _ISO_FULL.fullmatch(s)
    if not m:
        return value
    base = datetime.strptime(f"{m.group('date')}T{m.group('time')}", "%Y-%m-%dT%H:%M:%S")
    try:
        base += timedelta(seconds=int(seconds))
    except OverflowError:                       # the year 1 stays where it is
        return value
    return (base.strftime("%Y-%m-%d") + m.group("sep") + base.strftime("%H:%M:%S")
            + (m.group("frac") or "") + (m.group("zone") or ""))


def duration(seconds: float) -> str:
    """A signed-less, readable duration: '2s', '4m 12s', '1h 00m 07s', '0.018s'."""
    s = abs(float(seconds))
    if s < 1:
        return f"{s:.3f}".rstrip("0").rstrip(".") + "s" if s else "0s"
    if s < 10 and s != int(s):
        return f"{s:.1f}s"
    whole = int(round(s))
    h, rem = divmod(whole, 3600)
    m, sec = divmod(rem, 60)
    if h:
        return f"{h}h {m:02d}m {sec:02d}s"
    if m:
        return f"{m}m {sec:02d}s"
    return f"{sec}s"
