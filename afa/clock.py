"""Host clocks: what the collector measured, and how a case corrects for it.

Each host stamps its own events with its own clock. A host whose clock drifted, or
was set to the wrong time zone, misorders a cross-host timeline even though every
timestamp was normalized to UTC at ingest. The collector (v2.2+) therefore measures
each host's clock against ONE reference at collection time and records it in the
manifest:

    "clock": {
      "method": "winrm-roundtrip",          # or "sntp"; "none" when not measured
      "reference": "OPS-WS-04 (collector workstation)",
      "offset_seconds": 3607.012,           # host clock minus reference: + means ahead
      "uncertainty_seconds": 0.018,         # half the best round trip
      "samples": 5,
      "measured_at": "2026-05-02T10:30:00Z" # reference time of the measurement
    }

A case subtracts each measured offset from every timestamp that host recorded, so all
hosts are ordered on the reference clock. The correction is applied in whole seconds:
the digits below a second stay exactly as the host wrote them (the timestomp check
reads them), and the sub-second remainder is added to the stated uncertainty.

The correction assumes the offset at collection is the offset the host had when it
recorded the events. That holds for a constant offset (a wrong time zone, a clock that
was never synchronized); it fails if the clock was re-synchronized in between. The
lateral-movement pairs (a 4648 on the source, the 4624 it caused on the destination)
check that assumption on the evidence itself: see afa/lateral.py.

A host with no measurement is used exactly as recorded, and the case says so.
"""

from __future__ import annotations

import dataclasses

from .timeutil import duration, shift

# every field, per artifact, that holds a time written by the host's clock
TIME_FIELDS: dict[str, tuple[str, ...]] = {
    "events": ("ts",),
    "processes": ("created",),
    "programs": ("first_run",),
    "prefetch": ("first_run", "last_run"),
    "shimcache": ("last_modified",),
    "filesystem": ("created", "modified", "mft_modified",
                   "fn_created", "fn_modified", "fn_record_change"),
    "browser": ("timestamp",),
    "users": ("last_logon",),
    "registry": ("last_write",),
    "amcache": ("recorded",),
    "srum": ("ts", "first", "last"),
    "sysmon": ("ts",),
}


# the file scan and the transfer tools' rows nest their times, so they are found by name
_NESTED_TIMES = {"created", "modified", "first_created", "last_created", "first_modified", "last_modified",
                 "read_at", "ts", "mft_modified", "fn_created", "fn_modified", "fn_record_change", "written", "file_created", "at"}


def _shift_nested(value, n: int):
    """A copy of a nested structure with every named time moved by n seconds."""
    if isinstance(value, list):
        return [_shift_nested(v, n) for v in value]
    if not isinstance(value, dict):
        return value
    out = {}
    for k, v in value.items():
        if k in _NESTED_TIMES and isinstance(v, str) and v:
            out[k] = shift(v, n)
        elif k == "minute" and isinstance(v, str) and len(v) == 17:
            out[k] = shift(v[:-1] + ":00Z", n)      # a one-minute bin; it no longer starts on a full minute
        else:
            out[k] = _shift_nested(v, n)
    return out


def _num(v) -> float | None:
    try:
        return None if v is None or v == "" else float(v)
    except (TypeError, ValueError):
        return None


def clock_info(manifest: dict | None) -> dict:
    """The manifest's clock block, validated, with the correction to apply."""
    c = (manifest or {}).get("clock") or {}
    offset = _num(c.get("offset_seconds"))
    unc = _num(c.get("uncertainty_seconds"))
    method = str(c.get("method") or "").strip().lower()
    base = {"time_source": c.get("time_source") or "", "last_sync": c.get("last_sync") or ""}
    if offset is None or method in ("", "none"):
        return {**base, "measured": False,
                "note": c.get("note") or "no clock measurement in the manifest"}
    applied = int(round(offset))
    residual = abs(offset - applied)
    return {
        **base, "measured": True, "method": method,
        "reference": c.get("reference") or "", "offset_seconds": offset,
        "uncertainty_seconds": unc if unc is not None else 0.0,
        "applied_seconds": applied, "residual_seconds": round(residual, 6),
        # how far apart two corrected times can be and still be in either order
        "tolerance_seconds": round((unc or 0.0) + residual, 6),
        "samples": c.get("samples"), "measured_at": c.get("measured_at") or "",
    }


def corrected_evidence(ev, info: dict):
    """A copy of the evidence with every host-clock time moved onto the reference.

    Events keep the host's original stamp in `ts_host` for provenance. Evidence
    with no measured offset (or a zero correction) is returned unchanged.
    """
    if not info.get("measured") or not info.get("applied_seconds"):
        return ev
    n = -int(info["applied_seconds"])
    changes = {}
    for attr, fields in TIME_FIELDS.items():
        rows = []
        for row in getattr(ev, attr):
            new = dict(row)
            for f in fields:
                if new.get(f):
                    new[f] = shift(new[f], n)
            if attr == "events" and row.get("ts"):
                new["ts_host"] = row["ts"]
            rows.append(new)
        changes[attr] = rows
    for attr in ("volatile", "file_scan", "transfer_tools", "live_memory", "process_memory", "journal", "dhcp"):
        changes[attr] = _shift_nested(getattr(ev, attr), n)
    if ev.dns_server:
        changes["dns_server"] = {**ev.dns_server, "rows": [{**r, "first": shift(r["first"], n), "last": shift(r["last"], n)} for r in ev.dns_server["rows"]], "days": _shift_nested(ev.dns_server["days"], n)}
    if (ev.memory or {}).get("rows"):           # an image's times are the host's own too
        changes["memory"] = {**ev.memory, "rows": {k: [{**r, **{f: shift(r[f], n) for f in ("Created", "Exit Time") if isinstance(r.get(f), str)}} for r in v] for k, v in ev.memory["rows"].items()}}
    if ev.memory_capture:
        c = ev.memory_capture
        changes["memory_capture"] = {**c, "started_at": shift(c["started_at"], n), "finished_at": shift(c["finished_at"], n), "tool": {k: shift(v, n) if k in ("started_at", "ended_at") else v for k, v in c["tool"].items()}}
    if (getattr(ev, "host_meta", None) or {}).get("boot_time"):
        changes["host_meta"] = {**ev.host_meta, "boot_time": shift(ev.host_meta["boot_time"], n)}
    return dataclasses.replace(ev, **changes)


def describe(host: str, info: dict) -> str:
    """One plain sentence: how this host's clock compared and what was done about it."""
    if not info.get("measured"):
        src = f" (its time source: {info['time_source']})" if info.get("time_source") else ""
        return (f"{host}'s clock offset was not measured at collection{src}; its times are "
                f"used as the host recorded them.")
    if info.get("apart_seconds", 0) >= 1:            # several collections, and the clock did not stay the same
        each = "; ".join(f"{duration(m['offset_seconds'])} {'ahead' if m['offset_seconds'] > 0 else 'behind'} at the collection of {m['collection']}" for m in info["measurements"])
        return (f"{host}'s clock was measured at each of its collections: {each}. Each record is corrected by the first measurement after it. "
                f"The clock moved by {duration(info['apart_seconds'])} in between, and it is not known when, so the order against other hosts is only that sure.")
    off = info["offset_seconds"]
    ref = info.get("reference") or "the reference clock"
    how = {"winrm-roundtrip": "over WinRM at collection",
           "sntp": "by an SNTP query at collection"}.get(info.get("method", ""), "at collection")
    unc = f", ±{duration(info['uncertainty_seconds'])}" if info.get("uncertainty_seconds") else ""
    if not info.get("applied_seconds"):
        return (f"{host}'s clock was within half a second of {ref} when measured {how} "
                f"({duration(off)} {'ahead' if off > 0 else 'behind'}{unc}); no correction needed.")
    direction = "ahead of" if off > 0 else "behind"
    return (f"{host}'s clock was {duration(off)} {direction} {ref} when measured {how}{unc}; "
            f"its times are corrected by {duration(info['applied_seconds'])}.")
