"""Further back in time (plan, v3.3 item 5): which hosts are worth collecting once more because their logs were read only from a
point after the attack began there, and with what settings.

Three things can stop a reading too early, and only two of them can be helped:

  window   the collection asked for too few days. More days bring more.
  cap      a busy log held more records than were kept in full. A higher number brings more.
  gone     the host's own log begins later. It was written over or cleared, and a new collection cannot bring it back.

Nothing here contacts anything or changes a finding. `Invoke-AfaSweep.ps1` reads the answer in `targets.json` and holds each
machine against the scope and the exclusions before it goes there.
"""

from __future__ import annotations

from datetime import timedelta

from . import coverage as _coverage
from . import timeutil

# the records that carry a story: logons, started programs, services, tasks. The same event numbers in Sysmon's log are its own.
KEY = {(4624, False): "logons", (4688, False): "started programs", (7045, False): "installed services", (1, True): "started programs (Sysmon)"}
EARLIER = 2                 # days before the attack shows: its beginning moves back when older records are read
ROOM = 1.25                 # more records than the last reading counted, because the window grows
MOST_EVENTS = 1_000_000     # of each kind, the same limit as on the page
WINDOW, CAP, GONE = "window", "cap", "gone"


def key_rows(ev) -> list[dict]:
    """The coverage rows of those records that could be read at all."""
    return [r for r in _coverage.event_rows(ev) if (r["event_id"], "sysmon" in str(r["log"]).lower()) in KEY and not r["error"]]


def _held_from(ev, log: str) -> str:
    """The oldest record that the host's own log still had at the newest collection ('' when it was not noted)."""
    row = next((x for x in (ev.coverage or {}).get("logs") or [] if isinstance(x, dict) and str(x.get("log") or "").lower() == log.lower()), {})
    return str(row.get("oldest_record") or "") if timeutil.parse(row.get("oldest_record")) else ""


def late(ev, start: str) -> list[dict]:
    """The records that were read whole only from a time after `start`: {what, begins, why, read}."""
    out, at = [], timeutil.key(start)
    for r in key_rows(ev):
        held = _held_from(ev, str(r["log"]))
        begins = r["begins"] or max((t for t in (r["complete_back_to"], held or r["oldest_read"]) if timeutil.parse(t)), key=timeutil.key, default="")
        if not begins or timeutil.key(begins) < at:
            continue
        window = r["window_start"] if timeutil.parse(r["window_start"]) else ""
        # a log whose own beginning was not noted, read for a window that covers the attack, and with nothing before it: it holds no more
        gone = timeutil.key(held) >= at if held else bool(window) and timeutil.key(window) < at and bool(timeutil.parse(r["oldest_read"])) and timeutil.key(r["oldest_read"]) >= at
        why = GONE if gone else CAP if window and timeutil.key(window) < at else WINDOW
        out.append({"what": KEY[(r["event_id"], "sysmon" in str(r["log"]).lower())], "begins": begins, "why": why, "read": r["read"], "capped": not r["complete"]})
    return out


def _day(ts: str, back: int) -> str:
    try:
        return (timeutil.parse(ts) - timedelta(days=back)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except OverflowError:
        return ""


def again(case) -> dict:
    """{"again": hosts that a new collection could complete, with the time to read from and how many records of each kind to keep,
    "cannot": hosts whose own logs begin later}. Only hosts where the attack shows, and only while asking for more than was asked before."""
    more, cannot = [], []
    for h in case.campaign["hosts"]:
        if not h["compromised"] or not timeutil.parse(h["attack_start"]):
            continue
        ev, start = case.evidence[h["host"]], h["attack_start"]
        short = late(ev, start)
        helped = [x for x in short if x["why"] != GONE]
        if lost := [x for x in short if x["why"] == GONE]:
            cannot.append({"host": h["host"], "reason": f"its log of {' and of '.join(x['what'] for x in lost)} itself begins later than the attack there ({start}), so a new collection cannot bring more. Older records are only in a backup or in a central log store"})
        since = _day(start, EARLIER)
        if not helped or not since:
            continue
        window = _coverage.window(ev)
        had = window["max_events"] if type(window["max_events"]) is int else 0
        wanted = max((x["read"] for x in helped if x["capped"]), default=0)
        # the count was made for a shorter window: a longer one holds more in proportion
        days = window["days"] if type(window["days"]) is int and window["days"] > 0 else 0
        made = timeutil.parse(str(ev.host_meta.get("collected_at") or "") or (h["manifest"].get("collected_at") or ""))
        asked = max(1.0, (made - timeutil.parse(since)).total_seconds() / 86400 / days) if made and days else 1.0
        events = min(MOST_EVENTS, max(had, int(wanted * ROOM * asked))) if wanted else had
        if all(x["why"] == CAP for x in helped) and events <= had:
            cannot.append({"host": h["host"], "reason": f"its log holds more records than {MOST_EVENTS:,} of one kind, which is the most a collection keeps"})
            continue
        more.append({"host": h["host"], "target": str((ev.collection or {}).get("target") or "") or h["host"], "since": since, "max_events": events, "attack_start": start, "collections": max(1, len(ev.collections)),
                     "reason": f"the attack shows there from {start}, and " + ", ".join(f"{x['what']} were read whole only from {x['begins']}" for x in helped)})
    return {"again": more, "cannot": cannot}

