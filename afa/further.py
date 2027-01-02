"""Further back in time (plan, v3.3 item 5): which hosts are worth collecting once more because their logs were read only from a
point after the attack began there, and with what settings.

Three things can stop a reading too early, and only two of them can be helped:

  window   the collection asked for too few days. More days bring more.
  cap      a busy log held more records than were kept in full. A higher number brings more.
  gone     the host's own log begins later. It was written over or cleared, and a new collection cannot bring it back.

The first record of an attack is not its beginning when it lies right behind the point from which the records were read: it may only
be the first one that was read. `near` says where that is so (less than QUIET days of whole records before it). The case says it about
patient zero, where the beginning of the intrusion is looked for. For patient zero and for a domain controller, which knows every logon of
the domain, `again` then asks for a collection as far back as one goes.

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
QUIET = 30                  # days of whole records before the attack's first one. With fewer, that one may only be the first that was read
LONGEST = 365               # days: the collector's own limit for -Days, and what "as far back as a collection goes" means
WINDOW, CAP, GONE = "window", "cap", "gone"


def _logs(ev) -> list:
    logs = (ev.coverage or {}).get("logs")
    return logs if isinstance(logs, list) else []


def _what(r: dict) -> str:
    return KEY.get((r["event_id"], "sysmon" in str(r["log"]).lower()), "")


def key_rows(ev) -> list[dict]:
    """The coverage rows of those records, without the logs that the host does not have. `unread` marks a row that brought nothing because of an error."""
    rows = [r for r in _coverage.event_rows(ev) if _what(r) and r["error"] != _coverage.NO_LOG and r["state"] != "absent"]
    return [{**r, "unread": bool(r["error"]) and not (r["read"] and timeutil.parse(r["complete_back_to"]))} for r in rows]


def _ahead(clock: dict, start: str) -> int:
    """How many seconds the host's clock was ahead of the case's when `start` was: coverage is written in the host's own time."""
    each = clock.get("measurements") or []
    m = next((x for x in each if timeutil.key(x["collection"]) >= timeutil.key(start)), each[-1] if each else clock)
    return int(m.get("applied_seconds") or 0) if clock.get("measured") else 0


def late(ev, start: str, clock: dict) -> list[dict]:
    """The records that were read whole only from a time after `start`: {what, begins, why, read, capped}. `start` and `begins` are on the case's clock."""
    out, at, off = [], timeutil.key(start), -_ahead(clock, start)
    noted = {str(x.get("log") or "").lower() for x in _logs(ev) if isinstance(x, dict) and timeutil.parse(x.get("oldest_record"))}
    for r in key_rows(ev):
        if r["unread"]:
            continue
        held = timeutil.shift(_coverage.held_from(ev.coverage, r), off)
        sure = str(r["log"]).lower() in noted or r["event_id"] in (4624, 4688, 1)       # a kind that is written all the time shows where its log begins
        back = timeutil.shift(r["complete_back_to"], off)
        begins = timeutil.shift(r["begins"], off) or max((t for t in (back, held if sure else "") if timeutil.parse(t)), key=timeutil.key, default="")
        if not begins or timeutil.key(begins) < at or not sure and r["complete"] and timeutil.key(back) < at:
            continue
        window = timeutil.shift(r["window_start"], off) if timeutil.parse(r["window_start"]) else ""
        gone = sure and bool(timeutil.parse(held)) and timeutil.key(held) >= at and (str(r["log"]).lower() in noted or bool(window) and timeutil.key(window) < at)
        why = GONE if gone else CAP if window and timeutil.key(window) < at else WINDOW
        out.append({"what": _what(r), "begins": begins, "why": why, "read": r["read"], "capped": not r["complete"]})
    return out


def near(ev, start: str, clock: dict) -> list[dict]:
    """The records that were read whole from before `start`, and from less than QUIET days before it: {what, begins, why, read, capped}.
    `why` says what ended the reading there: the days that were asked for, the number of records kept, or the host's own log."""
    out, at, off = [], timeutil.parse(start), -_ahead(clock, start)
    if not at:
        return out
    noted = {str(x.get("log") or "").lower() for x in _logs(ev) if isinstance(x, dict) and timeutil.parse(x.get("oldest_record"))}
    for r in key_rows(ev):
        if r["unread"]:
            continue
        held = timeutil.shift(_coverage.held_from(ev.coverage, r), off)
        sure = str(r["log"]).lower() in noted or r["event_id"] in (4624, 4688, 1)
        back = timeutil.shift(r["complete_back_to"], off)
        begins = timeutil.shift(r["begins"], off) or max((t for t in (back, held if sure else "") if timeutil.parse(t)), key=timeutil.key, default="")
        from_ = timeutil.parse(begins)
        if not from_ or from_ >= at or at - from_ >= timedelta(days=QUIET):
            continue
        window = timeutil.shift(r["window_start"], off) if timeutil.parse(r["window_start"]) else ""
        later = bool(window) and timeutil.key(window) < timeutil.key(begins)            # the reading begins behind what was asked for
        gone = sure and bool(timeutil.parse(held)) and timeutil.key(held) >= timeutil.key(begins) and (str(r["log"]).lower() in noted or later)
        out.append({"what": _what(r), "begins": begins, "why": GONE if gone else CAP if later else WINDOW, "read": r["read"], "capped": not r["complete"]})
    return out


def before_the_beginning(ev, start: str, clock: dict) -> dict:
    """How much whole reading lies before the first record of the attack, when that is less than QUIET days: {days, begins, kinds, more},
    else {}. `begins` is that of the kind of record with the least before it. `more`: a new collection could bring older records."""
    close = near(ev, start, clock)
    if not close:
        return {}
    last = max(close, key=lambda x: timeutil.key(x["begins"]))
    return {"days": int((timeutil.parse(start) - timeutil.parse(last["begins"])).total_seconds() // 86400), "begins": last["begins"],
            "kinds": list(dict.fromkeys(x["what"] for x in close)), "more": any(x["why"] != GONE for x in close)}


def days_text(n: int) -> str:
    return "less than a day" if n < 1 else "1 day" if n == 1 else f"{n} days"


def beginning_note(host: str, start: str, b: dict) -> str:
    """The sentence for a case's caveats: the first record on patient zero is not the beginning when too little was read before it."""
    return (f"{host} is patient zero, and the earliest attacker activity recorded there ({start}) has {days_text(b['days'])} of complete log coverage before it "
            f"({' and '.join(b['kinds'])}, complete from {b['begins']}). AFA looks for {QUIET} days, so this may only be the first record that was collected, and the intrusion may be older. "
            + ("Collect the host again with a longer lookback period to find out." if b["more"]
               else "The host's own log begins there, so older records exist only in a backup of the host or in a central log store (SIEM)."))


def key_host(case, h: dict) -> str:
    """Why this host is read as far back as a collection goes: the intrusion's beginning is looked for on patient zero, and a domain
    controller knows every logon of the domain. '' for any other host. The role is the one the host's own manifest gives."""
    if h["host"] == case.campaign.get("entry_host"):
        return "patient zero"
    return "domain controller" if (case.evidence[h["host"]].host_meta or {}).get("domain_role") in (4, 5) else ""


def unread(ev) -> list[str]:
    """Those records that this host has and that no collection could read, with the reason."""
    return [f"{_what(r)} ({r['error'].rstrip('.')})" for r in key_rows(ev) if r["unread"]]


def _day(ts: str, back: int) -> str:
    try:
        return (timeutil.parse(ts) - timedelta(days=back)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except OverflowError:
        return ""


def again(case) -> dict:
    """{"again": hosts that a new collection could complete, with the time to read from and how many records of each kind to keep,
    "cannot": hosts whose own logs begin later}. Only hosts where the attack shows, and only while asking for more than was asked before.
    Patient zero and a domain controller (`key`) are asked for as far back as a collection goes (`far`), and also when the attack's first
    record lies right behind the point from which their records were read (`near`)."""
    more, cannot = [], []
    for h in case.campaign["hosts"]:
        if not h["compromised"] or not timeutil.parse(h["attack_start"]):
            continue
        ev, start = case.evidence[h["host"]], h["attack_start"]
        short = late(ev, start, h["clock"])
        key = key_host(case, h)
        close = near(ev, start, h["clock"]) if key else []
        if closed := unread(ev):
            cannot.append({"host": h["host"], "reason": f"its records of {' and of '.join(closed)} could not be read. It takes an account that may read them"})
        helped = [x for x in short + close if x["why"] != GONE]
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
        made = timeutil.parse(h["manifest"].get("collected_at"))
        far = bool(key) and any(x["why"] == WINDOW for x in helped)      # more days bring more: then all the days a collection reads
        asked = max(1.0, (LONGEST if far else (made - timeutil.parse(since)).total_seconds() / 86400) / days) if made and days else 1.0
        events = min(MOST_EVENTS, max(had, int(wanted * ROOM * asked))) if wanted else had
        if far and days >= LONGEST and events <= had:
            if any(x["why"] == WINDOW for x in short):
                cannot.append({"host": h["host"], "reason": f"a collection reads {LONGEST} days back at most, it was read that far already, and the attack there ({start}) is older than what came back"})
            continue
        if all(x["why"] == CAP for x in helped) and events <= had:
            cannot.append({"host": h["host"], "reason": f"its log holds more records than {MOST_EVENTS:,} of one kind, which is the most a collection keeps"})
            continue
        more.append({"host": h["host"], "target": str((ev.collection or {}).get("target") or "") or h["host"], "since": since, "max_events": events, "days_before": days, "more_events": events > had, "domain": str((ev.host_meta or {}).get("domain") or ""), "ips": h["ips"], "attack_start": start, "collections": max(1, len(ev.collections)), "key": key, "far": far,
                     "reason": (f"the attack shows there from {start}, and " + ", ".join(f"{x['what']} were read whole only from {x['begins']}" for x in helped if x in short) if any(x in short for x in helped)
                                else f"its earliest attacker record ({start}) has less than {QUIET} days of complete logs before it (" + ", ".join(f"{x['what']} complete from {x['begins']}" for x in helped) + "), so the attack there may be older")
                               + (f". It is {'a ' if key != 'patient zero' else ''}{key}, so it is read as far back as a collection goes" if far else "")})
    return {"again": more, "cannot": cannot}

