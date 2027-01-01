"""What the event-log collection actually reached — so a quiet result is read right.

The collector (2.3+) reads each event ID on its own over a time window, newest first,
keeping the newest `MaxEvents` in full. Past that it keeps the first event of each
combination (for a logon: the account, its domain, the logon type, the source and the
authentication package) and counts the repeats. It records all of that in the package's
`coverage.json`, which this module reads.

Why it matters: a busy host (a domain controller writes thousands of 4624s an hour) used
to fill the old flat 2,000-event cap with a few hours of logons, so "no logon from X" might
only mean the window never reached X. Coverage turns that into a stated fact — "4624 is
complete back to 2026-05-02T06:10:00Z; before that only the first logon of each account
and source was kept" — instead of a silent gap. It never changes a finding; it qualifies
one, the same way the clock block qualifies cross-host order.

Deterministic and dependency-free; a package without coverage.json (collector < 2.3, or
your own exports) reads as "coverage not recorded", and nothing downstream breaks.
"""

from __future__ import annotations

from . import timeutil

# event IDs an investigator most often asks "did we reach far enough?" about
_LOGON_IDS = {4624, 4625}
NO_LOG = "log not found on this host"          # the collector's own words for a log that is not there


def _num(v):
    try:
        return None if v in (None, "") else int(v)
    except (TypeError, ValueError):
        return None


def has_coverage(ev) -> bool:
    return bool(getattr(ev, "coverage", None) and ev.coverage.get("events"))


def window(ev) -> dict:
    """The requested collection window: {days, start, max_events} ('' when absent)."""
    c = getattr(ev, "coverage", None) or {}
    return {"days": c.get("window_days"), "start": c.get("window_start") or "",
            "max_events": c.get("max_events")}


def _complete_back_to(row: dict) -> str:
    """How far back this event ID is fully covered, as written ('' if unknown)."""
    if row.get("complete"):
        return row.get("window_start") or ""
    # the oldest event kept in full is the complete-since point
    return row.get("complete_since") or ""


def held_from(cover: dict, row: dict) -> str:
    """The oldest record that the host's own log still had, as the collection noted it. Without that note: the oldest one of any kind that was read
    from this log, because a rare kind of record says nothing about how far the log goes back."""
    log = str(row.get("log") or "").lower()
    logs, events = (v if isinstance(v := cover.get(k), list) else [] for k in ("logs", "events"))
    noted = next((x.get("oldest_record") for x in logs if isinstance(x, dict) and str(x.get("log") or "").lower() == log), "")
    if timeutil.parse(noted):
        return str(noted)
    return timeutil.earliest(str(r.get("oldest_read") or "") for r in events if isinstance(r, dict) and str(r.get("log") or "").lower() == log)


def event_rows(ev) -> list[dict]:
    """Per event ID: whether the window was fully read, and where full coverage stopped.

    Each row: log, event_id, complete (bool), complete_back_to, kept, read,
    first_of_combination, repeats_not_kept, capped (bool), note, error.
    """
    c = getattr(ev, "coverage", None) or {}
    out = []
    rows = c.get("events") if isinstance(c.get("events"), list) else []
    for r in [r for r in rows if isinstance(r, dict) and type(r.get("event_id")) in (int, str)]:
        capped = not r.get("complete", True) and bool(r.get("first_of_combination")
                                                       or r.get("repeats_not_kept"))
        out.append({
            "log": r.get("log", ""), "event_id": r.get("event_id"),
            "complete": bool(r.get("complete", True)),
            "complete_back_to": _complete_back_to(r),
            "kept": _num(r.get("kept")) or 0, "read": _num(r.get("read")) or 0,
            "first_of_combination": _num(r.get("first_of_combination")) or 0,
            "repeats_not_kept": _num(r.get("repeats_not_kept")) or 0,
            "computer_accounts_counted": _num(r.get("computer_accounts_counted")) or 0,
            "window_start": r.get("window_start") or "",
            "oldest_read": r.get("oldest_read") or "",
            "begins": r.get("begins") or "", "whole_from": r.get("whole_from") or "", "complete_until": r.get("complete_until") or "",
            "capped": capped, "note": str(r.get("note") or ""), "error": str(r.get("error") or ""), "state": str(r.get("state") or ""),
            "repeats": r.get("repeats") or [],
        })
    return out


# ---- what happened to each source (collector 2.9+) ----
# "not collected" is this module's own word for a package that says nothing about a source.
NOT_COLLECTED = "not collected"
UNREAD_STATES = ("denied", "locked", "failed", "skipped", NOT_COLLECTED)
_STATE_TEXT = {
    "denied": "was refused to the collector",
    "locked": "was locked by another process and could not be copied",
    "failed": "could not be read",
    "skipped": "was not copied, because the collection ran with -NoRawLogs",
    NOT_COLLECTED: "was not collected (a collector before 2.9, or your own exports)",
}


def source_rows(ev) -> list[dict]:
    """Every source the collector recorded a state for: source, location, state, count, detail.

    The state is written on the host. When the copy then failed on its way back, or arrived
    and could not be parsed, the source was not read after all, and its row says so here."""
    rows = [dict(r) for r in ((getattr(ev, "coverage", None) or {}).get("sources") or []) if isinstance(r, dict)]
    if getattr(ev, "collections", None):        # joined from several collections, each settled by its own files
        return rows
    lost = {str(f.get("path", "")).lower(): str(f["error"]) for f in getattr(ev, "raw_files", None) or []
            if f.get("error") and f.get("path")}
    for r in rows:
        if r.get("state") != "read":
            continue
        parsed = (getattr(ev, "parsed_files", None) or {}).get(str(r.get("source"))) or {}
        why = lost.get(str(r.get("location", "")).lower())
        if why:
            r.update(state="failed", count=0, detail=f"read on the host, but the copy did not arrive: {why}")
        elif parsed and not parsed.get("parsed"):
            r.update(state="failed", detail=f"collected, but it could not be parsed: {parsed.get('error', '')}")
    return rows


def source_state(ev, source: str) -> str:
    """One source's state: read, partial, off, absent, denied, locked, failed or skipped, or
    'not collected' when the package says nothing. The worst answer wins when a source has
    several places (a listing refused in one folder is not a clean listing)."""
    states = [str(r.get("state") or "") for r in source_rows(ev) if r.get("source") == source]
    if not states:
        return NOT_COLLECTED
    if len(set(states)) == 1:
        return states[0]
    real = [s for s in states if s != "absent"]
    return real[0] if len(set(real)) == 1 else "partial"


def source_note(ev, source: str, label: str) -> str:
    """One sentence for a source with nothing to show: why, and that it is not a clean result.
    '' when the source was read (then nothing found means nothing there)."""
    state = source_state(ev, source)
    detail = "; ".join(dict.fromkeys(str(r.get("detail") or "").rstrip(".") for r in source_rows(ev)
                                     if r.get("source") == source and r.get("detail")))
    if state == "off":
        return f"{label} is off on this host, so it cannot show whether a program ran" + (f" ({detail})." if detail else ".")
    if state == "absent":
        return f"{label} does not exist on this host" + (f" ({detail})." if detail else ".")
    if state in _STATE_TEXT:
        why = f" ({detail})" if detail else ""
        return f"{label} {_STATE_TEXT[state]}{why}: nothing found here is not a clean result."
    if state == "partial":
        return f"{label} was read only in part ({detail or 'some items were refused'})."
    return ""


def unread_sources(ev) -> list[dict]:
    """The sources a responder must not read as clean: refused, locked, failed, partly read."""
    return [r for r in source_rows(ev) if r.get("state") in ("denied", "locked", "failed", "partial")]


def source_notes(ev) -> list[str]:
    """One line per source that was refused, locked, failed or read only in part."""
    out = []
    for r in unread_sources(ev):
        words = {"denied": "access was refused", "locked": "locked by another process", "failed": "could not be read",
                 "partial": "read only in part"}[r["state"]]
        detail = str(r.get("detail") or "").strip().rstrip(".")
        out.append(f"{r.get('source')} ({r.get('location')}): {words}{' - ' + detail if detail else ''}. "
                   "Nothing found there is not a clean result.")
    return out


def describe_event(row: dict) -> str:
    """One plain sentence about how far one event ID's collection reached, and where it ends when the newest collection has none."""
    if row.get("complete_until"):
        return f"{describe_event({**row, 'complete_until': ''})} Nothing after {row['complete_until']} was read."
    log, eid = row.get("log", ""), row.get("event_id")
    if row.get("error") and row["error"] != NO_LOG:
        return f"Event {eid} ({log}): could not be read — {row['error']}."
    if row["error"] == NO_LOG:
        return f"Event {eid} ({log}): this log does not exist on the host."
    if not row["capped"]:
        back = row.get("complete_back_to") or row.get("window_start")
        when = f" back to {back}" if back else ""
        return (f"Event {eid} ({log}): complete for the lookback period{when} — "
                f"{row['kept']} event(s), none truncated.")
    back = row["complete_back_to"] or "the start of the kept events"
    extra = (f" Before that, the first of each combination was kept and "
             f"{row['repeats_not_kept']} repeat(s) were counted, not kept"
             if row["repeats_not_kept"] else
             f" Before that, {row['first_of_combination']} earlier event(s) were kept as the "
             f"first of their combination")
    return (f"Event {eid} ({log}): complete back to {back} "
            f"({row['kept']} kept of {row['read']} found).{extra}.")


def reaches_back_to(ev, event_id: int) -> str:
    """The time an event ID is fully covered back to, '' if unknown/uncapped-whole-window."""
    for r in event_rows(ev):
        if r["event_id"] == event_id:
            return r["complete_back_to"] if r["capped"] else (r.get("window_start") or "")
    return ""


def logon_summary(ev) -> dict:
    """Logon coverage (4624/4625): did the window reach a given earlier time, and which
    account/source combinations were seen only as counted repeats, not kept in full."""
    rows = [r for r in event_rows(ev) if r["event_id"] in _LOGON_IDS]
    capped = [r for r in rows if r["capped"]]
    combos = []
    for r in rows:
        for c in r.get("repeats", []):
            combos.append({"event_id": r["event_id"], **c})
    combos.sort(key=lambda c: -(c.get("count") or 0))
    return {"rows": rows, "capped": capped,
            "complete": not capped,
            # the latest complete-back-to across the logon IDs: before it, logon data is partial
            "partial_before": timeutil.earliest([r["complete_back_to"] for r in capped
                                                 if r["complete_back_to"]]) if capped else "",
            "counted_combinations": combos[:50]}


def notes(ev) -> list[str]:
    """Case-level notes about reach: only the event IDs the window did not fully cover."""
    if not has_coverage(ev):
        return []
    out = []
    w = window(ev)
    for r in event_rows(ev):
        if r["capped"]:
            out.append(describe_event(r))
    if out:
        days = w.get("days")
        head = (f"The lookback period was {days} day(s). Some event IDs had more events in it than "
                f"the limit for each event ID ({w.get('max_events')}), so they are truncated: complete only "
                f"back to the times below, not for the whole lookback period:")
        return [head] + out
    return []
