"""Several collections of one host, read as one host (plan, v3.3 item 4).

A second collection reaches further back, brings a memory check, or shows the host a week later. It is the same host, so
it must not count as another machine. What is joined, and how:

  * **Events** are records of one log. The same record read twice is one row, known by its log, its record number, its event
    ID and the time that the host wrote. A row without a record number (an older package) counts once when the other
    collection has a row with the same time, ID, account, program and command.
  * **State** (processes, services, accounts, files) is a picture of one moment. A row that both collections show is one row
    that names both. A row that changed is there twice, each with its own collection.
  * **What was read from a running host in one go** (memory, the lists that a reboot erases, the journal, the file scan) is
    judged for each collection by itself, because process numbers are given out again. The results stand side by side
    (`each`), and what one of them found is never taken away by a later one that found nothing.
  * **How far the logs reach**: an event ID counts as whole back to the older collection's beginning only when the two
    stretches touch. A gap between them is said.
  * **Clocks**: each collection measured the host's clock. A record is corrected by the first measurement after it was
    written. When the measurements differ, the difference goes into the tolerance and is said.

Every row says which collection it is from (`collection`, the time it was made). Each package keeps its own custody. A
name that belongs to two machines (the records name different domains) is never joined.
"""

from __future__ import annotations

import dataclasses
import functools
import json
import re
from collections import Counter

from . import timeutil
from .clock import corrected_evidence
from .loader import Evidence

KEY = "collection"
STATE = ("registry", "processes", "network", "users", "services", "drivers", "programs", "prefetch", "shimcache", "filesystem",
         "browser", "wmi", "tasks", "amcache", "srum", "transfer_tools")
LOGS = ("events", "sysmon")
SNAPSHOTS = ("file_scan", "volatile", "live_memory", "process_memory", "journal")
_UNREAD = ("denied", "locked", "failed", "skipped")
# the better a source was read, the further to the left
_BEST = ("read", "partial", "off", "absent", "denied", "locked", "failed", "skipped", "")


# ---------------------------------------------------------------- reading a joined host
def labels(row: dict) -> list[str]:
    """Which collections a row is from; [''] on a host that was collected once."""
    return str(row.get(KEY) or "").split(", ")


def seen_in(row: dict) -> str:
    """' (collected <when>)' for a line of evidence, or '' on a host that was collected once."""
    return f" (collected {row[KEY]})" if row.get(KEY) else ""


def package_of(ev, row: dict, default: str = "") -> str:
    """The package that a row was read from (for an event in both, the one its original log file is cited from)."""
    if not ev.collections:
        return default
    first = labels(row)[0]                  # a row that rests on both, or does not say, names both
    return next((c["package"] for c in ev.collections if c["label"] == first), "") or " and ".join(c["package"] for c in ev.collections)


def parent_finder(ev):
    """A function that gives a running process its parent, from the same collection only: numbers are given out again."""
    by = {(at, p.get("pid")): p for p in ev.processes for at in labels(p)}
    return lambda p: next((got for at in labels(p) if (got := by.get((at, p.get("ppid"))))), None)


_LABEL = re.compile(r"(?:, collected | \(collected )(?:(?:\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ|a time that was not recorded)(?: \(\d{1,4}\))?(?:, (?=[\da]))?){1,50}\)?")


def unlabeled(text: str, state: bool = True) -> str:
    """A line of evidence without the collection it is from. With `state` off only a log record loses it: the same record read again is
    nothing new, and a file or a setting that is still there at the next collection is."""
    return _LABEL.sub(lambda m: "" if state or m.group().startswith(",") else m.group(), text)


def _plain(row) -> str:
    return json.dumps({k: v for k, v in row.items() if k != KEY} if isinstance(row, dict) else row, sort_keys=True, default=str)


def _tagged(row, at: list[str]):
    if not isinstance(row, dict):
        return row
    out = {**row, KEY: ", ".join(dict.fromkeys(at))}
    if isinstance(row.get("evidence"), list):           # the line goes on into reports without its row
        out["evidence"] = [x if not isinstance(x, str) or ", collected " in x else f"{x} (collected {out[KEY]})" for x in row["evidence"]]
    return out


def _fold_rows(given: list[tuple[str, list]]) -> list:
    """Equal rows of several collections once, each with every collection it is from. What one collection has twice stays twice."""
    out, place = [], {}
    if any(isinstance(r, dict) and "statement" in r and isinstance(r.get("evidence"), list) for _, rows in given for r in rows):
        return _fold_items(given)
    for at, rows in given:
        seen: Counter = Counter()
        for r in rows:
            text = _plain(r)
            k = (text, seen[text])
            seen[text] += 1
            if k in place:
                place[k][1].append(at)
            else:
                place[k] = (len(out), [at])
                out.append(r)
    for i, at in place.values():
        out[i] = _tagged(out[i], at)
    return out


_WHOLE = {"complete", "wmi_compared", "confirmed"}      # true only when it holds for every collection


def _fold_items(given: list[tuple[str, list]]) -> list:
    """Findings and leads: the same statement from two collections is one item with the records of both."""
    out, place = [], {}
    for at, rows in given:
        for r in rows:
            k = tuple(str(r.get(f)) for f in ("kind", "level", "technique", "statement", "path"))
            mine = _tagged(r, [at])
            if k in place and at not in labels(have := out[place[k]]):
                lines = {unlabeled(x): None for x in have["evidence"] if ", collected " in x}      # a log line is in both, once
                have.update({f: [*have.get(f, []), *[x for x in mine.get(f) or [] if unlabeled(x) not in lines and x not in have.get(f, [])]] for f in ("evidence", "support") if isinstance(mine.get(f), list)},
                            **{KEY: f"{have[KEY]}, {at}"})
                continue
            place.setdefault(k, len(out))
            out.append(mine)
    return out


def _same_process(given: list[tuple[str, list]]) -> list:
    """A process that was still running at the second collection is one process, even when only one of them has its hash."""
    out, place = [], {}
    for at, rows in given:
        for r in rows:
            k = (str(r.get("pid")), str(r.get("created")), str(r.get("name")).lower())
            if r.get("created") and k in place and at not in place[k][1]:
                i, seen = place[k]
                out[i] = {**r, **{f: v for f, v in out[i].items() if v not in (None, "")}}
                seen.append(at)
            else:
                place[k if r.get("created") and k not in place else (len(out),)] = (len(out), [at])
                out.append(r)
    for i, seen in place.values():
        out[i] = _tagged(out[i], seen)
    return out


def fold(given: list[tuple[str, dict]]) -> dict:
    """Results of one shape from several collections, as one of that shape. Lists are put together, text that differs names
    its collection, a flag is set when one has it, and a number is the largest one: two pictures of one host are never added up."""
    out: dict = {}
    for k in dict.fromkeys(k for _, r in given for k in r):
        have = [(at, r[k]) for at, r in given if k in r]
        values = [v for _, v in have]
        real = [v for v in values if v not in (None, "", [], {})]
        if any(isinstance(v, list) for v in real):
            out[k] = _fold_rows([(at, v) for at, v in have if isinstance(v, list)])
        elif any(isinstance(v, dict) for v in real):
            out[k] = fold([(at, v) for at, v in have if isinstance(v, dict)])
        elif all(isinstance(v, bool) for v in values):
            out[k] = all(values) if k in _WHOLE else any(values)
        elif all(isinstance(v, (int, float)) for v in values):
            out[k] = max(values)
        elif len({str(v) for v in real}) <= 1:
            out[k] = real[0] if real else values[0]
        elif all(timeutil.parse(v) for v in real):
            out[k] = real[-1]
        else:
            out[k] = " ".join(f"Collection of {at}: {v}" for at, v in have if v not in (None, "", [], {}))
    # a count that counted one of the lists counts it here too
    for k, v in out.items():
        if type(v) is int:
            same = next((n for n, rows in out.items() if isinstance(rows, list) and all(isinstance(r.get(n), list) and len(r[n]) == r.get(k) for _, r in given)
                         and (k == "count" and n == "items" or k == f"{n}_count" or k == f"{n.rstrip('s')}_count")), None)
            if same:
                out[k] = len(out[same])
    return out


def _one_act(given: list[tuple[str, dict]], same) -> list[tuple[str, dict]]:
    """What two collections both saw is one item: the one with more behind it, with the other's statement beside it."""
    best: dict = {}
    for at, r in given:
        for i in r["items"]:
            if (k := same(i)) is not None:
                best.setdefault(k, []).append((at, i))
    gone, more = set(), {}
    for rows in best.values():
        rows.sort(key=lambda x: (x[1]["level"] != "finding", -int(x[1].get("files") or 0)))
        (_, top), *rest = rows
        rest = [(at, i) for at, i in rest if i["statement"] != top["statement"]]
        gone |= {id(i) for _, i in rest}
        more[id(top)] = [f"{i['statement'].rstrip('.')} (collected {at})" for at, i in rest]
    out = []
    for at, r in given:
        items = [{**i, "support": [*i.get("support", []), *more[id(i)]]} if more.get(id(i)) else i for i in r["items"] if id(i) not in gone]
        out.append((at, {**r, "items": items, **{k: [i for i in items if i["level"] == v] for k, v in (("findings", "finding"), ("leads", "lead")) if isinstance(r.get(k), list)}}))
    return out


def each(*needs: str, same=None):
    """For a tool that reads one picture of the running host: run it for each collection that has one of `needs`, and put the
    results side by side. `same` gives the key of what is one act, whichever collection saw it. On a host that was collected once, nothing changes."""
    def wrap(tool):
        @functools.wraps(tool)
        def run(ev, *args, **kwargs):
            if len(getattr(ev, "parts", None) or []) < 2:
                return tool(ev, *args, **kwargs)
            have = [p for p in ev.parts if any(getattr(p, n, None) for n in needs)] if needs else ev.parts
            if not have:                                # none has it: the newest says why
                return tool(ev.parts[-1], *args, **kwargs)
            got = [(p.label, tool(p, *args, **kwargs)) for p in have]
            if same:
                got = _one_act(got, same)
            out = fold(got)
            if "quiet" in out:                          # nothing found is said only when no collection found something
                out["quiet"] = out["quiet"] if all(r.get("quiet") for _, r in got) else ""
            return {**out, "collections": [at for at, _ in got]}
        return run
    return wrap


# ---------------------------------------------------------------- joining
def only_the_name(a: dict, b: dict) -> bool:
    """Nothing but the host's name says that two packages are from one machine: they do not both name one domain."""
    x, y = (str((m.get("host") or {}).get("domain") or "").strip().lower() for m in (a, b))
    return not x or x != y or x == "workgroup"


def another_machine(a: dict, b: dict) -> str:
    """Why two packages with one host name are not from one machine, or ''."""
    for k, what in (("domain", "domain"), ("netbios_domain", "domain")):
        x, y = (str((m.get("host") or {}).get(k) or "").strip().lower() for m in (a, b))
        if x and y and x != y:
            return f"one says it is in the {what} {x}, the other in {y}"
    return ""


def _label(manifest: dict, taken: set) -> str:
    when = timeutil.parse((manifest.get("collected_at") or (manifest.get("host") or {}).get("collected_at")))
    text = when.strftime("%Y-%m-%dT%H:%M:%SZ") if when else "a time that was not recorded"
    n, out = 2, text
    while out in taken:
        out, n = f"{text} ({n})", n + 1
    taken.add(out)
    return out


def _host_time(part) -> str:
    """When a collection was made, by the host's own clock: its records were read from then on."""
    own = str((part["manifest"].get("host") or {}).get("collected_at") or "")
    if timeutil.parse(own):
        return own
    at = str(part["manifest"].get("collected_at") or "")
    return timeutil.shift(at, int(part["clock"].get("applied_seconds") or 0)) if timeutil.parse(at) else ""


_ABOUT = {KEY, "record_id", "source", "source_file", "source_sha256", "reproduce", "ts", "ts_host", "channel"}


def _moment(ts) -> str:
    """One time in one form, however many digits it was written with."""
    d = timeutil.parse(ts)
    return d.isoformat() if d else str(ts or "")


def _loose(r: dict) -> tuple:
    """Everything a record says, for a record without a number."""
    return (_moment(r.get("ts")), frozenset((k, str(v)) for k, v in r.items() if k not in _ABOUT and v not in (None, "", [], {})))


def _join_log(parts: list[dict], name: str) -> tuple[list[dict], int]:
    """One log's rows from every collection, each record once, with the number of records whose number was given out twice."""
    kept: list[dict] = []                               # [row, labels]
    exact: dict[tuple, int] = {}
    loose: dict[tuple, list[int]] = {}
    bare: list[bool] = []                               # is this row without a number?
    numbers: dict[tuple, tuple] = {}
    listed: set = set()
    twice, seen_before = 0, False
    for part in parts:
        used: set[int] = set()
        past: dict[tuple, int] = {}                     # how many of a key's rows this collection has gone through
        mine: list[tuple] = []
        for r in getattr(part["ev"], name):
            rid, where = r.get("record_id"), str(r.get("channel") or "").lower()
            numbered = rid not in (None, "")
            at = None
            if numbered:
                me = (str(r.get("event_id")), _moment(r.get("ts")))
                at = exact.get((where, rid, *me))
                old = numbers.get((where, rid))
                if at is None and old and old != me:
                    twice += 1
            if at is None and seen_before:              # one of the two has no number: known by what it says
                key = _loose(r)
                rows, n = loose.get(key, []), past.get(key, 0)
                while n < len(rows) and (rows[n] in used or numbered and not bare[rows[n]]):
                    n += 1
                past[key] = n
                at = rows[n] if n < len(rows) else None
            if at is None:
                kept.append([r, [part["label"]]])
                bare.append(not numbered)
                mine.append((len(kept) - 1, r))
                continue
            used.add(at)
            have, where_from = kept[at]
            # the copy whose original log file is in a package is the better reference
            better = bool(r.get("source_file")) and not have.get("source_file") or numbered and have.get("record_id") in (None, "")
            kept[at] = [r, [part["label"], *where_from]] if better else [have, [*where_from, part["label"]]]
            if better:
                bare[at] = not numbered
                mine.append((at, r))
        seen_before = True
        for i, r in mine:                               # only now: two equal rows inside one collection are two records
            if r.get("record_id") not in (None, ""):
                k = (str(r.get("channel") or "").lower(), r["record_id"])
                me = (str(r.get("event_id")), _moment(r.get("ts")))
                exact[(*k, *me)] = i
                numbers[k] = me
            if (i, key := _loose(r)) not in listed:
                listed.add((i, key))
                loose.setdefault(key, []).append(i)
    out = []
    for r, at in kept:
        row = _tagged(r, at)
        if row.get("source"):                           # two packages have a file of the same name
            row["source"] = f"{row['source']}, collected {at[0]}"
        out.append(row)
    return out, twice


def _measurement(parts: list[dict]):
    """For a time that the host wrote: the clock measurement that corrects it."""
    known = [(timeutil.key(_host_time(p)), p["clock"]) for p in parts if p["clock"].get("measured")]
    if not known:
        return lambda ts: parts[-1]["clock"]
    return lambda ts: next((c for at, c in known if timeutil.key(ts) <= at), known[-1][1])


def _joined_clock(parts: list[dict]) -> dict:
    known = [p for p in parts if p["clock"].get("measured")]
    if not known:
        return parts[-1]["clock"]
    newest, offs = known[-1]["clock"], [p["clock"]["offset_seconds"] for p in known]
    apart = max(offs) - min(offs)
    if len(known) < 2:
        return newest
    out = {**newest, "tolerance_seconds": round(max(p["clock"]["tolerance_seconds"] for p in known) + apart, 6),
           "measurements": [{KEY: p["label"], "offset_seconds": p["clock"]["offset_seconds"], "applied_seconds": p["clock"]["applied_seconds"]} for p in known],
           "apart_seconds": round(apart, 6)}
    if not out["applied_seconds"]:                      # one of them was corrected, so the host counts as corrected
        out["applied_seconds"] = next((p["clock"]["applied_seconds"] for p in reversed(known) if p["clock"]["applied_seconds"]), 0)
    return out


def _back_to(row: dict) -> str:
    return str((row.get("window_start") if row.get("complete", True) else row.get("complete_since")) or "")


def _begins(row: dict, cover: dict) -> str:
    """From when on an event ID was read whole. A window can ask for more days than the log still holds, so the log's own oldest record counts; without it,
    the oldest one that was read."""
    from .coverage import held_from
    said, held = _back_to(row), held_from(cover, row)
    return max((t for t in (said, str(held or "")) if timeutil.parse(t)), key=timeutil.key, default="")


def _whole_number(v) -> int:
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


def _join_reach(parts: list[dict], events: list[dict], sysmon: list[dict]) -> tuple[list[dict], list[str]]:
    """The coverage rows of the event IDs, joined, and a sentence for each stretch of time that no collection read whole.

    A collection read an event ID whole from `_begins` to the time it was made. Two such stretches are one only when the later begins
    before the earlier ends. What the newest collection did not read ends with the last one that did (`complete_until`)."""
    rows: dict[tuple, list] = {}
    for part in parts:
        listed = (part["ev"].coverage or {}).get("events")
        for r in listed if isinstance(listed, list) else []:
            if isinstance(r, dict):
                rows.setdefault((str(r.get("log") or "").lower(), str(r.get("event_id"))), []).append((part, r))
    have = Counter((str(e.get("channel") or "").lower(), str(e.get("event_id"))) for e in events)
    for e in sysmon:
        have[("sysmon", str(e.get("event_id")))] += 1
    out, notes, gaps, ends = [], [], {}, {}
    for (log, eid), given in rows.items():
        # a second pass that failed takes nothing from what the first one read in full
        read = [(p, r) for p, r in given if not r.get("error") and str(r.get("state") or "read") not in _UNREAD or _whole_number(r.get("read")) and timeutil.parse(r.get("complete_since"))]
        if not read:
            out.append(dict(given[-1][1]))
            continue
        part, best = read[-1]
        whole, start, broken = dict(best), _begins(best, part["ev"].coverage), False
        for older, r in reversed(read[:-1]):
            begun, end = _begins(r, older["ev"].coverage), _host_time(older)
            if not (timeutil.parse(start) and timeutil.parse(end)) or timeutil.key(end) < timeutil.key(start):
                gaps.setdefault((older["label"], end, start), []).append(eid)
                broken = True
                break                                   # what lies before a gap does not touch what lies behind it
            if timeutil.parse(begun) and timeutil.key(begun) < timeutil.key(start):
                whole, start = dict(r), begun
        whole["begins"] = start
        if broken:                                      # older rows are there, and not in full: nothing may be read out of their rhythm
            whole["whole_from"] = start
        whole["kept"] = have.get(("sysmon" if "sysmon" in log else log, eid)) or _whole_number(whole.get("kept"))
        whole["read"] = max(_whole_number(whole.get("read")), whole["kept"])
        if part is not parts[-1]:                       # the newest collection could not read it, or did not ask for it
            last = next((r for p, r in given if p is parts[-1]), None)
            why = str(last.get("error") or last.get("state")) if last else "it was not read there"
            whole.update(complete_until=_host_time(part), state="partial", note=" ".join(x for x in (str(whole.get("note") or ""), f"The collection of {parts[-1]['label']} has none: {why}.") if x))
            ends.setdefault((part["label"], why), []).append(eid)
        out.append(whole)
    for (label, end, now), ids in gaps.items():
        notes.append(f"Event{'s' if len(ids) > 1 else ''} {', '.join(ids)}: the collection of {label} ends at {end or 'a time that was not recorded'}, and the later one is whole only from {now or 'a time that was not recorded'}. "
                     "What happened between them may be missing, so these records count as whole only from the later time.")
    for (label, why), ids in ends.items():
        notes.append(f"Event{'s' if len(ids) > 1 else ''} {', '.join(ids)}: read last in the collection of {label}, not in the newest ({why}). What happened after it is not known, and none found there is not a clean result.")
    return out, notes


def _join_sources(parts: list[dict]) -> list[dict]:
    """What happened to each source: the best reading counts, and what another collection could not read is said beside it. When the
    newest one that tried was refused, the source was read in part: nothing found later is not a clean result."""
    from .coverage import source_rows
    by: dict[tuple, list] = {}
    for part in parts:
        for r in source_rows(part["ev"]):
            by.setdefault((str(r.get("source")), str(r.get("location"))), []).append((part["label"], r))
    out = []
    for given in by.values():
        rank = [(_BEST.index(s) if (s := str(r.get("state") or "")) in _BEST else 1, -n) for n, (_, r) in enumerate(given)]
        n = rank.index(min(rank))
        label, best = given[n]
        tried = [r for _, r in given if r.get("state") != "skipped"]
        if best.get("state") == "read" and tried[-1].get("state") in ("denied", "locked", "failed"):
            best = {**best, "state": "partial"}         # what is there now could not be looked at
        rest = [f"collection of {at}: {r.get('state')}" + (f" ({str(r.get('detail')).rstrip('.')})" if r.get("detail") else "") for i, (at, r) in enumerate(given) if i != n and r.get("state") != given[n][1].get("state")]
        out.append({**best, KEY: ", ".join(at for at, r in given if r.get("state") == given[n][1].get("state")),
                    "detail": "; ".join(x for x in (str(best.get("detail") or "").rstrip("."), *rest) if x)})
    return out


def _join_srum(rows: list[dict]) -> list[dict]:
    """One SRUM record once. A program's own totals belong to their period: they stay apart, each with its own, unless one period lies in the other."""
    out: list[dict] = []
    net: dict[tuple, dict] = {}
    use: dict[tuple, list[dict]] = {}
    for r in rows:
        k = (r.get("path"), r.get("program"), r.get("sid"))
        if r.get("kind") == "network":
            have = net.get((*k, r.get("ts")))
            if have is None:
                net[(*k, r.get("ts"))] = r = dict(r)
                out.append(r)
                continue
            have.update({f: max(_whole_number(have.get(f)), _whole_number(r.get(f))) for f in ("bytes_sent", "bytes_received")}, **{KEY: ", ".join(dict.fromkeys([*labels(have), *labels(r)]))})
            continue
        span = lambda x: (timeutil.key(x.get("first")), timeutil.key(x.get("last")))       # noqa: E731
        mine = use.setdefault(k, [])
        around = next((h for h in mine if span(h)[0] <= span(r)[0] and span(r)[1] <= span(h)[1]), None)
        if around:
            continue
        for h in [h for h in mine if span(r)[0] <= span(h)[0] and span(h)[1] <= span(r)[1]]:
            mine.remove(h)
            out[:] = [x for x in out if x is not h]
        mine.append(r)
        out.append(r)
    return out


def _join_names(parts: list[dict], attr: str) -> dict:
    """A DHCP or DNS server's log: its weekly files are written over, so an older collection holds days that are gone."""
    given = [(p["label"], getattr(p["done"], attr)) for p in parts if getattr(p["done"], attr)]
    if len(given) < 2:
        return given[0][1] if given else {}
    newest, rows, place = given[-1][1], [], {}
    for _, g in given:
        for r in g.get("rows", []):
            k = tuple(str(r.get(f)) for f in (("client", "name", "file", "written") if attr == "dns_server" else sorted(set(r) - {"line"})))
            if k in place:
                if attr == "dns_server" and (r.get("count") or 0) > (rows[place[k]].get("count") or 0):
                    rows[place[k]] = r
                continue
            place[k] = len(rows)
            rows.append(r)
    if all(timeutil.parse(r.get("ts") or r.get("first")) for r in rows):
        rows.sort(key=lambda r: timeutil.key(r.get("ts") or r.get("first")))
    days = {_plain(d): d for _, g in given for d in g.get("days", [])}
    return {**{k: v for k, v in newest.items() if k != "_index"}, "rows": rows, "files": list(dict.fromkeys(f for _, g in given for f in g.get("files", []))),
            "confirmed": all(g.get("confirmed") for _, g in given), "cut": sum(int(g.get("cut") or 0) for _, g in given),
            "unread": [x for _, g in given for x in (g.get("unread") or [])] if isinstance(newest.get("unread"), list) else newest.get("unread"),
            "days": sorted(days.values(), key=lambda d: timeutil.key(d.get("at")))}


def join(parts: list[dict]) -> tuple[Evidence, dict, list[str]]:
    """`parts`: {"ev" (as the host wrote it), "manifest", "clock", "custody", "package"} for each collection of one host.
    Returns the joined evidence on the case's clock, its clock, and what has to be said about it."""
    parts = sorted(parts, key=lambda p: (timeutil.key(p["manifest"].get("collected_at")), str(p["package"])))
    taken: set = set()
    for p in parts:
        p["label"] = _label(p["manifest"], taken)
    newest, pick = parts[-1], _measurement(parts)
    logs, notes = {}, []
    for name in LOGS:
        rows, twice = _join_log(parts, name)
        groups: dict[int, list] = {}
        for i, r in enumerate(rows):                    # each record by the measurement that followed it
            c = pick(r.get("ts"))
            groups.setdefault(id(c), [c, []])[1].append(i)
        order = [None] * len(rows)
        for c, at in groups.values():
            for i, r in zip(at, getattr(corrected_evidence(Evidence(**{name: [rows[i] for i in at]}), c), name)):
                order[i] = r
        logs[name] = order
        if twice:
            notes.append(f"{newest['ev'].host}: {twice} record number(s) of {'Sysmon' if name == 'sysmon' else 'its event logs'} stand for different records in its collections. A log was started again in between, or the system was "
                         "installed anew. Both records are kept, and the collection beside a number says which one it is.")
    for p in parts:
        p["used"] = p["clock"] if p["clock"].get("measured") else pick(_host_time(p))
        p["done"] = corrected_evidence(p["ev"], p["used"])
    reach, gaps = _join_reach(parts, logs["events"], logs["sysmon"])
    notes += [f"{newest['ev'].host}: {g}" for g in gaps]
    cover = {**(newest["ev"].coverage or {}), "events": reach, "sources": _join_sources(parts)}
    if any("sysmon_present" in (p["ev"].coverage or {}) for p in parts):
        cover["sysmon_present"] = any((p["ev"].coverage or {}).get("sysmon_present") for p in parts)

    state = {}
    for name in STATE:                                  # equal as the host wrote them; then on the case's clock, by the first collection that has the row
        rows = _same_process([(p["label"], p["ev"].processes) for p in parts]) if name == "processes" else _fold_rows([(p["label"], getattr(p["ev"], name)) for p in parts])
        for p in parts:
            at = [i for i, r in enumerate(rows) if isinstance(r, dict) and labels(r)[0] == p["label"]]
            for i, r in zip(at, getattr(corrected_evidence(Evidence(**{name: [rows[i] for i in at]}), p["used"]), name)):
                rows[i] = r
        state[name] = _join_srum(rows) if name == "srum" else rows
    whole = {"file_scan": fold([(p["label"], p["done"].file_scan) for p in parts if p["done"].file_scan])}
    for name in SNAPSHOTS[1:]:                          # judged one by one; here only for "is there one"
        whole[name] = next((getattr(p["done"], name) for p in reversed(parts) if getattr(p["done"], name)), {})
    views = []
    for p in parts:
        own = {**cover, **{k: v for k, v in (p["ev"].coverage or {}).items() if k not in ("events", "sysmon_present")}}
        views.append(dataclasses.replace(p["done"], events=logs["events"], sysmon=logs["sysmon"], coverage=own, label=p["label"]))
    about = {}
    for p in parts:                                     # a file that could be read once was read
        for k, v in (p["ev"].parsed_files or {}).items():
            if v.get("parsed") or not (about.get(k) or {}).get("parsed"):
                about[k] = v
    ev = dataclasses.replace(
        newest["done"], **logs, **state, **whole, coverage=cover, parts=views, parsed_files=about,
        dhcp=_join_names(parts, "dhcp"), dns_server=_join_names(parts, "dns_server"),
        memory=next((p["done"].memory for p in reversed(parts) if p["done"].memory), {}),
        memory_capture=next((p["done"].memory_capture for p in reversed(parts) if p["done"].memory_capture), {}),
        raw_logs=[_tagged(r, [p["label"]]) for p in parts for r in p["ev"].raw_logs],
        raw_files=[_tagged(r, [p["label"]]) for p in parts for r in p["ev"].raw_files],
        collection_warnings=[f"{w} (collection of {p['label']})" for p in parts for w in p["ev"].collection_warnings],
        host_meta={**newest["done"].host_meta, "ips": list(dict.fromkeys(str(i) for p in reversed(parts) if isinstance(ips := p["done"].host_meta.get("ips"), list) for i in ips))},
        collections=[{"label": p["label"], "package": str(p["package"]), "collected_at": str(p["manifest"].get("collected_at") or ""), "days": (p["ev"].coverage or {}).get("window_days"),
                      "events": len(p["ev"].events), "sysmon": len(p["ev"].sysmon)} for p in parts])
    return ev, _joined_clock(parts), notes
