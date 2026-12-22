"""Hunting without a model: what stands out by its timing, its numbers or its command (v2.16).

The hunt starts from no indicator. It uses three of the four methods of model-assisted threat hunting
(PEAK, Splunk SURGe): time series, anomaly detection and clustering, as fixed rules over the case's
own records. Nothing is trained and nothing is carried from one case to the next: the same packages
always give the same answer.

  hunt_host   one host against its own history: SRUM's hours and the events of the collection window
  hunt_fleet  hosts of one role against each other, counted by frequency stacking's rules

Everything here is a LEAD. Nothing maps to ATT&CK or changes a verdict, the attack path or the host
order, and no lead seeds the sweep. An answer shows the value, what is usual on this host and what
its peers have, side by side: never a score or a probability. Every threshold is a constant below,
with its reason in docs/build-plan/decisions.md.
"""

from __future__ import annotations

import re
from collections import Counter
from datetime import timedelta
from statistics import median

from . import coverage as _coverage
from . import timeutil
from .findings import bare, cite, file_name, item, program
from .stacking import MIN_HOSTS, WIDE, _plural, level, role_of

MIN_TIMES = 12              # connections of one program to one place before their rhythm is judged
MIN_SPAN = 1800             # seconds they have to cover
MIN_GAP = 5                 # seconds; quicker ones are one busy exchange
MERGE = 2                   # seconds; connections this close together are one
STEADY = 0.2                # the gaps' median deviation, as a part of their median. A half that is random still fits, people do not
MIN_HOURS = 24              # hours SRUM has to cover before a host's own hours are judged
NEARLY = 0.9                # part of the hours in which a program sent something
FAR = 10                    # times the usual spread above the usual value
TIMES_MORE = 10             # and at least this many times the usual value
MIN_BYTES = 50 << 20        # an hour with less than 50 MiB is not a large transfer
MIN_SPREAD = 4              # hosts one account logged onto within an hour
MIN_FAILED = 20             # failed logons from one address within an hour
MIN_COMMANDS = 100          # recorded commands before one that ran once means anything
SHOWN, KEEP = 40, 300
TIMING, HOURS, BYTES, SPREAD, FAILED, COMMAND = ("steady connections", "sends in nearly every hour", "large transfer for this program", "one account on many hosts within an hour", "many failed logons from one address", "command seen once")
_NEEDS = {
    TIMING: ["what the program is and who installed it", "who owns the address"],
    HOURS: ["what the program is and who installed it", "where it sends to (SRUM does not say)"],
    BYTES: ["what was sent, and where to (SRUM does not say)", "whether a job was planned at that hour"],
    SPREAD: ["whether a person or a job used the account", "what it did on each host"],
    FAILED: ["what runs at that address", "whether one of the logons worked in the end"],
    COMMAND: ["who ran it and why"],
}
LIMITS = [
    "What stands out is not what is bad. Updaters, monitoring and backup keep to a schedule and move a lot of data.",
    "An attacker who acts like everyone else, on every host, does not stand out here.",
    "Sysmon and the event logs keep the newest records. On a busy host they can cover only the last hours.",
    "SRUM counts bytes per hour and program on any network, inside or outside, and names no destination.",
]
NO_PEERS = "No other host was compared, so this shows only what is unusual for this host itself."
_SYSTEM = {"svchost.exe", "lsass.exe", "services.exe", "rundll32.exe", "explorer.exe", "csrss.exe", "winlogon.exe", "smss.exe", "wininit.exe", "taskhostw.exe", "spoolsv.exe", "dllhost.exe", "conhost.exe", "cmd.exe", "powershell.exe"}


def _spread(values: list[float]) -> tuple[float, float]:
    """The usual value and how far values usually are from it: median and median absolute deviation."""
    m = median(values)
    return m, median(abs(v - m) for v in values)


def _far(value: float, others: list[float], least: float) -> bool:
    m, d = _spread(others)
    return value >= least and value > m + FAR * d and value >= TIMES_MORE * m


def _size(n: float) -> str:
    return f"{n / (1 << 30):,.1f} GiB" if n >= 1 << 30 else f"{n / (1 << 20):,.1f} MiB" if n >= 1 << 20 else f"{n / 1024:,.0f} KiB"


def _time(seconds: float) -> str:
    return f"{seconds / 3600:.1f} hours" if seconds >= 5400 else f"{seconds / 60:.1f} minutes" if seconds >= 90 else f"{seconds:.0f} seconds"


def _drive(path: str) -> str:
    """SRUM names a drive by its device; only the part below it can be compared."""
    return re.sub(r"(?i)^\\device\\harddiskvolume\d+(?=\\)", "c:", str(path or ""))


def _signs(path: str) -> list[str]:
    """What else stands out about the program itself."""
    from .tools import _odd_place
    p, out = _drive(path), []
    if file_name(p) in _SYSTEM and "\\" in p and not re.match(r"(?i)[a-z]:\\windows\\(?:system32|syswow64|explorer\.exe)", p):
        out.append("it has the name of a Windows program and runs from another folder")
    if _odd_place(p):
        out.append("its file is in a folder where users can write")
    return out


def _lead(kind: str, host: str, ts: str, statement: str, evidence: list[str], why: str, signs: list[str], **more) -> dict:
    return item(kind, "", "lead", ts, statement + (f" Also: {'; '.join(signs)}." if signs else ""), evidence, why, _NEEDS[kind], signs=signs, host=host, **more)


def _order(i: dict) -> tuple:
    """Stacking's order: a usual name running something else, a file users can write to, then the rest. Timing with nothing else beside it comes last."""
    s = " ".join(i["signs"])
    place = 0 if "name" in s else 1 if "users can write" in s else 2 if i["signs"] else 4 if i["kind"] in (TIMING, HOURS) else 3
    return place, i.get("again", 0) > 0, [SPREAD, BYTES, FAILED, COMMAND, TIMING, HOURS].index(i["kind"]), i["host"], i["ts"], i["statement"]


# ---- what each host recorded ------------------------------------------------
def _from(ev, event_id: int, sysmon: bool) -> str:
    """Records of this event are complete back to here; older ones are kept once per combination, so their rhythm is lost."""
    for r in _coverage.event_rows(ev):
        if r["event_id"] == event_id and ("sysmon" in r["log"].lower()) == sysmon and r["capped"]:
            return r["complete_back_to"]
    return ""


def _whole(rows: list[dict], since: str) -> list[dict]:
    return [r for r in rows if r.get("ts") and (not since or timeutil.key(r["ts"]) >= timeutil.key(since))]


def _streams(ev) -> dict:
    """(program, where to) -> the connections (Sysmon 3) and name lookups (22), in full only."""
    from .sysmon import _external
    out: dict = {}
    for r in _whole([r for r in ev.sysmon if r.get("event_id") == 3], _from(ev, 3, True)):
        if _external(str(r.get("dest_ip") or "")) and str(r.get("initiated") or "true").lower() != "false":
            out.setdefault((str(r.get("image") or ""), f"{r.get('dest_ip')}:{r.get('dest_port')}", 3), []).append(r)
    domain = str((ev.host_meta or {}).get("domain") or "").lower()
    for r in _whole([r for r in ev.sysmon if r.get("event_id") == 22], _from(ev, 22, True)):
        name = str(r.get("query_name") or "").lower().rstrip(".")
        if "." in name and not name.endswith((".local", ".arpa")) and not (domain and name.endswith(domain)):
            out.setdefault((str(r.get("image") or ""), name, 22), []).append(r)
    return out


def _sent(ev) -> tuple[dict, list[str]]:
    """({program path: {hour: bytes}}, every hour SRUM's network table covers)."""
    out: dict = {}
    hours = set()
    for r in ev.srum:
        if r.get("kind") != "network" or not r.get("ts"):
            continue
        t = timeutil.parse(r["ts"])
        if t is None:
            continue
        h = t.strftime("%Y-%m-%dT%H:00Z")
        hours.add(h)
        by = out.setdefault(str(r.get("path") or r.get("program") or ""), {})
        by[h] = by.get(h, 0) + int(r.get("bytes_sent") or 0)
    return out, sorted(hours)


def _commands(ev) -> list[dict]:
    """Command lines of started programs and installed services: {ts, text, image, line}."""
    out = []
    for e in ev.events:
        if e.get("event_id") in (4688, 7045) and e.get("cmdline"):
            out.append({"ts": str(e.get("ts") or ""), "text": str(e["cmdline"]), "image": program(str(e["cmdline"])), "line": cite(e, ev.host), "id": e["event_id"]})
    for r in ev.sysmon:
        if r.get("event_id") == 1 and r.get("command_line"):
            out.append({"ts": str(r.get("ts") or ""), "text": str(r["command_line"]), "image": str(r.get("image") or ""), "line": f"{r.get('ts')} {ev.host} sysmon 1: {r.get('command_line')[:300]}", "id": 1})
    return out


def _windows(rows: list[tuple]) -> list[tuple[list, set]]:
    """[(time, thing)] in order -> for each start, the rows and the different things within the hour."""
    rows = sorted(((timeutil.parse(t), x, r) for t, x, r in rows if timeutil.parse(t)), key=lambda x: x[0])
    out, end = [], 0
    for n, (t, _, _) in enumerate(rows):
        end = max(end, n)
        while end < len(rows) and rows[end][0] - t <= timedelta(hours=1):
            end += 1
        if n == 0 or rows[n - 1][0] < t:
            out.append((t, rows[n:end]))
    return out


# ---- the rules --------------------------------------------------------------
def _timing(ev) -> list[dict]:
    items = []
    for (image, to, eid), rows in _streams(ev).items():
        times = sorted(t for r in rows if (t := timeutil.parse(r["ts"])))
        once = [t for n, t in enumerate(times) if not n or (t - times[n - 1]).total_seconds() > MERGE]
        if len(once) < MIN_TIMES or (once[-1] - once[0]).total_seconds() < MIN_SPAN:
            continue
        usual, off = _spread([(b - a).total_seconds() for a, b in zip(once, once[1:])])
        if usual < MIN_GAP or off > STEADY * usual:
            continue
        signs = _signs(image)
        first, last = rows[0]["ts"], rows[0]["ts"]
        for r in rows:
            first, last = min(first, r["ts"], key=timeutil.key), max(last, r["ts"], key=timeutil.key)
        what = "connected to" if eid == 3 else "asked for the address of"
        items.append(_lead(TIMING, ev.host, first, f"{image or 'A program with no name'} {what} {to} {len(once)} times, about every {_time(usual)}.",
                           [f"{first} to {last} {ev.host} sysmon {eid}: {len(rows)} records; median gap {usual:.0f} s, usual distance from it {off:.0f} s"] + [f"{r['ts']} {ev.host} sysmon {eid}: {r.get('detail') or to}" for r in rows[:2]],
                           "Updaters, monitoring and time services keep to a schedule too.", signs, path=image, to=to, value=f"every {_time(usual)}", own="", peers="", count=len(once)))
    return items


def _hourly(ev) -> list[dict]:
    by, hours = _sent(ev)
    if len(hours) < MIN_HOURS:
        return []
    items = []
    for path, sent in by.items():
        n, signs = sum(v > 0 for v in sent.values()), _signs(path)
        if n >= NEARLY * len(hours) and signs:              # on its own this is most of Windows
            items.append(_lead(HOURS, ev.host, "", f"{path} sent data in {n} of the {len(hours)} hours SRUM covers, nights and weekends included.",
                               [f"{ev.host} SRUM {hours[0]} to {hours[-1]}: {n} of {len(hours)} hours, {_size(sum(sent.values()))} in all"], "Many ordinary programs do this. It is listed only because of what else stands out.", signs, path=path, value=f"{n} of {len(hours)} hours", own="", peers=""))
    return items


def _peaks(ev) -> dict:
    """program path -> (the hour in which it sent the most, how much, its hours)."""
    return {p: (max(s, key=lambda h: (s[h], h)), max(s.values()), s) for p, s in _sent(ev)[0].items() if s}


def _bytes_own(ev) -> list[dict]:
    items, hours = [], _sent(ev)[1]
    if len(hours) < MIN_HOURS:
        return items
    for path, (hour, most, sent) in _peaks(ev).items():
        others = [sent.get(h, 0) for h in hours if h != hour]
        if not _far(most, others, MIN_BYTES):
            continue
        big = [h for h in sent if h != hour and sent[h] >= most / 2]
        same = [h for h in big if h[11:13] == hour[11:13]]
        usual, _ = _spread(others)
        items.append(_lead(BYTES, ev.host, hour, f"{path} sent {_size(most)} in the hour of {hour}. In its other hours it usually sends {_size(usual)}.",
                           [f"{hour} {ev.host} SRUM: {_size(most)} sent; {len(hours)} hours covered, {hours[0]} to {hours[-1]}"],
                           "Backups, updates and copies between servers look the same." + (f" It sent about as much at the same hour on {len(same)} other day(s), as a planned job does." if same else f" It sent about as much in {len(big)} other hour(s)." if big else ""),
                           _signs(path), path=path, value=_size(most), own=f"usually {_size(usual)} an hour", peers="", again=len(same)))
    return items


def _failed(ev) -> dict:
    """source address -> (rows of its worst hour, start of it, every hour's count)."""
    by: dict = {}
    for e in _whole([e for e in ev.events if e.get("event_id") == 4625], _from(ev, 4625, False)):
        src = str(e.get("src_ip") or e.get("src_host") or "")
        if src:
            by.setdefault(src, []).append((e["ts"], src, e))
    out = {}
    for src, rows in by.items():
        t, best = max(_windows(rows), key=lambda w: len(w[1]), default=(None, []))
        if t:
            out[src] = (t, [r for _, _, r in best], Counter(timeutil.parse(x[0]).strftime("%Y-%m-%dT%H") for x in rows))
    return out


def _failed_own(ev, peers: list[int] | None = None) -> list[dict]:
    items, by = [], _failed(ev)
    for src, (t, rows, hours) in by.items():
        others = [len(r) for s, (_, r, _) in by.items() if s != src]
        rest = list(others) + list(peers or [])
        if len(rows) < MIN_FAILED or rest and not _far(len(rows), rest, MIN_FAILED):
            continue
        names = sorted({bare(str(e.get("user") or "")) for e in rows} - {""})
        items.append(_lead(FAILED, ev.host, rows[0]["ts"], f"{len(rows)} logons from {src} failed within an hour, for {len(names)} account(s): {', '.join(names[:6])}{' and more' if len(names) > 6 else ''}.",
                           [cite(e, ev.host) for e in rows[:3]], "A service with an old password fails like this all day." + (f" It happened in {len(hours)} different hours." if len(hours) > 2 else ""), [], path="", value=str(len(rows)),
                           own=f"other addresses: {median(others):.0f} at most in an hour, usually" if others else "no other address failed here", peers=f"on peers usually {median(peers):.0f}" if peers else "", source=src))
    return items


def _patterns(ev) -> dict:
    """leveled command -> its records on this host."""
    out: dict = {}
    for c in _commands(ev):
        out.setdefault(level(c["text"], ev.host), []).append(c)
    return out


def _command_lead(host: str, rows: list[dict], where: str, own: str = "", peers: str = "", name: str = "") -> dict:
    from .tools import _telling
    c = rows[0]
    signs = _signs(c["image"]) + ([name] if name else [])
    if not signs and _telling(c["text"], file_name(c["image"])):
        signs.append("the command itself names a place, another machine or a way to hide that stands out")
    return _lead(COMMAND, host, c["ts"], f"{'A service was installed with a command' if c['id'] == 7045 else 'A command'} {where}: {c['text'][:300]}", [r["line"][:600] for r in rows[:3]],
                 "An administrator's one-off command looks the same.", signs, path=c["image"], value="once" if len(rows) == 1 else f"{len(rows)} times", own=own, peers=peers)


def reach(ev) -> dict:
    """What this host could show at all: the hours SRUM covers, and how far back each kind of record goes."""
    from .sysmon import present
    _, hours = _sent(ev)
    net = [r for r in ev.sysmon if r.get("event_id") in (3, 22)]
    cmds = _commands(ev)
    said = []
    if not net:
        said.append("no connections with their time (Sysmon " + ("ran and recorded none, which its settings decide)" if present(ev) else "did not run or was not collected)"))
    else:
        since = [s for s in (_from(ev, 3, True), _from(ev, 22, True)) if s]
        said.append(f"{len(net):,} connections and name lookups from Sysmon" + (f", complete only back to {max(since, key=timeutil.key)}" if since else ""))
    if not hours:
        said.append("no bytes per hour (" + (_coverage.source_note(ev, "srum", "SRUM") or "SRUM keeps no network table here").rstrip(".") + ")")
    else:
        said.append(f"SRUM for {len(hours)} hours, {hours[0]} to {hours[-1]}" + (f", too few to judge its hours (it takes {MIN_HOURS})" if len(hours) < MIN_HOURS else ""))
    capped = [s for s in (_from(ev, 4688, False), _from(ev, 1, True)) if s]
    said.append(f"{len(cmds):,} commands" + (f", complete only back to {max(capped, key=timeutil.key)}" if capped else "") if cmds else "no command lines")
    back = _from(ev, 4625, False)
    if back:
        said.append(f"failed logons complete only back to {back}")
    return {"host": ev.host, "connections": len(net), "hours": len(hours), "commands": len(cmds), "blind": not net and not hours, "text": f"{ev.host}: " + "; ".join(said) + "."}


def _finish(items: list[dict], reaches: list[dict], notes: list[str], compared: set | None = None, **more) -> dict:
    items.sort(key=_order)
    over = len(items) - KEEP
    if over > 0:
        notes = notes + [f"{over} more lead(s), the last in reading order, are counted and not listed."]
    blind = [r["host"] for r in reaches if r["blind"]]
    if blind:
        notes = [f"{', '.join(blind)}: neither Sysmon nor SRUM's network table is there, so nothing is said about when or how much its programs send. That is a gap, not a clean result."] + notes
    # a quiet sentence only for hosts that had enough to judge
    seen = [r["host"] for r in reaches if r["connections"] >= MIN_TIMES or r["hours"] >= MIN_HOURS or r["commands"] >= MIN_COMMANDS or r["host"] in (compared or ())]
    quiet = "" if items or not seen else "Nothing stood out in what was compared." + (f" That covers {', '.join(seen)} only." if len(seen) < len(reaches) else "")
    if not seen:
        notes = ["No host recorded enough to judge its timing, its transfers or its commands, so nothing is called unusual. That is not a clean result."] + notes
    return {"count": len(items), "items": items[:KEEP], "present": True, "quiet": quiet, "reach": reaches, "notes": notes, "note": " ".join(notes), "limits": LIMITS, **more}


def hunt_host(ev) -> dict:
    """Hunting without an indicator on one host, against its own history: steady connections, unusual transfers, failed logons and commands seen once. Leads only."""
    items = _timing(ev) + _hourly(ev) + _bytes_own(ev) + _failed_own(ev)
    pats, notes = _patterns(ev), [NO_PEERS]
    total = sum(map(len, pats.values()))
    if total >= MIN_COMMANDS:
        items += [_command_lead(ev.host, rows, "that ran once here", own=f"1 of {total} recorded commands") for rows in pats.values() if len(rows) == 1]
    elif total:
        notes.append(f"Only {total} commands were recorded, too few to say that one of them is unusual (it takes {MIN_COMMANDS}).")
    return _finish(items, [reach(ev)], notes)


def _fold(items: list[dict]) -> list[dict]:
    """The same program doing the same on several hosts is one lead, unless it is far more on one of them."""
    out, seen = [], {}
    for i in items:
        if i["kind"] not in (TIMING, HOURS, BYTES) or "far more than its peers" in i["signs"]:
            out.append(i)
            continue
        key = (i["kind"], level(_drive(i["path"]), i["host"]), i.get("to", ""), tuple(i["signs"]))
        if key in seen:
            seen[key]["hosts"].append(i["host"])
            seen[key]["evidence"].append(i["evidence"][0])
        else:
            seen[key] = i
            i["hosts"] = [i["host"]]
            out.append(i)
    for i in seen.values():
        i["hosts"].sort()
        if len(i["hosts"]) > 1:
            i["statement"] += f" The same program does it on {len(i['hosts'])} hosts: {', '.join(i['hosts'])}."
    return out


def _group(evidence: dict) -> dict:
    roles: dict = {}
    for h, ev in evidence.items():
        roles.setdefault(role_of(ev.host_meta), []).append(h)
    return roles


def _logons(evidence: dict) -> list[dict]:
    """One account on many hosts within an hour, against the account's other hours and the other accounts."""
    from .correlate import is_pivot_account
    by: dict = {}
    for h, ev in evidence.items():
        for e in _whole([e for e in ev.events if e.get("event_id") == 4624], _from(ev, 4624, False)):
            if str(e.get("logon_type")) in ("3", "8", "9", "10") and is_pivot_account(str(e.get("user") or "")):
                by.setdefault(bare(str(e["user"])).lower(), []).append((e["ts"], h, e))
    best = {}
    for name, rows in by.items():
        w = [(t, r, {x for _, x, _ in r}) for t, r in _windows(rows)]
        best[name] = (max(w, key=lambda x: (len(x[2]), -x[0].timestamp())), w)
    items = []
    for name, ((t, rows, hosts), all_) in best.items():
        others = [len(b[0][2]) for n, b in best.items() if n != name]
        usual = median(others) if others else 0
        if len(hosts) < MIN_SPREAD:              # the other accounts are shown and not a condition: a backup account among them would hide this one
            continue
        day = t.strftime("%Y-%m-%d")
        again = sorted({x.strftime("%Y-%m-%d") for x, _, h in all_ if len(h) >= len(hosts) / 2 + 1} - {day})
        first = {}
        for _, h, e in rows:
            first.setdefault(h, e)
        items.append(_lead(SPREAD, "", rows[0][2]["ts"], f"{name} logged onto {len(hosts)} hosts within an hour: {', '.join(sorted(hosts))}.", [cite(e, h) for h, e in list(first.items())[:8]],
                           "Backup, monitoring and deployment accounts do this every day." + (f" It did so on {len(again)} other day(s) here too." if again else " It did so on no other day here."), [], path="", value=f"{len(hosts)} hosts", own=f"on {len(again)} other day(s)",
                           peers=f"other accounts: usually {usual:.0f} at most" if others else "no other account logged on over the network", account=name, hosts=sorted(hosts), again=len(again)))
    return items


def hunt_fleet(evidence: dict) -> dict:
    """The hunt across a case: every host against its own history and against hosts of the same role."""
    items, notes, groups, compared = [], [], [], set()
    for ev in evidence.values():
        items += _timing(ev) + _hourly(ev)
    items += _logons(evidence)
    for role, hosts in sorted(_group(evidence).items()):
        # bytes an hour: hosts whose SRUM table is there
        net = {h: _peaks(evidence[h]) for h in hosts if _sent(evidence[h])[1]}
        own = {h: {i["path"]: i for i in _bytes_own(evidence[h])} for h in hosts}
        peaks: dict = {}
        for h, by in net.items():
            for path, p in by.items():
                peaks.setdefault(level(_drive(path), h), {})[h] = (path, *p)
        for found in peaks.values():
            for h, (path, hour, most, _) in found.items():
                others = [found[x][2] if x in found else 0 for x in net if x != h]
                if len(net) < MIN_HOSTS:
                    continue
                have = [found[x][2] for x in found if x != h]
                said = f"on {len(have)} of {len(others)} peers the same program sent at most {_size(max(have))} in an hour, usually {_size(median(have))}" if have else f"none of the {len(others)} peers has the program in SRUM"
                far = _far(most, others, MIN_BYTES) and (not have or _far(most, have, MIN_BYTES))
                if path in own[h]:
                    own[h][path]["peers"] = said
                    if far:
                        own[h][path]["signs"].append("far more than its peers")
                        own[h][path]["statement"] += f" That is far more than its peers: {said}."
                elif far:
                    signs = _signs(path) + ["far more than its peers"]
                    items.append(_lead(BYTES, h, hour, f"{path} sent {_size(most)} in the hour of {hour}; {said}.", [f"{hour} {h} SRUM: {_size(most)} sent"], "Backups, updates and copies between servers look the same.", signs, path=path, value=_size(most), own="", peers=said))
        items += [i for by in own.values() for i in by.values()]
        # failed logons: the worst hour of each peer is the measure
        worst = {h: max((len(r) for _, r, _ in _failed(evidence[h]).values()), default=0) for h in hosts}
        for h in hosts:
            items += _failed_own(evidence[h], [n for x, n in worst.items() if x != h] if len(hosts) >= MIN_HOSTS else None)
        # commands: hosts that recorded command lines, in full
        pats = {h: _patterns(evidence[h]) for h in hosts}
        why = {h: "no command lines recorded" if not pats[h] else "the log was too full to keep every command" if _from(evidence[h], 4688, False) or _from(evidence[h], 1, True) else "" for h in hosts}
        on = [h for h in hosts if not why[h]]
        compared |= (set(on) if len(on) >= MIN_HOSTS else set()) | (set(net) if len(net) >= MIN_HOSTS else set())
        if len(on) >= MIN_HOSTS:
            most = 1 if len(on) < WIDE else 2
            seen: dict = {}
            places: dict = {}
            for h in on:
                for p, rows in pats[h].items():
                    seen.setdefault(p, {})[h] = rows
                    img = level(_drive(rows[0]["image"]), h)
                    places.setdefault(file_name(img), {}).setdefault(img, set()).add(h)
            for p, found in seen.items():
                if len(found) > most:
                    continue
                for h, rows in found.items():
                    img = level(_drive(rows[0]["image"]), h)
                    usual = next((i for i, hs in places[file_name(img)].items() if i != img and "\\" in i and "\\" in img and len(hs) * 2 > len(on)), "")
                    items.append(_command_lead(h, rows, f"that ran on {len(found)} of {_plural(role, len(on))}", own=f"{len(rows)} time(s) here", peers=f"{len(found)} of {len(on)}", name=f"on most hosts a program of that name runs from {usual}" if usual else ""))
        else:
            for h in hosts:             # too few peers: this host's own history is what is left
                total = sum(map(len, pats[h].values()))
                if total >= MIN_COMMANDS:
                    items += [_command_lead(h, r, "that ran once here", own=f"1 of {total} recorded commands") for r in pats[h].values() if len(r) == 1]
        groups.append({"role": role, "hosts": sorted(hosts), "bytes": sorted(net), "commands": sorted(on), "too_small": len(hosts) < MIN_HOSTS})
        if len(hosts) < MIN_HOSTS:
            notes.append(f"{_plural(role, len(hosts))}: too few to compare with each other (it takes {MIN_HOSTS}), so only each host's own history was used.")
            continue
        for what, there, left in (("bytes per hour", net, {h: "SRUM's network table was not there or not read" for h in hosts if h not in net}), ("commands", on, {h: w for h, w in why.items() if w})):
            if len(there) < MIN_HOSTS:
                notes.append(f"{role}, {what}: only {len(there)} of {len(hosts)} hosts recorded them, too few to compare.")
            elif left:
                notes.append(f"{role}, {what}: compared across {len(there)} hosts. Left out: " + ", ".join(f"{h} ({w})" for h, w in sorted(left.items())) + ".")
    # a program that only one or two hosts have at all
    from .stacking import stack
    rare = {(h, i["image"]) for i in stack(evidence, "process")["items"] for h in i["hosts"]} if evidence else set()
    for i in items:
        if i["path"] and i["kind"] in (TIMING, HOURS, BYTES) and (i["host"], level(_drive(i["path"]), i["host"])) in rare:
            i["signs"].append("rare among its peers")
            i["statement"] += " The program is rare among hosts of this role."
    # hourly traffic with rarity as its second sign
    for h, ev in evidence.items():
        by, hours = _sent(ev)
        have = {i["path"] for i in items if i["kind"] == HOURS and i["host"] == h}
        for path, sent in by.items():
            n = sum(v > 0 for v in sent.values())
            if len(hours) >= MIN_HOURS and n >= NEARLY * len(hours) and path not in have and (h, level(_drive(path), h)) in rare:
                items.append(_lead(HOURS, h, "", f"{path} sent data in {n} of the {len(hours)} hours SRUM covers, nights and weekends included.", [f"{h} SRUM {hours[0]} to {hours[-1]}: {n} of {len(hours)} hours, {_size(sum(sent.values()))} in all"],
                                   "Many ordinary programs do this. It is listed only because of what else stands out.", ["rare among its peers"], path=path, value=f"{n} of {len(hours)} hours", own="", peers=""))
    return _finish(_fold(items), [reach(ev) for ev in evidence.values()], notes, compared, groups=groups, host_count=len(evidence))
