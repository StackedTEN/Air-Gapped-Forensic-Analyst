"""Hunting without a model: what stands out by its timing, its numbers or its command (v2.18).

The hunt starts from no indicator. It uses three of the four methods of model-assisted threat hunting
(PEAK, Splunk SURGe): time series, anomaly detection and clustering, as fixed rules over the case's
own records. Nothing is trained and nothing is carried from one case to the next: the same packages
always give the same answer.

The tests that need numbers rather than a rule are in measures.py, which also lists every test that ran.

  hunt_host   one host against its own history: SRUM's hours and the events of the collection window
  hunt_fleet  hosts of one role against each other, counted by frequency stacking's rules

Everything here is a LEAD. Nothing maps to ATT&CK or changes a verdict, the attack path or the host
order. A lead seeds a sweep only when somebody chose that (follow()). An answer shows the value, what is usual on this host and what
its peers have, side by side: never a score or a probability. Every threshold is a constant below,
with its reason in docs/build-plan/decisions.md.
"""

from __future__ import annotations

import re
from bisect import bisect_left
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
BURSTS = (2, 10, 60)        # seconds; what one check-in may take. Tried in turn, and never more than a fifth of the gap
STEADY = 0.2                # the gaps' median deviation, as a part of their median. A half that is random still fits, people do not
MIN_HOURS = 24              # hours SRUM has to cover before a host's own hours are judged
NEARLY = 0.9                # part of the hours in which a program sent something
FAR = 10                    # times the usual spread above the usual value
TIMES_MORE = 10             # and at least this many times the usual value
MIN_BYTES = 50 << 20        # an hour with less than 50 MiB is not a large transfer
MIN_SPREAD = 4              # hosts one account logged onto within an hour
MIN_FAILED = 20             # failed logons from one address within an hour
MIN_NAMES = 10              # different accounts one address failed for, however slowly
MIN_COMMANDS = 100          # recorded commands before one that ran once means anything
PAIR = 5                    # seconds between the Security log's and Sysmon's record of one start
TIMES = 3                   # different times of day shown for one account from one address
KEEP = 100                  # leads listed per kind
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
    "A steady rhythm does not show when the program goes through a proxy inside the network, waits at very uneven times, or checked in fewer than 12 times.",
    "Sysmon and the event logs keep the newest records. On a busy host they can cover only the last hours.",
    "SRUM counts bytes per hour and program on any network, inside or outside, and names no destination.",
]
RANDOM = "names that look random"         # measures.py finds them; the same program on several hosts is one lead here
NO_PEERS = "No other host was compared, so this shows only what is unusual for this host itself."
WRONG_FOLDER = "it has the name of a Windows program and runs from another folder"
USUAL_FOLDER = "on most hosts a program of that name runs from "
WRITABLE = "its file is in a folder where users can write"
FAR_MORE, RARE = "far more than its peers", "rare among its peers"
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
    """One written form for a path. SRUM names a drive by its device; only the part below it can be compared."""
    p = re.sub(r"^\\[\\?]\?\\", "", str(path or "").strip().strip('"').replace("/", "\\"))
    p = re.sub(r"(?i)^\\device\\harddiskvolume\d+(?=\\)", "c:", p)
    return re.sub(r"(?i)^(?:%(?:systemroot|windir)%|\\systemroot)(?=\\)", r"C:\\Windows", p)


def _count(v) -> int:
    try:
        return min(max(0, int(v or 0)), 1 << 62)
    except (TypeError, ValueError, OverflowError):
        return 0


def _signs(path: str) -> list[str]:
    """What else stands out about the program itself."""
    from .tools import _odd_place
    p, out = _drive(path), []
    if file_name(p) in _SYSTEM and "\\" in p and not re.match(r"(?i)[a-z]:\\windows\\(?:system32|syswow64|explorer\.exe)", p):
        out.append(WRONG_FOLDER)
    if _odd_place(p):
        out.append(WRITABLE)
    return out


def _lead(kind: str, host: str, ts: str, statement: str, evidence: list[str], why: str, signs: list[str], **more) -> dict:
    return item(kind, "", "lead", ts, statement + (f" Also: {'; '.join(signs)}." if signs else ""), evidence, why, _NEEDS[kind], signs=signs, host=host, **more)


def _order(i: dict) -> tuple:
    """Stacking's order: a usual name running something else, a file users can write to, then the rest. Timing with nothing else beside it comes last."""
    name = any(s == WRONG_FOLDER or s.startswith(USUAL_FOLDER) for s in i["signs"])
    place = 0 if name else 1 if WRITABLE in i["signs"] else 2 if i["signs"] else 4 if i["kind"] in (TIMING, HOURS) else 3
    kinds = [SPREAD, BYTES, FAILED, COMMAND, TIMING, HOURS]             # the later tests stand between the commands and the rhythms
    return place, i.get("again", 0) > 0, kinds.index(i["kind"]) if i["kind"] in kinds else 3.5, i["kind"], i["host"], i["ts"], i["statement"]


# ---- what each host recorded ------------------------------------------------
def _from(ev, event_id: int, sysmon: bool) -> str:
    """Records of this event are complete back to here; older ones are kept once per combination, so their rhythm is lost."""
    for r in _coverage.event_rows(ev):
        if r["event_id"] == event_id and ("sysmon" in str(r["log"]).lower()) == sysmon and (r["capped"] or r["whole_from"]):
            return max((t for t in (r["whole_from"], r["complete_back_to"] if r["capped"] else "") if t), key=timeutil.key)
    return ""


def _rows(rows) -> list[dict]:
    return [r for r in rows or [] if isinstance(r, dict)]


def _whole(rows: list[dict], since: str) -> list[dict]:
    return [r for r in rows if r.get("ts") and (not since or timeutil.key(r["ts"]) >= timeutil.key(since))]


def _streams(ev) -> dict:
    """(program, where to) -> the connections (Sysmon 3) and name lookups (22), in full only."""
    from .sysmon import _external
    out: dict = {}
    for r in _whole([r for r in _rows(ev.sysmon) if r.get("event_id") == 3], _from(ev, 3, True)):
        if _external(str(r.get("dest_ip") or "")) and str(r.get("initiated") or "true").lower() != "false":
            out.setdefault((str(r.get("image") or ""), f"{r.get('dest_ip')}:{r.get('dest_port')}", 3), []).append(r)
    domain = str((ev.host_meta or {}).get("domain") or "").lower()
    for r in _whole([r for r in _rows(ev.sysmon) if r.get("event_id") == 22], _from(ev, 22, True)):
        name = str(r.get("query_name") or "").lower().rstrip(".")
        if "." in name and not name.endswith((".local", ".arpa")) and not (domain and (name == domain or name.endswith("." + domain))):
            out.setdefault((str(r.get("image") or ""), name, 22), []).append(r)
    return out


def _sent(ev) -> tuple[dict, list[str]]:
    """({program path: {hour: bytes}}, every hour SRUM's network table covers)."""
    kept = ev.__dict__.get("_hunt_sent")            # asked for by several rules, and a month of it is long
    if kept and kept[0] is ev.srum and kept[1] == len(ev.srum):
        return kept[2]
    out: dict = {}
    hours, known = set(), {}
    for r in _rows(ev.srum):
        if r.get("kind") != "network" or not r.get("ts"):
            continue
        ts = str(r["ts"])
        if ts not in known:
            known[ts] = t.strftime("%Y-%m-%dT%H:00Z") if (t := timeutil.parse(ts)) else ""
        h = known[ts]
        if not h:
            continue
        hours.add(h)
        by = out.setdefault(str(r.get("path") or r.get("program") or ""), {})
        by[h] = by.get(h, 0) + _count(r.get("bytes_sent"))
    ev.__dict__["_hunt_sent"] = (ev.srum, len(ev.srum), (out, sorted(hours)))
    return out, sorted(hours)


def _commands(ev) -> list[dict]:
    """Command lines of started programs and installed services: {ts, text, image, line, id, whole}.

    A start that both the Security log and Sysmon recorded is one start, not two."""
    out, twins = [], {}
    since = {1: _from(ev, 1, True), 4688: _from(ev, 4688, False), 7045: _from(ev, 7045, False)}

    def add(eid, ts, text, image, line):
        out.append({"ts": ts, "text": text, "image": image, "line": line, "id": eid, "whole": not since[eid] or timeutil.key(ts) >= timeutil.key(since[eid])})
    for r in _rows(ev.sysmon):
        if r.get("event_id") == 1 and r.get("command_line"):
            ts, text = str(r.get("ts") or ""), str(r["command_line"])
            add(1, ts, text, str(r.get("image") or ""), f"{ts} {ev.host} sysmon 1: {text[:300]}")
            if t := timeutil.parse(ts):
                twins.setdefault(" ".join(text.lower().split()), []).append((t.timestamp(), len(out) - 1))
    for times in twins.values():
        times.sort()
    for e in _rows(ev.events):
        if e.get("event_id") not in (4688, 7045) or not e.get("cmdline"):
            continue
        ts, text = str(e.get("ts") or ""), str(e["cmdline"])
        times, t = twins.get(" ".join(text.lower().split()), []) if e["event_id"] == 4688 else [], timeutil.parse(ts)
        if times and t:
            n = bisect_left(times, (t.timestamp() - PAIR, -1))
            if n < len(times) and times[n][0] <= t.timestamp() + PAIR:
                twin = out[times.pop(n)[1]]
                twin["whole"] = twin["whole"] or not since[4688] or timeutil.key(ts) >= timeutil.key(since[4688])
                continue
        add(e["event_id"], ts, text, program(text), cite(e, ev.host))
    return out


def _busiest(rows: list[tuple], things: bool) -> tuple[list, dict]:
    """[(time, thing, row)] -> (the rows of the busiest hour, {day: its busiest hour's number}).

    The number is the rows, or with `things` the different things. One pass: a list of every hour's rows would
    grow with the square of a busy hour."""
    rows = sorted(((d, x, r) for t, x, r in rows if (d := timeutil.parse(t))), key=lambda x: x[0])
    inside, end, best, at, days = Counter(), 0, 0, (0, 0), {}
    for n, (t, x, _) in enumerate(rows):
        while end < len(rows) and rows[end][0] - t <= timedelta(hours=1):
            inside[rows[end][1]] += 1
            end += 1
        much = len(inside) if things else end - n
        day = t.strftime("%Y-%m-%d")
        days[day] = max(days.get(day, 0), much)
        if much > best:
            best, at = much, (n, end)
        inside[x] -= 1
        if not inside[x]:
            del inside[x]
    return rows[at[0]:at[1]], days


def _state(ev, event_id: int) -> str:
    """Why this Security event cannot be compared on this host ('' when it was read in full)."""
    if since := _from(ev, event_id, False):
        return f"kept in full only back to {since}"
    rows = _coverage.event_rows(ev)
    mine = [r for r in rows if r["event_id"] == event_id and "sysmon" not in str(r["log"]).lower()]
    if any(r["error"] for r in mine):
        return "not read"
    return "not collected" if rows and not mine or not rows and not ev.events else ""


# ---- the rules --------------------------------------------------------------
def _beat(times: list) -> tuple[int, float, float] | None:
    """(check-ins, median gap, usual distance from it) when the times are evenly spaced. One check-in can be several connections."""
    for width in BURSTS:
        once = []
        for t in times:
            if not once or (t - once[-1]).total_seconds() > width:
                once.append(t)
        if len(once) < MIN_TIMES or (once[-1] - once[0]).total_seconds() < MIN_SPAN:
            return None
        usual, off = _spread([(b - a).total_seconds() for a, b in zip(once, once[1:])])
        if usual >= max(MIN_GAP, 5 * width if width > BURSTS[0] else 0) and off <= STEADY * usual:
            return len(once), usual, off
    return None


def _timing(ev) -> list[dict]:
    items, streams, whole, alone = [], _streams(ev), {}, set()
    for (image, to, eid), rows in streams.items():
        whole.setdefault((image, eid), []).append((to, rows))

    def judge(image, to, eid, rows):
        timed = sorted(((t, r) for r in rows if (t := timeutil.parse(r["ts"]))), key=lambda x: x[0])
        beat = _beat([t for t, _ in timed])
        if not beat:
            return False
        n, usual, off = beat
        first, last = timed[0][1]["ts"], timed[-1][1]["ts"]
        what = "connected to" if eid == 3 else "asked for the address of"
        items.append(_lead(TIMING, ev.host, first, f"{image or 'A program with no name'} {what} {to} {n} times, about every {_time(usual)}.",
                           [f"{first} to {last} {ev.host} sysmon {eid}: {len(rows)} records; median gap {usual:.0f} s, usual distance from it {off:.0f} s"] + [f"{r['ts']} {ev.host} sysmon {eid}: {r.get('detail') or r.get('dest_ip') or r.get('query_name')}" for _, r in timed[:2]],
                           "Updaters, monitoring and time services keep to a schedule too.", _signs(image), path=image, to=to, value=f"every {_time(usual)}", own="", peers="", count=n))
        return True
    for (image, to, eid), rows in streams.items():
        if judge(image, to, eid, rows):
            alone.add((image, to, eid))
    for (image, eid), parts in whole.items():       # one that takes its addresses in turn is even only when they are read together
        parts = [(to, rows) for to, rows in parts if (image, to, eid) not in alone]
        if len(parts) > 1:
            names = sorted(to for to, _ in parts)
            judge(image, f"{len(names)} outside {'addresses' if eid == 3 else 'names'} in turn ({', '.join(names[:4])}{' and more' if len(names) > 4 else ''})", eid, [r for _, rows in parts for r in rows])
    return items


def _hours_lead(host: str, path: str, sent: dict, hours: list[str], signs: list[str]) -> dict | None:
    """A program that sent something in nearly every hour. On its own this is most of Windows, so it needs a sign."""
    on = [h for h in sent if sent[h] > 0]
    if len(hours) < MIN_HOURS or len(on) < NEARLY * len(hours) or not signs:
        return None
    first, last = timeutil.parse(hours[0][:14] + "00:00Z"), timeutil.parse(hours[-1][:14] + "00:00Z")
    none = int((last - first).total_seconds() // 3600) + 1 - len(hours)
    weekend = sum(timeutil.parse(h[:14] + "00:00Z").weekday() > 4 for h in on)
    said = f"{path} sent data in {len(on)} of the {len(hours)} hours SRUM has records for" + (f", {weekend} of them on a weekend (UTC)" if weekend else "") + "."
    if none:
        said += f" For {none} hour(s) in between SRUM has nothing at all."
    return _lead(HOURS, host, "", said, [f"{host} SRUM {hours[0]} to {hours[-1]}: {len(on)} of {len(hours)} hours, {_size(sum(sent.values()))} in all"],
                 "Many ordinary programs do this. It is listed only because of what else stands out.", signs, path=path, value=f"{len(on)} of {len(hours)} hours", own="", peers="")


def _hourly(ev) -> list[dict]:
    by, hours = _sent(ev)
    return [i for path, sent in by.items() if (i := _hours_lead(ev.host, path, sent, hours, _signs(path)))]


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
                           _signs(path), path=path, size=most, value=_size(most), own=f"usually {_size(usual)} an hour", peers="", again=len(same)))
    return items


def _source(e: dict, own: set) -> str:
    """The address a logon came from, or '' when it came from the host itself: 127.0.0.1 is another machine on every host."""
    src = str(e.get("src_ip") or "").strip("- ").lower()
    if src and (src in own or src.removeprefix("::ffff:").startswith("127.") or src == "::1"):
        return ""
    return src or str(e.get("src_host") or "").strip("- ").lower()


def _own(ev) -> set:
    from .correlate import _host_ips
    try:
        return {str(x).lower() for x in _host_ips(ev)}
    except (AttributeError, TypeError):
        return set()


def _failed_from(evidence: dict) -> dict:
    """source address -> its failed logons on every host: (time, host, record). All of them: past the cap the count is a minimum."""
    by: dict = {}
    for h, ev in evidence.items():
        own = _own(ev)
        for e in _rows(ev.events):
            if e.get("event_id") != 4625 or not timeutil.parse(e.get("ts")) or not (e.get("src_ip") or e.get("src_host")):
                continue
            src = _source(e, own) or f"{h} itself"
            if src != "-":
                by.setdefault(src, []).append((e["ts"], h, e))
    return by


def _failed(evidence: dict, roles: dict | None = None) -> list[dict]:
    """Many failed logons from one address: many within an hour, or for many accounts however slowly.

    What other addresses and other hosts show is beside it and is never a condition: an attacker who tries
    every host from every address would set that measure himself."""
    items, by = [], _failed_from(evidence)
    worst = {src: _busiest(rows, False)[0] for src, rows in by.items()}
    top = {h: max((sum(x == h for _, x, _ in w) for w in worst.values()), default=0) for h in evidence}
    for src, rows in by.items():
        hour, name = worst[src], lambda e: bare(str(e.get("user") or ""))
        names = sorted({name(e) for _, _, e in rows} - {""}, key=str.lower)
        fast = len(hour) >= MIN_FAILED
        if not fast and len({n.lower() for n in names}) < MIN_NAMES:
            continue
        rows = sorted(rows, key=lambda x: timeutil.key(x[0]))
        shown = [(e["ts"], h, e) for _, h, e in hour] if fast else rows
        hosts, some = sorted({h for _, h, _ in rows}), sorted({name(e) for _, _, e in shown} - {""}, key=str.lower)
        least = "At least " if any(_from(evidence[h], 4625, False) for h in hosts) else ""
        said = (f"{least}{len(hour)} logons from {src} failed within an hour, for {len(some)} account(s): " if fast else
                f"{least}{len(rows)} logons from {src} failed between {shown[0][0]} and {shown[-1][0]}, for {len(some)} different accounts: ") + ", ".join(some[:6]) + (" and more." if len(some) > 6 else ".")
        if len(hosts) > 1:
            said += f" It tried {len(hosts)} hosts: {', '.join(hosts)}."
        others, hit = [len(w) for s, w in worst.items() if s != src], {(roles or {}).get(h) for h in hosts}
        peers = [top[h] for h in evidence if roles and h not in hosts and roles[h] in hit and not _state(evidence[h], 4625)]
        hours = len({timeutil.parse(t).strftime("%Y-%m-%dT%H") for t, _, _ in rows})
        if fast and len(names) >= MIN_NAMES and len(names) > len(some):
            said += f" In all it failed for {len(names)} different accounts, {len(rows)} times."
        items.append(_lead(FAILED, hosts[0] if len(hosts) == 1 else "", shown[0][0], said, [cite(e, h) for _, h, e in shown[:3]],
                           ("A service with an old password fails like this all day." if len(names) < MIN_NAMES else "A terminal server or a gateway that many people use can look like this.") + (f" It happened in {hours} different hours." if hours > 2 else ""), [], path="",
                           value=f"{len(hour)} in an hour, {len(names)} account(s)", own=f"other addresses: usually {median(others):.0f} at most in an hour" if others else "no other address failed here",
                           peers=f"{len(peers)} other hosts of the role: usually {median(peers):.0f} at most from one address" if len(peers) >= MIN_HOSTS - 1 else "", source=src, hosts=hosts))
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
                 "An administrator's one-off command looks the same.", signs, path=c["image"], value="once" if len(rows) == 1 else f"{len(rows)} times", own=own, peers=peers, text=c["text"])


def _once(ev, pats: dict) -> tuple[list[dict], str]:
    """(commands that ran once on this host, what has to be said about them)."""
    total = sum(map(len, pats.values()))
    if total < MIN_COMMANDS:
        return [], f"{ev.host}: only {total} commands were recorded, too few to say that one of them is unusual (it takes {MIN_COMMANDS})." if total else ""
    single = [rows for rows in pats.values() if len(rows) == 1]
    old = sum(not rows[0]["whole"] for rows in single)       # past the cap repeats were counted and not kept: once here may be often
    return ([_command_lead(ev.host, rows, "that ran once here", own=f"1 of {total} recorded commands") for rows in single if rows[0]["whole"]],
            f"{ev.host}: {old} command(s) from before the log was kept in full are not called unusual, because their repeats were not kept." if old else "")


def _numbers(text: str, host: str) -> str:
    """A command with its numbers set aside: handles, process numbers and ports. An address stays, as in stacking."""
    return re.sub(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])|\b0x[0-9a-f]+\b|\b(?=[a-f]*\d)[0-9a-f]{8,}\b|\d+", lambda m: m.group() if m.group().count(".") == 3 else "#", level(text, host))


def reach(ev) -> dict:
    """What this host could show at all: the hours SRUM covers, and how far back each kind of record goes."""
    from .sysmon import present
    _, hours = _sent(ev)
    net = [r for r in _rows(ev.sysmon) if r.get("event_id") in (3, 22)]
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
    for eid, what in ((4624, "logons"), (4625, "failed logons")):
        if back := _from(ev, eid, False):
            said.append(f"{what} complete only back to {back}")
    return {"host": ev.host, "connections": len(net), "hours": len(hours), "commands": len(cmds), "blind": not net and not hours,
            "judged": sum(map(len, _streams(ev).values())) >= MIN_TIMES or len(hours) >= MIN_HOURS or len(cmds) >= MIN_COMMANDS and any(c["whole"] for c in cmds), "collected": bool(ev.coverage), "text": f"{ev.host}: " + "; ".join(said) + "."}


def look_for(i: dict) -> list[str]:
    """What of a lead can be looked for on other machines, as an indicator list takes it: an outside address or name, an account,
    a program outside the Windows folder. Windows' own programs are on every machine, so they lead nowhere."""
    path, out = str(i.get("path") or ""), []
    to = str(i.get("to") or "")
    if to and " in turn " not in to:
        out.append(re.sub(r":\d+$", "", to) if to.count(":") == 1 else re.sub(r"^\[?([0-9a-fA-F:]+?)\]?:\d+$", r"\1", to))
    if i.get("account"):
        out.append(f"account:{i['account']}")
    if re.match(r"(?i)\\device\\", path):          # the drive has another name on each machine
        out.append(file_name(path))
    elif re.match(r"(?i)[a-z]:\\(?!windows\\)", path):
        out.append(path)
    return [x for x in out if x and x.isprintable() and "#" not in x]


def follow(result: dict) -> dict:
    """The leads worth following without being asked: those with a second sign. {hosts: [{host, why}], indicators: [...]}

    An account is not looked for: a service account is on every machine it serves. A followed lead stays a lead."""
    hosts, indicators = {}, {}
    for i in result.get("items") or []:
        if not i.get("signs"):
            continue
        for h in [i["host"]] if i.get("host") else i.get("hosts") or []:
            hosts.setdefault(h, []).append(i["statement"])
        own = any(s in (WRITABLE, WRONG_FOLDER, RARE) or s.startswith(USUAL_FOLDER) for s in i["signs"])
        for x in i.get("look_for") or []:
            # an address or a domain, and a program only when it is not one that every machine has: looking for that would collect them all
            if not x.startswith("account:") and (own or x != file_name(str(i.get("path") or "")) and x != i.get("path")):
                indicators.setdefault(x, i["statement"])
    from .serverhunt import follow as theirs
    places, look = theirs(result.get("servers"))
    for h, why in places.items():
        hosts.setdefault(h, []).extend(why)
    for x, why in look.items():
        indicators.setdefault(x, why)
    return {"hosts": [{"host": h, "why": w[:5]} for h, w in hosts.items()], "indicators": [{"value": v, "why": w} for v, w in indicators.items()]}


def write_follow(folder, result: dict) -> dict:
    """follow.json with the reasons, and indicators.txt as the sweep takes it."""
    import json
    from pathlib import Path
    from .intel import parse_intel
    f, folder = follow(result), Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    f["indicators"] = [i for i in f["indicators"] if len(back := parse_intel([i["value"] + "  # hunt lead"])) == 1 and back[0]["value"] == i["value"]]
    (folder / "follow.json").write_text(json.dumps(f, indent=1) + "\n", encoding="utf-8", newline="\n")
    (folder / "indicators.txt").write_text("".join(f"{i['value']}  # hunt lead\n" for i in f["indicators"]), encoding="utf-8", newline="\n")
    return f


def _finish(items: list[dict], reaches: list[dict], notes: list[str], compared: set | None = None, host: str = "", stats: dict | None = None, **more) -> dict:
    if host:            # before anything is cut, or what belongs to this host could be cut for another's
        items = [i for i in items if host in (i["host"], *i.get("hosts", ()))]
        reaches = [r for r in reaches if r["host"] == host]
    items = _fold(items)
    items.sort(key=_order)
    if stats:                   # every test with what it came to, and the numbers of each host beside its peers'
        more.update(tests=stats["tests"](items), numbers=stats["numbers"])
    from .measures import FAMILY
    kinds, kept = Counter(i["kind"] for i in items), Counter()
    shown = []
    for i in items:
        kept[i["kind"]] += 1
        if kept[i["kind"]] <= KEEP:
            shown.append({**{k: v for k, v in i.items() if k not in ("text", "size")}, "look_for": look_for(i), "family": FAMILY.get(i["kind"], "")})
    notes = [n for n in notes if n] + [f"{n - KEEP} more lead(s) of the kind '{k}', the last in reading order, are counted and not listed." for k, n in sorted(kinds.items()) if n > KEEP]
    blind = [r["host"] for r in reaches if r["blind"]]
    if blind:
        notes = [f"{', '.join(blind)}: neither Sysmon nor SRUM's network table is there, so nothing is said about when or how much its programs send. That is a gap, not a clean result."] + notes
    # a quiet sentence only for hosts that had enough to judge
    seen = [r["host"] for r in reaches if r["judged"] or r["host"] in (compared or ())]
    quiet = "" if items or not seen else (f"Nothing on {host} stood out in what was compared." if host else "Nothing stood out in what was compared.") + (f" That covers {', '.join(seen)} only." if len(seen) < len(reaches) else "")
    if not seen:
        notes = [("This host did not record" if len(reaches) == 1 else "No host recorded") + " enough to judge its timing, its transfers or its commands, so none of them is called unusual. That is not a clean result."] + notes
    return {"count": len(items), "items": shown, "present": True, "quiet": quiet, "reach": reaches, "notes": notes, "note": " ".join(notes), "limits": LIMITS, **more}


def hunt_host(ev) -> dict:
    """Hunting without an indicator on one host, against its own history: steady connections, unusual transfers, failed logons and commands seen once. Leads only."""
    from .measures import add
    once, said = _once(ev, _patterns(ev))
    items = _timing(ev) + _hourly(ev) + _bytes_own(ev) + _failed({ev.host: ev}) + once
    return _finish(items, [reach(ev)], [NO_PEERS, said], stats=add({ev.host: ev}, items, _group({ev.host: ev})))


def _fold(items: list[dict]) -> list[dict]:
    """The same program doing the same on several hosts is one lead, unless it is far more on one of them. So are commands that differ only in their numbers.

    Two programs on one host are never one, although their folders level the same (one per user)."""
    out, groups = [], {}
    for i in items:
        if i["kind"] not in (TIMING, HOURS, BYTES, COMMAND, RANDOM) or FAR_MORE in i["signs"]:
            out.append(i)
            continue
        where = _drive(i["path"])
        key = (i["kind"], level(where, i["host"]) + (_numbers(i["text"], i["host"]) if i["kind"] == COMMAND else ""), i.get("to", ""), tuple(i["signs"]))
        n = 0
        while i["kind"] != COMMAND and groups.get((*key, n), {}).get(i["host"], [where])[0] != where:
            n += 1
        groups.setdefault((*key, n), {}).setdefault(i["host"], [where]).append(i)
    for (kind, *_), by in groups.items():
        all_ = [i for mine in by.values() for i in mine[1:]]
        i, hosts, n = max(all_, key=lambda x: x["size"]) if kind == BYTES else all_[0], sorted(by), len(all_)
        i["hosts"] = hosts
        out.append(i)
        if n == 1:
            continue
        i["evidence"] = (i["evidence"] + [x["evidence"][0] for x in all_ if x is not i])[:20]
        if kind == COMMAND:
            if len({level(x["text"], x["host"]) for x in all_}) == 1:
                i["statement"] += f" It is the same command on {len(hosts)} hosts: {', '.join(hosts)}."
            else:
                i["again"] = n - len(hosts)
                i["statement"] += f" {n} commands like this one differ only in their numbers" + (f", on {len(hosts)} hosts: {', '.join(hosts)}." if len(hosts) > 1 else ".")
        elif kind == BYTES:
            i["statement"] += f" The same program does it on {len(hosts)} hosts: " + ", ".join(f"{x['host']} ({x['value']})" for x in sorted(all_, key=lambda x: (-x["size"], x["host"]))) + "."
        else:
            i["statement"] += f" The same program does it on {len(hosts)} hosts: {', '.join(hosts)}."
    return out


def _group(evidence: dict) -> dict:
    roles: dict = {}
    for h, ev in evidence.items():
        roles.setdefault(role_of(ev.host_meta), []).append(h)
    return roles


def _clock(t) -> int:
    return t.hour * 60 + t.minute


def _logons(evidence: dict) -> tuple[list[dict], str]:
    """One account on many hosts within an hour, per address it came from, and per time of day: a nightly job must not hide the same account at noon."""
    from .correlate import is_pivot_account
    by: dict = {}
    for h, ev in evidence.items():
        own = _own(ev)
        for e in _rows(ev.events):
            if e.get("event_id") == 4624 and str(e.get("logon_type")) in ("3", "8", "9", "10") and is_pivot_account(str(e.get("user") or "")) and timeutil.parse(e.get("ts")):
                src = _source(e, own)
                if not src and str(e.get("src_ip") or "").strip("- "):
                    continue                # from the host to itself
                by.setdefault(bare(str(e["user"])).lower(), {}).setdefault(src, []).append((e["ts"], h, e))
    usual = {n: len({h for _, h, _ in _busiest([r for rows in from_.values() for r in rows], True)[0]}) for n, from_ in by.items()}
    items = []
    for name, from_ in by.items():
        many, rest = [], []
        for src, rows in from_.items():
            wide = src and len({h for _, h, _ in _busiest(rows, True)[0]}) >= MIN_SPREAD
            many.append((src, rows)) if wide else rest.extend(rows)
        for src, rows in many + [("", rest)]:       # an account that goes on from each host it reaches comes from several addresses
            found = []
            while len(found) <= TIMES:
                hour, _ = _busiest(rows, True)
                hosts = sorted({h for _, h, _ in hour})
                if len(hosts) < MIN_SPREAD:
                    break
                start = _clock(hour[0][0])
                near = [r for r in rows if min(d := abs(_clock(timeutil.parse(r[0])) - start), 1440 - d) <= 60 or 0 <= (_clock(timeutil.parse(r[0])) - start) % 1440 <= 120]
                found.append((hour, hosts, _busiest(near, True)[1]))
                gone = {id(r[2]) for r in near}
                rows = [r for r in rows if id(r[2]) not in gone]
            all_day = len(found) > TIMES
            others = [v for n, v in usual.items() if n != name] if found else []
            for hour, hosts, days in found[:1] if all_day else found:
                day, first = hour[0][0].strftime("%Y-%m-%d"), {}
                again = [d for d, n in days.items() if d != day and n >= len(hosts) / 2 + 1]
                for _, h, e in hour:
                    first.setdefault(h, e)
                items.append(_lead(SPREAD, "", hour[0][2]["ts"], f"{name} logged onto {len(hosts)} hosts within an hour{f', from {src}' if src else ', from more than one address' if len({e.get('src_ip') for _, _, e in hour}) > 1 else ''}: {', '.join(hosts)}.", [cite(e, h) for h, e in list(first.items())[:8]],
                                   "Backup, monitoring and deployment accounts do this every day." + (" It does so at many times of the day." if all_day else f" It did so around that time on {len(again)} other day(s) here too." if again else " It did so around that time on no other day here."), [], path="", value=f"{len(hosts)} hosts",
                                   own="at many times of the day" if all_day else f"around that time on {len(again)} other day(s)", peers=f"other accounts: usually {median(others):.0f} at most" if others else "no other account logged on over the network", account=name, source=src, hosts=hosts, again=len(again) or int(all_day)))
    part = sorted(h for h, ev in evidence.items() if _from(ev, 4624, False))
    return items, f"Logons on {', '.join(part)} were not all kept, so an account may have been on more hosts within an hour than counted here." if part else ""


def _odd_commands(role: str, pats: dict) -> list[dict]:
    """Commands that only one or two of these hosts ran, by stacking's rule."""
    if len(pats) < MIN_HOSTS:
        return []
    items, most = [], 1 if len(pats) < WIDE else 2
    seen: dict = {}
    places: dict = {}
    for h, by in pats.items():
        for p, rows in by.items():
            seen.setdefault(p, {})[h] = rows
            img = level(_drive(rows[0]["image"]), h)
            places.setdefault(file_name(img), {}).setdefault(img, set()).add(h)
    for p, found in seen.items():
        if len(found) > most:
            continue
        for h, rows in found.items():
            img = level(_drive(rows[0]["image"]), h)
            usual = next((i for i, hs in places[file_name(img)].items() if i != img and "\\" in i and "\\" in img and len(hs) * 2 > len(pats)), "")
            items.append(_command_lead(h, rows, f"that ran on {len(found)} of {_plural(role, len(pats))}", own=f"{len(rows)} time(s) here", peers=f"{len(found)} of {len(pats)}", name=USUAL_FOLDER + usual if usual else ""))
    return items


def hunt_fleet(evidence: dict, host: str = "") -> dict:
    """The hunt across a case: every host against its own history and against hosts of the same role. With `host`, the answer is cut to it after everything was compared."""
    items, notes, groups, compared = [], [], [], set()
    for ev in evidence.values():
        items += _timing(ev) + _hourly(ev)
    spread, said = _logons(evidence)
    roles = _group(evidence)
    items += spread + _failed(evidence, {h: role for role, hosts in roles.items() for h in hosts})
    notes.append(said)
    for role, hosts in sorted(roles.items()):
        # bytes an hour: hosts whose SRUM table was read and covers enough hours
        out_of = {}
        for h in hosts:
            state, n = _coverage.source_state(evidence[h], "srum"), len(_sent(evidence[h])[1])
            if state != "read":
                out_of[h] = f"SRUM: {state}"
            elif n < MIN_HOURS:
                out_of[h] = f"SRUM covers {n} hours" if n else "SRUM has no network table"
        net = {h: _peaks(evidence[h]) for h in hosts if h not in out_of}
        own = {h: {i["path"]: i for i in _bytes_own(evidence[h])} for h in hosts}
        peaks: dict = {}
        for h, by in net.items():
            for path, p in by.items():
                mine = peaks.setdefault(level(_drive(path), h), {})
                if h not in mine or (p[1], path) > (mine[h][2], mine[h][0]):        # one program per user folder: the one that sent more
                    mine[h] = (path, *p)
        for found in peaks.values() if len(net) >= MIN_HOSTS else ():
            for h, (path, hour, most, _) in found.items():
                others = [found[x][2] if x in found else 0 for x in net if x != h]
                have = [found[x][2] for x in found if x != h]
                said = f"on {len(have)} of {len(others)} peers the same program sent at most {_size(max(have))} in an hour, usually {_size(median(have))}" if have else f"none of the {len(others)} peers has the program in SRUM"
                far = _far(most, others, MIN_BYTES) and (not have or _far(most, have, MIN_BYTES))
                if path in own[h]:
                    own[h][path]["peers"] = said
                    if far:
                        own[h][path]["signs"].append(FAR_MORE)
                        own[h][path]["statement"] += f" That is far more than its peers: {said}."
                elif far:
                    items.append(_lead(BYTES, h, hour, f"{path} sent {_size(most)} in the hour of {hour}; {said}.", [f"{hour} {h} SRUM: {_size(most)} sent"], "Backups, updates and copies between servers look the same.", _signs(path) + [FAR_MORE], path=path, size=most, value=_size(most), own="", peers=said))
        items += [i for by in own.values() for i in by.values()]
        # commands and installed services, each among the hosts that recorded them in full: every server logs a service, few log commands
        every = {h: _patterns(evidence[h]) for h in hosts}
        pats = {h: {p: r for p, rows in by.items() if (r := [c for c in rows if c["id"] != 7045])} for h, by in every.items()}
        services = {h: {p: r for p, rows in by.items() if (r := [c for c in rows if c["id"] == 7045])} for h, by in every.items()}
        why = {h: "no command lines recorded" if not pats[h] else "the log was too full to keep every command" if _from(evidence[h], 4688, False) or _from(evidence[h], 1, True) else "" for h in hosts}
        on = [h for h in hosts if not why[h]]
        compared |= (set(on) if len(on) >= MIN_HOSTS else set()) | (set(net) if len(net) >= MIN_HOSTS else set())
        items += _odd_commands(role, {h: pats[h] for h in on}) + _odd_commands(role, {h: services[h] for h in hosts if not _state(evidence[h], 7045)})
        for h in hosts if len(on) < MIN_HOSTS else [h for h in hosts if h not in on]:       # not compared: this host's own history is what is left
            once, said = _once(evidence[h], pats[h])
            items += once
            notes.append(said)
        groups.append({"role": role, "hosts": sorted(hosts), "bytes": sorted(net), "commands": sorted(on), "too_small": len(hosts) < MIN_HOSTS})
        if len(hosts) < MIN_HOSTS:
            notes.append(f"{_plural(role, len(hosts))}: too few to compare with each other (it takes {MIN_HOSTS}), so only each host's own history was used.")
            continue
        failed = {h: w for h in hosts if (w := _state(evidence[h], 4625))}
        for what, there, left in (("bytes per hour", net, out_of), ("commands", on, {h: w for h, w in why.items() if w}), ("failed logons", [h for h in hosts if h not in failed], failed)):
            names = ", ".join(f"{h} ({w})" for h, w in sorted(left.items()))
            if len(there) < MIN_HOSTS:
                notes.append(f"{role}, {what}: only {len(there)} of {len(hosts)} hosts recorded them in full, too few to compare. Left out: {names}.")
            elif left:
                notes.append(f"{role}, {what}: compared across {len(there)} hosts. Left out: {names}.")
    # a program that only one or two hosts have at all
    from .stacking import stack
    rare = {(h, i["image"]) for i in stack(evidence, "process")["items"] for h in i["hosts"]} if evidence else set()
    for i in items:
        if i["path"] and i["kind"] in (TIMING, HOURS, BYTES) and (i["host"], level(_drive(i["path"]), i["host"])) in rare:
            i["signs"].append(RARE)
            i["statement"] += " The program is rare among hosts of this role."
    # hourly traffic with rarity as its second sign
    for h, ev in evidence.items():
        by, hours = _sent(ev)
        have = {i["path"] for i in items if i["kind"] == HOURS and i["host"] == h}
        items += [i for path, sent in by.items() if path not in have and (h, level(_drive(path), h)) in rare and (i := _hours_lead(h, path, sent, hours, [RARE]))]
    from .measures import add
    stats = add(evidence, items, roles)
    return _finish(items, [reach(ev) for ev in evidence.values()], notes, compared, host, stats, groups=groups, host_count=len(evidence))
