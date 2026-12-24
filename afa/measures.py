"""The statistics of the hunt: the tests that need numbers rather than a rule, and a list of every test that ran (v3.3).

Model-assisted threat hunting (PEAK, Splunk SURGe) names four families of methods. AFA uses the three that need no training,
beside frequency stacking. Every test compares a case's own records with each other, and nothing is carried to the next case:

  frequency            what only one or two hosts of a role have, or ran (stacking.py, hunting.py), and which program starts which
  time series          even gaps between connections, traffic in every hour, a sudden burst, a logon at an hour the account never uses
  anomaly detection    far above the usual value by the median and the median absolute deviation: bytes, direction of traffic,
                       hosts per account, failed logons, and several numbers of one host at once; how random names look (entropy)
  clustering           commands by the words they share, and hosts by what is installed and running on them

`tests()` says for each what it computed, on how much, and what came of it. A test with too little to go on says so and
never counts as "nothing found". What stands out is a LEAD, exactly as in hunting.py.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from datetime import timedelta
from statistics import median

from . import coverage as _coverage
from . import timeutil
from . import hunting as H
from .findings import bare, cite, file_name
from .stacking import KINDS, MIN_HOSTS, WIDE, _plural, level

RANDOM = H.RANDOM
BURST, NEW_HOUR, DIRECTION, PAIR, UNLIKE, NUMBERS = ("a sudden burst", "a logon at an hour the account never uses", "sends where it usually receives", "a program with an unusual parent", "a host unlike its peers", "far from its peers in several numbers")
MIN_BURST = 30              # records in one hour before it is a burst
MIN_LOGONS, MIN_DAYS = 20, 5            # of one account before its own hours are known
AWAY = 4                    # hours from the nearest time of day at which the account was ever seen on another day
MIN_NAMES, LONG, BITS = 40, 20, 3.0     # different names below one domain, the length of their own part, and its entropy in bits per character
MIN_DOMAINS, MIXED = 12, 2.8            # different domains one program asked for, whose names look drawn at random
TURN = 1.0                  # of 2: the share sent minus the share received, against the same program elsewhere
MIN_THINGS = 20             # services, drivers, tasks, autoruns and programs a host has to show before it is compared
UNLIKE_BY = 0.2             # how much less a host has in common with its peers than they have with each other
FAR_OFF, AT_ONCE = 5, 3     # times the usual spread, and in how many numbers at once
ALIKE = 0.5                 # part of their words two commands share before they are one group
MOST_COMMANDS = 3000        # different commands that are grouped; more are counted and said
SERVES = {"w3wp.exe", "sqlservr.exe", "httpd.exe", "nginx.exe", "tomcat9.exe", "tomcat10.exe", "java.exe", "php-cgi.exe", "umworkerprocess.exe", "spoolsv.exe", "dns.exe", "lsass.exe"}
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "acrord32.exe", "acrobat.exe"}
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe"}
SERVED = "a program that serves other machines started a command line"
OPENED = "a program that opens documents started a command line"
NEW_PLACE = "it came from an address this account never used before"
ALSO = "another test points at the same program"
NEEDS = {
    BURST: ["what started them, and under which account", "whether a job or an update ran at that hour"],
    NEW_HOUR: ["whether the person was at work then", "what the session did"],
    DIRECTION: ["what was sent, and where to (SRUM does not say)", "what the program is for"],
    RANDOM: ["who owns the domain", "what the program is and who installed it"],
    PAIR: ["what the parent was doing at that moment", "who ran it and why"],
    UNLIKE: ["what the host is for", "whether it was built in another way than the others"],
    NUMBERS: ["what the host is for", "since when its numbers are what they are"],
}


def _lead(kind, host, ts, statement, evidence, why, signs, **more):
    return H.item(kind, "", "lead", ts, statement + (f" Also: {'; '.join(signs)}." if signs else ""), evidence, why, NEEDS[kind], signs=signs, host=host, **more)


# ---- time series ------------------------------------------------------------
def _starts(ev) -> list[tuple]:
    """(time, what) of every started program that was kept in full."""
    return [(t, c) for c in H._commands(ev) if c["id"] != 7045 and c["whole"] and (t := timeutil.parse(c["ts"]))]


def _whole_logons(ev) -> list[tuple]:
    since = H._from(ev, 4624, False)
    return [(t, e) for e in H._rows(ev.events) if e.get("event_id") == 4624 and (t := timeutil.parse(e.get("ts"))) and (not since or timeutil.key(e["ts"]) >= timeutil.key(since))]


def _by_hour(rows: list[tuple]) -> dict:
    """Every hour from the first record to the last, the empty ones included."""
    if not rows:
        return {}
    times = [t.replace(minute=0, second=0, microsecond=0) for t, _ in rows]
    n, first, last = Counter(times), min(times), max(times)
    hours = int((last - first).total_seconds() // 3600) + 1
    return {first + timedelta(hours=h): n.get(first + timedelta(hours=h), 0) for h in range(min(hours, 24 * 400))}


def bursts(ev) -> tuple[list[dict], int]:
    """(leads, records that were counted). One hour with far more started programs, or logons, than this host's other hours."""
    items, on = [], 0
    for rows, what, name in ((_starts(ev), "programs were started", lambda x: file_name(x["image"]) or x["text"][:60]), (_whole_logons(ev), "logons came in", lambda x: bare(str(x.get("user") or "")))):
        hours = _by_hour(rows)
        if len(hours) < H.MIN_HOURS:
            continue
        on += len(rows)
        at = max(hours, key=lambda h: (hours[h], h))
        others = [v for h, v in hours.items() if h != at]
        if not H._far(hours[at], others, MIN_BURST):
            continue
        inside = [x for t, x in rows if at <= t < at + timedelta(hours=1)]
        top = Counter(name(x) for x in inside).most_common(3)
        usual, stamp = median(others), at.strftime("%Y-%m-%dT%H:00Z")
        again = [h for h in hours if h != at and h.hour == at.hour and hours[h] >= hours[at] / 2]
        shown = [x["line"] if "line" in x else cite(x, ev.host) for x in inside[:3]]
        items.append(_lead(BURST, ev.host, stamp, f"In the hour of {stamp}, {hours[at]} {what}. In the other hours of this host it is usually {usual:.0f}. Most often: {', '.join(f'{n} ({c})' for n, c in top)}.",
                           [f"{stamp} {ev.host}: {hours[at]} records in one hour; {len(hours)} hours compared"] + shown, "Updates, logon scripts and backups come in bursts too." + (f" It was about as many at the same hour on {len(again)} other day(s)." if again else ""),
                           [], path="", value=f"{hours[at]} in an hour", own=f"usually {usual:.0f} an hour", peers="", again=len(again)))
    return items, on


def new_hours(evidence: dict) -> tuple[list[dict], int]:
    """(leads, accounts whose hours are known). The time of day goes round, so 23:00 and 01:00 are two hours apart."""
    from .correlate import is_pivot_account
    by: dict = {}
    for h, ev in evidence.items():
        for t, e in _whole_logons(ev):
            if str(e.get("logon_type")) in ("2", "3", "7", "10", "11") and is_pivot_account(str(e.get("user") or "")):
                by.setdefault(bare(str(e["user"])).lower(), []).append((t, h, e))
    items, known = [], 0
    for name, rows in sorted(by.items()):
        days = {t.date() for t, _, _ in rows}
        if len(rows) < MIN_LOGONS or len(days) < MIN_DAYS:
            continue
        known += 1
        clock = lambda t: t.hour + t.minute / 60       # noqa: E731
        odd = []
        for t, h, e in rows:
            others = [clock(x) for x, _, _ in rows if x.date() != t.date()]
            off = min((min(d := abs(clock(t) - o), 24 - d) for o in others), default=0)
            if off >= AWAY:
                odd.append((off, t, h, e))
        if not odd or len({t.date() for _, t, _, _ in odd}) > 2:       # on many days: then it is an hour the account uses
            continue
        off, t, h, e = max(odd, key=lambda x: (x[0], x[1]))
        hosts = sorted({x[2] for x in odd})
        usual = Counter(x.hour for x, _, _ in rows if x.date() != t.date()).most_common(3)
        before = {str(x[2].get("src_ip") or "") for x in rows if x[0].date() != t.date()}
        signs = [NEW_PLACE] if str(e.get("src_ip") or "").strip("- ") and str(e.get("src_ip")) not in before else []
        items.append(_lead(NEW_HOUR, hosts[0] if len(hosts) == 1 else "", e["ts"], f"{name} logged on at {t.strftime('%H:%M')} UTC to {', '.join(hosts)}, {off:.0f} hours away from any time of day at which it logged on on another day.",
                           [cite(x[3], x[2]) for x in sorted(odd, key=lambda x: x[1])[:3]], "People travel, and are called at night.", signs, path="", value=t.strftime("%H:%M UTC"), own=f"{len(rows)} logons on {len(days)} days, most often at {', '.join(f'{x:02d}:00' for x, _ in usual)}", peers="", account=name, hosts=hosts))
    return items, known


# ---- anomaly detection ------------------------------------------------------
def _flows(ev) -> dict:
    """program path -> [bytes sent, bytes received] over the whole window."""
    out: dict = {}
    for r in H._rows(ev.srum):
        if r.get("kind") == "network":
            f = out.setdefault(str(r.get("path") or r.get("program") or ""), [0, 0])
            f[0] += H._count(r.get("bytes_sent"))
            f[1] += H._count(r.get("bytes_received"))
    return out


def _turn(f) -> float:
    """From -1 (only receives) to +1 (only sends)."""
    return (f[0] - f[1]) / (f[0] + f[1]) if sum(f) else 0.0


def _shares(f) -> str:
    return f"{H._size(f[0])} sent and {H._size(f[1])} received"


def directions(evidence: dict, hosts: list[str]) -> tuple[list[dict], int]:
    """(leads, programs compared). A program that sends on this host, and mostly receives on the others."""
    by, items, on = {}, [], 0
    for h in hosts:
        for path, f in _flows(evidence[h]).items():
            by.setdefault(level(H._drive(path), h), {}).setdefault(h, (path, f))
    for found in by.values():
        if len(found) < MIN_HOSTS:
            continue
        on += 1
        for h, (path, f) in found.items():
            others = [_turn(g) for x, (_, g) in found.items() if x != h]
            usual, spread = H._spread(others)
            if f[0] >= H.MIN_BYTES and _turn(f) - usual >= max(TURN, H.FAR * spread):
                like = sorted((x for x in found if x != h), key=lambda x: abs(_turn(found[x][1]) - usual))[0]
                items.append(_lead(DIRECTION, h, "", f"{path} mostly sends here: {_shares(f)}. On the {len(others)} other hosts that have it, it mostly receives, as on {like}: {_shares(found[like][1])}.", [f"{h} SRUM: {_shares(f)} in all", f"{like} SRUM: {_shares(found[like][1])} in all"],
                                   "An upload that somebody asked for looks the same.", H._signs(path) + [H.FAR_MORE], path=path, value=_shares(f), own="", peers=f"{len(others)} hosts: the share sent is usually {(usual + 1) / 2:.0%}"))
    return items, on


def bits(text: str) -> float:
    """Shannon entropy in bits per character: 'backup' 2.6, a word list 3 to 3.5, random hexadecimal close to 4."""
    n = Counter(text)
    return -sum(c / len(text) * math.log2(c / len(text)) for c in n.values()) if text else 0.0


def _drawn(name: str) -> bool:
    """Does a domain's own part look drawn at random? Entropy alone does not tell: long names made of words have as much. Words have vowels, and do not go back and forth between letters and digits."""
    if len(name) < 10 or bits(name) < MIXED:
        return False
    turns = sum(a.isdigit() != b.isdigit() for a, b in zip(name, name[1:]))
    return turns >= 4 or sum(c in "aeiouy" for c in name) / len(name) < 0.2


def random_names(ev) -> tuple[list[dict], int]:
    """(leads, names that were looked at). Many long names below one domain carry data out or in; many domains drawn at random are how some malware finds its server."""
    items, by, on = [], {}, set()
    own = str((ev.host_meta or {}).get("domain") or "").lower()
    for r in H._rows(ev.sysmon):
        name = str(r.get("query_name") or "").lower().rstrip(".")
        parts = name.split(".")
        if r.get("event_id") != 22 or len(parts) < 2 or name.endswith((".arpa", ".local")) or own and (name == own or name.endswith("." + own)):
            continue
        on.add(name)
        by.setdefault(str(r.get("image") or ""), {}).setdefault(".".join(parts[-2:]), {})[".".join(parts[:-2])] = r
    for image, domains in sorted(by.items()):
        for domain, below in sorted(domains.items()):
            subs = [s for s in below if len(s) >= LONG]
            if len(subs) < MIN_NAMES or median(bits(s) for s in subs) < BITS:
                continue
            rows = sorted((below[s] for s in subs), key=lambda r: timeutil.key(r.get("ts")))
            items.append(_lead(RANDOM, ev.host, str(rows[0].get("ts") or ""), f"{image or 'A program with no name'} asked for {len(subs)} different names below {domain}, {median(len(s) for s in subs):.0f} characters long and with {median(bits(s) for s in subs):.1f} bits of entropy per character.",
                               [f"{r.get('ts')} {ev.host} sysmon 22: {str(r.get('query_name'))[:200]}" for r in rows[:3]], "Security products and content networks look up names like these too.", H._signs(image), path=image, to=domain, value=f"{len(subs)} names", own="", peers=""))
        drawn = sorted(d for d in domains if _drawn(d.split(".")[0]))
        if len(drawn) >= MIN_DOMAINS:
            rows = [next(iter(domains[d].values())) for d in drawn]
            failed = sum(str(r.get("query_status") or "0") not in ("0", "") for r in rows)
            items.append(_lead(RANDOM, ev.host, min((str(r.get("ts") or "") for r in rows), key=timeutil.key), f"{image or 'A program with no name'} asked for {len(drawn)} domains whose names look drawn at random: {', '.join(drawn[:4])} and more." + (f" {failed} of them do not exist." if failed else ""),
                               [f"{r.get('ts')} {ev.host} sysmon 22: {str(r.get('query_name'))[:200]}" for r in rows[:3]], "Advertising and content networks use such names too.", H._signs(image), path=image, value=f"{len(drawn)} domains", own="", peers=""))
    return items, len(on)


# ---- frequency: which program starts which -----------------------------------
def _pairs(ev) -> dict:
    """(parent, child) -> the records in which the one started the other."""
    out: dict = {}
    for r in H._rows(ev.sysmon):
        if r.get("event_id") == 1 and r.get("parent_image") and r.get("image"):
            out.setdefault((file_name(str(r["parent_image"])), file_name(str(r["image"]))), []).append((str(r.get("ts") or ""), str(r["image"]), f"{r.get('ts')} {ev.host} sysmon 1: {r['parent_image']} started {str(r.get('command_line') or r['image'])[:300]}"))
    if not out:                 # both logs record one start; Sysmon's record is the better one
        for e in H._rows(ev.events):
            if e.get("event_id") == 4688 and e.get("parent_process") and e.get("process"):
                out.setdefault((str(e["parent_process"]).lower(), str(e["process"]).lower()), []).append((str(e.get("ts") or ""), H.program(str(e.get("cmdline") or "")) or str(e["process"]), cite(e, ev.host)))
    return out


def parents(evidence: dict, hosts: list[str], role: str) -> tuple[list[dict], int, int]:
    """(leads, different pairs, hosts compared). A pair that only one or two of the hosts have, by stacking's rule."""
    by = {h: p for h in hosts if (p := _pairs(evidence[h]))}
    seen: dict = {}
    for h, p in by.items():
        for pair, rows in p.items():
            seen.setdefault(pair, {})[h] = rows
    items = []
    if len(by) >= MIN_HOSTS:
        most = 1 if len(by) < WIDE else 2
        for (parent, child), found in sorted(seen.items()):
            if len(found) > most:
                continue
            every = sum(len(r) for h in by for (a, _), r in by[h].items() if a == parent)
            for h, rows in found.items():
                sign = SERVED if parent in SERVES and child in SHELLS else OPENED if parent in OFFICE and child in SHELLS else ""
                items.append(_lead(PAIR, h, rows[0][0], f"{parent} started {child} on {len(found)} of {_plural(role, len(by))}. On all of them together it started {every} program(s), {sum(map(len, found.values()))} of them this one.", [r[2] for r in rows[:3]],
                                   "An administrator who works on one server looks the same.", ([sign] if sign else []) + H._signs(rows[0][1]), path=rows[0][1], value=f"{len(rows)} time(s)", own="", peers=f"{len(found)} of {len(by)}", parent=parent))
    return items, len(seen), len(by)


# ---- clustering --------------------------------------------------------------
def _words(text: str) -> frozenset:
    return frozenset(w for w in re.split(r"[\s\"'=,;()]+", text.lower()) if w)


def groups_of(texts: list[str]) -> dict:
    """Commands that share at least half of their words are one group, and so are those that share it with one of them (single-link clustering on the Jaccard similarity).

    {text: (its group's number, the similarity of its nearest neighbor, that neighbor)}"""
    texts = sorted(set(texts))[:MOST_COMMANDS]
    words, index = [_words(t) for t in texts], {}
    for n, w in enumerate(words):
        for x in w:
            index.setdefault(x, []).append(n)
    root = list(range(len(texts)))

    def top(n):
        while root[n] != n:
            root[n] = root[root[n]]
            n = root[n]
        return n
    near = [(0.0, -1)] * len(texts)
    for n, w in enumerate(words):
        shared = Counter(m for x in w for m in index[x] if m != n)
        for m, c in shared.items():
            s = c / (len(w) + len(words[m]) - c)
            if (s, -m) > (near[n][0], -near[n][1]):
                near[n] = (s, m)
            if s >= ALIKE:
                root[top(n)] = top(m)
    return {t: (top(n), near[n][0], texts[near[n][1]] if near[n][1] >= 0 else "") for n, t in enumerate(texts)}


def _things(ev) -> dict:
    """What a host has, leveled as stacking does it: {kind: set}. A kind that was not read in full is missing."""
    from .stacking import _readable, _rows
    out = {}
    for kind in KINDS:
        if not _readable(kind, ev):
            out[kind] = {r[0] for r in _rows(kind, ev)[0]}
    return out


def alike(evidence: dict, hosts: list[str], role: str) -> tuple[list[dict], str, int]:
    """(leads, a sentence, hosts compared). How much of what is installed and running each host shares with the others (Jaccard)."""
    have = {h: t for h in hosts if (t := _things(evidence[h])) and any(t.values())}
    have = {h: t for h, t in have.items() if sum(map(len, t.values())) >= MIN_THINGS}
    if len(have) < MIN_HOSTS:
        return [], "", len(have)

    def share(a, b):
        kinds = have[a].keys() & have[b].keys()
        x, y = ({(k, i) for k in kinds for i in have[h][k]} for h in (a, b))
        return len(x & y) / len(x | y) if x | y else 1.0
    pair = {(a, b): share(a, b) for a in have for b in have if a < b}
    mine = {h: median(s for p, s in pair.items() if h in p) for h in have}
    usual, spread = H._spread(list(mine.values()))
    items, odd = [], min(mine, key=lambda h: (mine[h], h))
    close = max(pair, key=lambda p: (pair[p], p))
    if usual - mine[odd] >= max(UNLIKE_BY, H.FAR * spread / 2):
        kinds = [k for k in have[odd]]
        only = sorted({i for k in kinds for i in have[odd][k]} - {i for h in have if h != odd for k in have[h] for i in have[h][k]}, key=str)
        items.append(_lead(UNLIKE, odd, "", f"{odd} shares {mine[odd]:.0%} of its services, drivers, tasks, autoruns and programs with the other {_plural(role, len(have) - 1)}. They usually share {usual:.0%}.", [f"{odd}: only here, {str(i if isinstance(i, str) else ' '.join(map(str, i)))[:200]}" for i in only[:5]] or [f"{odd}: {len(kinds)} lists compared"],
                           "A host with a job of its own differs from the others for good reasons.", [], path="", value=f"{mine[odd]:.0%} in common", own="", peers=f"usually {usual:.0%}"))
    return items, f"{close[0]} and {close[1]} are most alike ({pair[close]:.0%} in common), {odd} is the least like the others ({mine[odd]:.0%})", len(have)


# ---- several numbers at once -------------------------------------------------
def numbers(evidence: dict, hosts: list[str], role: str) -> tuple[list[dict], dict]:
    """(leads, the table). Each number of each host against its peers, by the median and the median absolute deviation. One number far off is ordinary, three at once are not."""
    def rows(ev, eid):
        return [e for e in H._rows(ev.events) if e.get("event_id") == eid]
    out = {}
    for h in hosts:
        ev = evidence[h]
        now = ev.parts[-1] if ev.parts else ev          # a number of running programs is of one moment
        seen = any(isinstance(e, dict) for e in ev.events)
        net = [r for r in H._rows(ev.sysmon) if r.get("event_id") == 3]
        sent, hours = H._sent(ev)
        out[h] = {"running programs": len(now.processes) if _coverage.source_state(ev, "processes") in ("read", "", _coverage.NOT_COLLECTED) and now.processes else None,
                  "services": len(now.services) if now.services else None,
                  "different commands": len(H._patterns(ev)) if any(True for _ in _starts(ev)) else None,
                  "accounts that logged on": len({bare(str(e.get("user") or "")).lower() for e in rows(ev, 4624)}) if seen else None,
                  "addresses logged on from": len({str(e.get("src_ip")) for e in rows(ev, 4624) if e.get("src_ip")}) if seen else None,
                  "failed logons": len(rows(ev, 4625)) if seen and not H._state(ev, 4625) else None,
                  "outside addresses": len({r.get("dest_ip") for r in net if _outside(r)}) if net else None,
                  "MiB sent": round(sum(sum(s.values()) for s in sent.values()) / (1 << 20)) if hours else None}
    table = {"role": role, "hosts": sorted(hosts), "rows": []}
    far: dict = {h: [] for h in hosts}
    for name in next(iter(out.values()), {}):
        have = {h: v[name] for h, v in out.items() if v[name] is not None}
        if len(have) < MIN_HOSTS:
            table["rows"].append({"name": name, "values": have, "usual": None, "spread": None, "far": []})
            continue
        usual, spread = H._spread(list(have.values()))
        step = max(spread, usual * 0.1, 1)                      # hosts that are all the same have no spread, and one more would then be far off
        off = [h for h, v in have.items() if v - usual >= FAR_OFF * step and v >= 2 * usual]
        for h in off:
            far[h].append((name, have[h], usual, (have[h] - usual) / step))
        table["rows"].append({"name": name, "values": have, "usual": usual, "spread": spread, "far": sorted(off)})
    items = [_lead(NUMBERS, h, "", f"{h} is far above the other {_plural(role, len(hosts) - 1)} in {len(f)} numbers at once: " + "; ".join(f"{v:,} {n}, usually {u:,.0f}" for n, v, u, _ in f) + ".", [f"{h}: {n} {v:,}, the peers' median {u:,.0f}, {z:.0f} times the usual spread above it" for n, v, u, z in f],
                   "A host with more users or a busier job looks the same.", [], path="", value=f"{len(f)} of {len(table['rows'])} numbers", own="", peers="see the table of numbers") for h, f in sorted(far.items()) if len(f) >= AT_ONCE]
    return items, table


def _outside(r) -> bool:
    from .sysmon import _external
    return _external(str(r.get("dest_ip") or ""))


# ---- all of them, and what each came to --------------------------------------
BASIS = {H.TIMING: "network", H.HOURS: "network", RANDOM: "names", H.BYTES: "volume", DIRECTION: "volume", H.COMMAND: "starts", PAIR: "starts"}


def corroborate(items: list[dict]) -> None:
    """Two tests that rest on different records and point at one program are each other's second sign."""
    by: dict = {}
    for i in items:
        if i["kind"] in BASIS and "\\" in str(i.get("path") or ""):
            basis = "names" if i["kind"] == H.TIMING and "asked for the address" in i["statement"] else BASIS[i["kind"]]        # the same lookups as the random names
            by.setdefault((i["host"], level(H._drive(i["path"]), i["host"])), {}).setdefault(basis, []).append(i)
    for found in by.values():
        if len(found) < 2:
            continue
        kinds = {b: rows[0]["kind"] for b, rows in found.items()}
        for b, rows in found.items():
            for i in rows:
                i["signs"].append(ALSO)
                i["statement"] += f" Another test points at the same program: {', '.join(k for x, k in kinds.items() if x != b)}."


def _one_story(items: list[dict]) -> None:
    """One record is not told as two leads: random names that are also evenly spaced, and a rare command whose parent is rare for the same reason."""
    names = {(i["host"], i["path"]) for i in items if i["kind"] == RANDOM}
    started = {(i["host"], file_name(i["path"])): i for i in items if i["kind"] == PAIR and not i["signs"]}
    told = set()
    for i in items:
        if i["kind"] == H.COMMAND and (p := started.get((i["host"], file_name(i["path"])))):
            i["own"] = "; ".join(x for x in (i["own"], f"started by {p['parent']}, which starts it on {p['peers']}") if x)
            told.add(id(p))
    items[:] = [i for i in items if id(i) not in told and not (i["kind"] == H.TIMING and "outside names in turn" in i["statement"] and (i["host"], i["path"]) in names)]


FAMILY = {H.COMMAND: "Frequency", PAIR: "Frequency", H.TIMING: "Time series", H.HOURS: "Time series", BURST: "Time series", NEW_HOUR: "Time series", H.BYTES: "Anomaly detection", DIRECTION: "Anomaly detection", H.SPREAD: "Anomaly detection",
          H.FAILED: "Anomaly detection", RANDOM: "Anomaly detection", NUMBERS: "Anomaly detection", UNLIKE: "Clustering"}


def tests(evidence: dict, items: list[dict], more: dict) -> list[dict]:
    """Every test: its family, what it computes, on how much it ran, and what came of it. `state`: leads, quiet, or thin (too little to go on)."""
    n = Counter(i["kind"] for i in items)
    streams = sum(1 for ev in evidence.values() for rows in H._streams(ev).values() if len(rows) >= H.MIN_TIMES)
    srum = [h for h, ev in evidence.items() if len(H._sent(ev)[1]) >= H.MIN_HOURS]
    cmds = sum(len(H._commands(ev)) for ev in evidence.values())
    logons = sum(1 for ev in evidence.values() for e in H._rows(ev.events) if e.get("event_id") == 4624)
    failed = sum(1 for ev in evidence.values() for e in H._rows(ev.events) if e.get("event_id") == 4625)
    big, hosts = more["big"], len(evidence)

    def row(family, name, what, kind, on, enough, needs):
        c = sum(n[k] for k in (kind if isinstance(kind, tuple) else (kind,)))
        return {"family": family, "name": name, "what": what, "on": on, "leads": c, "state": "leads" if c else "quiet" if enough else "thin", "needs": "" if enough or c else needs}
    five = f"{MIN_HOSTS} hosts of one role"
    return [
        row("Frequency", "Rare commands", "counts on how many hosts of a role each command ran; one host alone is held against its own commands", H.COMMAND, f"{cmds:,} commands", more["commands_compared"], f"{five} with their commands kept in full, or {H.MIN_COMMANDS} commands on one host"),
        row("Frequency", "Unusual parents", "counts which program starts which, and on how many hosts", PAIR, f"{more['pairs']:,} different pairs on {more['pair_hosts']} hosts", more["pair_hosts"] >= MIN_HOSTS, f"{five} that record which program started which"),
        row("Time series", "Steady connections", "median gap between connections, and the median distance from it", (H.TIMING,), f"{streams:,} series of {H.MIN_TIMES} or more", streams, "Sysmon with its network events, or a longer collection"),
        row("Time series", "Traffic in every hour", "part of the hours in which a program sent something", H.HOURS, f"{len(srum)} host(s) with {H.MIN_HOURS} hours or more", srum, f"SRUM for {H.MIN_HOURS} hours"),
        row("Time series", "Sudden bursts", "records per hour against the host's own other hours", BURST, f"{more['burst_records']:,} records", more["burst_records"], f"started programs or logons over {H.MIN_HOURS} hours"),
        row("Time series", "Logons at a new hour", "distance on the clock from any time of day the account used on another day", NEW_HOUR, f"{more['accounts']} account(s) with {MIN_LOGONS} logons on {MIN_DAYS} days", more["accounts"], f"an account with {MIN_LOGONS} logons on {MIN_DAYS} days"),
        row("Anomaly detection", "Large transfers", "bytes per hour above the median by ten times the median deviation, against the host's own hours and its peers", H.BYTES, f"{len(srum)} host(s) with {H.MIN_HOURS} hours or more", srum, f"SRUM for {H.MIN_HOURS} hours"),
        row("Anomaly detection", "Direction of traffic", "share sent minus share received, against the same program on the peers", DIRECTION, f"{more['programs']} program(s) on {MIN_HOSTS} or more hosts", more["programs"], f"{five} with SRUM"),
        row("Anomaly detection", "One account on many hosts", "different hosts within one hour, by account and address", H.SPREAD, f"{logons:,} logons on {hosts} host(s)", logons and hosts >= H.MIN_SPREAD, f"{H.MIN_SPREAD} hosts with their logons"),
        row("Anomaly detection", "Failed logons", "failures within one hour and different accounts, by address", H.FAILED, f"{failed:,} failed logons", more["failed_read"], "the Security log's failed logons"),
        row("Anomaly detection", "Random names", "Shannon entropy and length of the names that programs look up", RANDOM, f"{more['names']:,} different names", more["names"], "Sysmon with its name lookups"),
        row("Anomaly detection", "Several numbers at once", "eight numbers of each host, each against the median of its peers", NUMBERS, f"{sum(len(g) for g in big)} host(s) in {len(big)} role(s)", big, five),
        row("Clustering", "Groups of commands", "commands that share half of their words are one group (Jaccard, single link)", (), more["clusters"] or "no commands", more["clusters"], "commands") | {"came": "Stands beside each rare command: how close its nearest neighbor is"},
        row("Clustering", "Hosts that are alike", "what two hosts share of services, drivers, tasks, autoruns and programs (Jaccard)", UNLIKE, more["alike"] or f"{hosts} host(s)", more["alike"], five),
    ]


def add(evidence: dict, items: list[dict], roles: dict) -> dict:
    """Run the tests above, append their leads to `items`, and return {tests, numbers} for the answer."""
    more = {"big": [h for h in roles.values() if len(h) >= MIN_HOSTS], "pairs": 0, "pair_hosts": 0, "programs": 0, "names": 0, "burst_records": 0, "alike": "", "clusters": "",
            "commands_compared": False, "failed_read": any(not H._state(ev, 4625) for ev in evidence.values())}
    table = []
    for ev in evidence.values():
        a, n = bursts(ev)
        b, m = random_names(ev)
        items += a + b
        more["burst_records"] += n
        more["names"] += m
    a, more["accounts"] = new_hours(evidence)
    items += a
    near: dict = {}
    for role, hosts in sorted(roles.items()):
        pats = {h: [level(c["text"], h) for c in H._commands(evidence[h]) if c["id"] != 7045] for h in hosts}
        near[role] = groups_of([p for ps in pats.values() for p in ps])
        if near[role]:
            groups = Counter(g for g, _, _ in near[role].values())
            more["clusters"] = "; ".join(x for x in (more["clusters"], f"{len(near[role]):,} different commands of {_plural(role, len(hosts))} form {len(groups):,} groups, {sum(v == 1 for v in groups.values()):,} command(s) stand alone") if x)
        full = [h for h in hosts if pats[h] and not H._from(evidence[h], 4688, False) and not H._from(evidence[h], 1, True)]
        more["commands_compared"] = more["commands_compared"] or len(full) >= MIN_HOSTS or any(len(p) >= H.MIN_COMMANDS for p in pats.values())
        a, n = directions(evidence, hosts)
        b, p, on = parents(evidence, hosts, role)
        items += a + b
        more["programs"] += n
        more["pairs"] += p
        more["pair_hosts"] = max(more["pair_hosts"], on)
        if len(hosts) >= MIN_HOSTS:
            a, said, _ = alike(evidence, hosts, role)
            b, t = numbers(evidence, hosts, role)
            items += a + b
            more["alike"] = "; ".join(x for x in (more["alike"], said) if x)
            table.append(t)
    of = {h: role for role, hosts in roles.items() for h in hosts}
    for i in items:             # how alone a rare command stands
        if i["kind"] == H.COMMAND and i.get("text") and i["host"] in of and (hit := near[of[i["host"]]].get(level(i["text"], i["host"]))):
            _, s, other = hit
            i["nearest"] = f"{s:.0%} of its words shared" if s else "nothing shared with any other"
            if s >= ALIKE:
                i["statement"] += f" It is close to another command here: {other[:120]}"
    _one_story(items)
    corroborate(items)
    return {"tests": lambda shown: tests(evidence, shown, more), "numbers": table}
