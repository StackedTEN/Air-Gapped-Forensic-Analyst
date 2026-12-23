"""Windows DHCP and DNS server logs (v2.16): which machine held an address, and which client asked for a name.

Read from the copies in a collected server's package. Both logs are text without a time zone.

DHCP server audit log, `DhcpSrvLog-<day>.log`: comma-separated, one entry per line: ID, Date, Time, Description,
IP Address, Host Name, MAC Address. 10 = new lease, 11 = renewed, 12 = released, 13 = address found in use, 20 = BOOTP address leased.
  https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/dd759178(v=ws.11)
Newer servers explain 16 (deleted), 17 and 18 (expired) in the head of the file itself. Microsoft's sample writes month/day/year.

DNS server debug log, `dns.log`, off by default. The fields are named in the head of the file ("Message logging key"):
date, time, thread, PACKET, packet id, UDP or TCP, Rcv or Snd, remote address, Xid, R for a response, opcode, [flags], type, name.
  https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2003/cc776361(v=ws.10)
  https://docs.nxlog.com/agent/v6.6/xm/msdns.html
Dates follow the server's own format. Names are written with the length before each part: (3)www(7)example(3)com(0).

A time is used only when it is certain: the server's own zone comes from the collection, and the last line of at least one
file has to agree with the time Windows last wrote that file. Otherwise the lines are shown as written and joined to nothing.
Host names in a lease are sent by the client and can be made up.
"""

from __future__ import annotations

import ipaddress
import re
from bisect import bisect_right
from collections import OrderedDict, deque
from datetime import datetime, timedelta, timezone

from . import timeutil

GIVEN, ENDED = {"10": "leased", "11": "renewed", "20": "leased (BOOTP)"}, {"12": "released", "13": "found in use by another machine", "16": "deleted", "17": "expired", "18": "expired"}
KEEP = 400_000                  # rows or client and name pairs kept per server; the rest is counted
AGREES = 600                    # seconds between a file's last line and its last write that still count as the same moment
DAY = 86400
WEEK = 8 * 86400                # Windows' usual lease; a longer silence says nothing about who holds an address
_DAY = re.compile(r"(\d{1,4})([/.-])(\d{1,2})\2(\d{1,4})")
_TIME = re.compile(r"(\d{1,2})[:.](\d\d)[:.](\d\d)(?: ?(AM|PM))?", re.I)
_QUERY = re.compile(r"(\d{1,4}[/.-]\d{1,2}[/.-]\d{1,4}) (\d{1,2}[:.]\d\d[:.]\d\d(?: [AP]M)?) +[0-9A-Fa-f]{1,8} PACKET +(?:[0-9A-Fa-f]{8,16} +)?(?:UDP|TCP) +(Rcv|Snd) +([0-9A-Fa-f:.%]{2,60}) +[0-9A-Fa-f]{4} (.) ([A-Z?]) \[[^\]]{0,60}\] +(\S{1,12}) +(\S{1,1200})\s*")
_START = re.compile(r"(\d{1,4}[/.-]\d{1,2}[/.-]\d{1,4}) (\d{1,2}[:.]\d\d[:.]\d\d(?: [AP]M)?) ")
_PART = re.compile(r"\((\d{1,3})\)")
LIMITS = ["A lease shows which network card held an address. The name beside it was sent by that machine and can be made up.",
          "An address set by hand is in no DHCP log. The log keeps one file for each day of the week.",
          "The DNS log names whoever asked this server. That can be another DNS server that asked for its own clients."]


def _date(text: str, order: str) -> datetime | None:
    m = _DAY.fullmatch(text)
    if not m:
        return None
    parts = dict(zip(order, (int(m.group(1)), int(m.group(3)), int(m.group(4)))))
    year = parts["y"] + (2000 if parts["y"] < 100 else 0)
    try:
        return datetime(year, parts["m"], parts["d"])
    except ValueError:
        return None


def _local(date: str, clock: str, order: str) -> datetime | None:
    day, m = _date(date, order), _TIME.fullmatch(clock.strip())
    if not day or not m:
        return None
    hour, half = int(m.group(1)), (m.group(4) or "").upper()
    if half:
        if not 1 <= hour <= 12:
            return None
        hour = hour % 12 + (12 if half == "PM" else 0)
    try:
        return day.replace(hour=hour, minute=int(m.group(2)), second=int(m.group(3)))
    except ValueError:
        return None


def _offsets(meta: dict) -> list[tuple[datetime, int]]:
    """The server's distance from UTC in minutes, from which moment on, as the collector asked Windows for it."""
    out = []
    for r in meta.get("utc_offsets") if isinstance(meta.get("utc_offsets"), list) else []:
        at = timeutil.parse(r.get("from")) if isinstance(r, dict) else None
        if at and isinstance(r.get("minutes"), int) and abs(r["minutes"]) <= 15 * 60:
            out.append((at, r["minutes"]))
    return sorted(out)


def _utc(local: datetime | None, offsets: list) -> str:
    """The one moment a local time can mean, '' when there is none or when a clock change makes it two."""
    fits = set()
    for i, (start, minutes) in enumerate(offsets):
        try:
            at = (local - timedelta(minutes=minutes)).replace(tzinfo=timezone.utc) if local else None
        except OverflowError:
            return ""
        if at and at >= start and (i + 1 == len(offsets) or at < offsets[i + 1][0]):
            fits.add(at)
    return fits.pop().strftime("%Y-%m-%dT%H:%M:%SZ") if len(fits) == 1 else ""


def _order(pattern: str) -> str:
    """The order of day, month and year in a Windows date pattern (dd.MM.yyyy -> dmy), '' when it says none."""
    order = re.sub(r"(.)\1*", r"\1", re.sub(r"[^dmy]", "", pattern.lower()))
    return order if sorted(order) == ["d", "m", "y"] else ""


def _address(text: str) -> str:
    try:
        a = ipaddress.ip_address(text.split("%")[0])
    except ValueError:
        return ""
    return str(getattr(a, "ipv4_mapped", None) or a)


def dns_name(text: str) -> str:
    """(3)www(7)example(3)com(0) -> www.example.com, when each length is right; a dotted name stays as it is."""
    if not text.startswith("("):
        return text.strip(".").lower()
    parts, at = [], 0
    while m := _PART.match(text, at):
        n, at = int(m.group(1)), m.end()
        if n == 0:
            return ".".join(parts).lower() if at == len(text) and parts else ""
        parts.append(text[at:at + n])
        at += n
        if len(parts[-1]) != n:
            return ""
    return ""


def _lines(path):
    with open(path, "rb") as f:
        head = f.read(2)
        f.seek(0)
        coding = "utf-16" if head in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
        for n, raw in enumerate(iter(lambda: f.readline(4096), b"") if coding != "utf-16" else (x.encode() for x in f.read(1 << 28).decode("utf-16", "replace").splitlines()), 1):
            yield n, raw.decode("utf-8", "replace").rstrip("\r\n")


def _printable(text: str, most: int = 255) -> str:
    return "".join(c if c.isprintable() else "?" for c in text)[:most]


def _confirm(last: dict, written: dict, orders: list[str], offsets: list) -> tuple[str, str]:
    """Which date order makes a file's last line agree with its last write: (order, file), ('', '') when none does or two do."""
    good = {}
    for order in orders:
        for name, (date, clock) in last.items():
            gap = timeutil.seconds_between(written.get(name), _utc(_local(date, clock, order), offsets))
            if gap is not None and abs(gap) <= AGREES:
                good.setdefault(order, name)
    return next(iter(good.items())) if len(good) == 1 else ("", "")


def _spans(moments: dict) -> list[dict]:
    """First and last line of each day the log has, as moments."""
    return sorted(({"at": a, "written": b} for a, b in moments.values() if a and b), key=lambda x: timeutil.key(x["at"]))


def read_dhcp(files: list, meta: dict) -> dict:
    """[(name in the package, path, last write)], oldest first -> {"rows", "files", "confirmed", "days", ...}. Past the cap the newest rows stay."""
    rows, last, total, unread, days, addresses = deque(maxlen=KEEP), {}, 0, 0, {}, {}
    for name, path, _ in files:
        for n, line in _lines(path):
            p = line.split(",", 7)
            if len(p) < 7 or not p[0].strip().isdigit() or not _DAY.fullmatch(p[1].strip()):
                unread += bool(line[:1].isdigit() and "," in line)
                continue
            code, date, clock = p[0].strip().zfill(2), p[1].strip(), p[2].strip()
            last[name] = (date, clock)
            days.setdefault((name, date), [(date, clock), None])[1] = (date, clock)
            if code == "02":
                total += 1
                rows.append({"date": date, "clock": clock, "id": code, "what": "log paused, the disk was full", "ip": "", "name": "", "mac": "", "file": name, "line": n, "ts": ""})
                continue
            if code not in GIVEN and code not in ENDED:
                continue
            ip = addresses.setdefault(p[4], _address(p[4].strip()))
            if ip:
                total += 1
                rows.append({"date": date, "clock": clock, "id": code, "what": GIVEN.get(code) or ENDED[code], "ip": ip, "name": _printable(p[5].strip()), "mac": _printable(p[6].strip(), 40), "file": name, "line": n, "ts": ""})
    offsets = _offsets(meta)
    order, by = _confirm(last, {f[0]: f[2] for f in files}, ["mdy"], offsets)
    at = (lambda t: _utc(_local(*t, order), offsets)) if order else (lambda t: "")
    for r in rows:
        r["ts"] = at((r["date"], r["clock"]))
    spans = _spans({k: (at(a), at(b)) for k, (a, b) in days.items()})
    if total > len(rows) and (kept := next((r["ts"] for r in rows if r["ts"]), "")):        # what was dropped is not covered
        spans = [{**d, "at": max(d["at"], kept, key=timeutil.key)} for d in spans if timeutil.key(d["written"]) >= timeutil.key(kept)]
    return {"rows": list(rows), "files": [f[0] for f in files], "confirmed": bool(order), "by": by, "cut": total - len(rows), "unread": unread, "zone": str(meta.get("time_zone") or ""),
            "days": spans}


def read_dns(files: list, meta: dict) -> dict:
    """Queries this server received, counted per client, name and hour, because an address can change hands within a day. Past the cap the newest stay."""
    pairs: OrderedDict = OrderedDict()
    last, first, cut, unread, queries, names, addresses = {}, {}, 0, 0, 0, {}, {}
    for name, path, _ in files:
        for n, line in _lines(path):
            if " PACKET " not in line:
                continue
            last[name] = line
            first.setdefault(name, line)
            if " Rcv " not in line:
                continue
            m = _QUERY.fullmatch(line)
            if not m:
                unread += 1
                continue
            if m.group(5) == "R" or m.group(6) != "Q":
                continue
            if len(names) > KEEP:
                names.clear()
            who, what = addresses.setdefault(m.group(4), _address(m.group(4))) if len(addresses) <= KEEP else _address(m.group(4)), names.get(m.group(8))
            if what is None:
                what = names[m.group(8)] = _printable(dns_name(m.group(8)))
            if not who or not what:
                unread += 1
                continue
            queries += 1
            date, clock = m.group(1), m.group(2)
            key = (who, what, date, clock[:2], clock[-2:] if clock[-1] in "Mm" else "")
            seen = pairs.get(key)
            if seen:
                seen["count"] += 1
                seen["to"] = (date, clock)
                continue
            if len(pairs) >= KEEP:
                pairs.popitem(last=False)
                cut += 1
            pairs[key] = {"client": who, "name": what, "count": 1, "from": (date, clock), "to": (date, clock), "file": name, "line": n}
    offsets, mine = _offsets(meta), _order(str(meta.get("short_date") or ""))
    stamp = {k: tuple(m.groups()) for k, x in last.items() if (m := _START.match(x))}
    order, by = _confirm(stamp, {f[0]: f[2] for f in files}, [mine] if mine else ["mdy", "dmy", "ymd"], offsets)
    at = (lambda t: _utc(_local(*t, order), offsets)) if order else (lambda t: "")
    rows = [{"client": p["client"], "name": p["name"], "count": p["count"], "first": at(p["from"]), "last": at(p["to"]), "written": " ".join(p["from"]), "file": p["file"], "line": p["line"]} for p in pairs.values()]
    begins = {k: tuple(m.groups()) for k, x in first.items() if (m := _START.match(x))}
    return {"rows": rows, "files": [f[0] for f in files], "confirmed": bool(order), "by": by, "cut": cut, "unread": unread, "queries": queries, "zone": str(meta.get("time_zone") or ""),
            "days": _spans({k: (at(begins[k]), at(stamp[k])) for k in stamp if k in begins})}


def load(root, manifest: dict, ev) -> None:
    """Read the copies in a verified package. Only a file the custody list covers is read."""
    listed = {f.get("name") for f in manifest.get("files", []) or [] if isinstance(f, dict)}
    for source, attr, read in (("DHCP server log", "dhcp", read_dhcp), ("DNS server log", "dns_server", read_dns)):
        files = [(str(r["name"]), root / str(r["name"]), str(r.get("last_written") or "")) for r in ev.raw_files
                 if r.get("source") == source and r.get("sha256") and not r.get("error") and r.get("name") in listed and (root / str(r["name"])).is_file()]
        if not files:
            continue
        try:
            files.sort(key=lambda f: (timeutil.key(f[2]), f[0]))
            setattr(ev, attr, read(files, ev.host_meta or {}))
            ev.parsed_files[source] = {"file": files[0][0], "parsed": True, "error": ""}
        except Exception as exc:  # noqa: BLE001 - one damaged file never stops the rest of a package
            ev.parsed_files[source] = {"file": files[0][0], "parsed": False, "error": f"{type(exc).__name__}: {exc}"}


def _index(evidence: dict) -> tuple[dict, dict, dict, dict]:
    """Per address: every server's lease rows in the order of time, and the stretches in which a row without a usable
    time may lie. Then the hours each server's log covers, and when it was paused. Built once."""
    first = next((ev for ev in evidence.values() if ev.dhcp), None)
    if first is None:
        return {}, {}, {}, {}
    key = tuple(id(ev.dhcp) for ev in evidence.values())
    if first.dhcp.get("_index", (None,))[0] != key:
        rows, doubts, spans, paused = {}, {}, {}, {}
        for server, ev in evidence.items():
            got = ev.dhcp.get("rows", []) if ev.dhcp else []
            stamps = [timeutil.parse(r["ts"]) for r in got]
            after, later = [None] * len(got), None                     # the next usable time after each row
            for i in range(len(got) - 1, -1, -1):
                after[i] = later
                later = stamps[i] or later
            before = None
            for i, r in enumerate(got):
                if stamps[i]:
                    before = stamps[i]
                    if r["id"] == "02":
                        paused.setdefault(server, []).append(before)
                    else:
                        rows.setdefault(r["ip"], {}).setdefault(server, []).append((before, i, r))
                else:
                    doubts.setdefault(r["ip"], []).append((before, after[i]))
            spans[server] = [(timeutil.parse(d["at"]), timeutil.parse(d["written"])) for d in ev.dhcp.get("days", [])] if ev.dhcp else []
        for servers in rows.values():
            for k, v in servers.items():
                v.sort(key=lambda x: x[:2])
                servers[k] = ([x[0] for x in v], v)
        first.dhcp["_index"] = (key, rows, doubts, spans, paused)
    return first.dhcp["_index"][1:]


def _covered(spans: list, start, end) -> bool:
    """Whether a log runs from one moment to the other: it does not end before, and no whole day is missing in between."""
    at = start
    for a, b in spans:
        if b < at:
            continue
        if (a - at).total_seconds() >= DAY:
            return False
        at = max(at, b)
        if at >= end:
            return True
    return False


def holder(evidence: dict, address: str, ts: str) -> dict:
    """The lease that covers this address at this moment: {name, mac, server, ts, ref}, {} when no log settles it."""
    rows, doubts, spans, paused = _index(evidence)
    when = timeutil.parse(ts)
    if address not in rows or not when:
        return {}
    last = {}                                   # the last word of every server that knows this address
    for server, (times, all_rows) in rows[address].items():
        if n := bisect_right(times, when):
            last[server] = all_rows[n - 1]
    if not last:
        return {}
    server = max(last, key=lambda s: last[s][0])
    given, _, r = last[server]
    if r["id"] not in GIVEN or (when - given).total_seconds() > WEEK:
        return {}
    if any(x["id"] in GIVEN and x["mac"].lower() != r["mac"].lower() for _, _, x in last.values()):
        return {}
    if any((lo is None or lo <= when) and (hi is None or hi >= given) for lo, hi in doubts.get(address, [])):
        return {}                               # a record of this address without a usable time may lie in between
    if any(given <= t <= when for t in paused.get(server, [])) or not all(_covered(spans[s], given, when) for s in rows[address]):
        return {}
    return {"name": r["name"], "mac": r["mac"], "server": server, "ts": r["ts"], "ref": f"{server} {r['file']} line {r['line']}: address {r['what']} to {r['name'] or 'a machine without a name'} ({r['mac'] or 'no MAC'}) at {r['ts']}"}


def asked_for(evidence: dict, names) -> list[dict]:
    """Every client that asked a collected DNS server for one of these names or for a name under one of them."""
    wanted = {n.lower().strip(".") for n in names if n}
    out = []
    for server, ev in evidence.items():
        for r in ev.dns_server.get("rows", []) if ev.dns_server else []:
            parts = r["name"].split(".")
            hit = next((n for i in range(len(parts) - 1) if (n := ".".join(parts[i:])) in wanted), "")
            if hit:
                out.append({**r, "server": server, "wanted": hit, "ref": f"{server} {r['file']} line {r['line']}: {r['client']} asked for {r['name']}, {r['count']} time(s), {r['first'] or r['written'] + ' as written'}" + (f" to {r['last']}" if r["last"] != r["first"] else "")})
    return sorted(out, key=lambda r: (not r["first"], timeutil.key(r["first"]), r["server"], r["client"], r["name"]))


def _problems(server: str, ev) -> list[str]:
    """What keeps a server's logs from settling a question. Nothing here is a clean result."""
    from .coverage import source_rows
    out = []
    for what, got, key in (("DHCP", ev.dhcp, "DHCP server log"), ("DNS", ev.dns_server, "DNS server log")):
        states = [r for r in source_rows(ev) if r.get("source") == key]
        lost = [str(f.get("name") or f.get("path") or "?") for f in ev.raw_files if f.get("source") == key and (not got or f.get("name") not in got["files"])]
        bad = [r for r in states if r["state"] not in ("read", "absent")]
        if bad and (not got or bad[0]["state"] == "partial"):
            out.append(f"{server}: its {what} server log was " + (f"read only in part: {bad[0].get('detail', '')}" if got else f"not read ({bad[0]['state']}{': ' + str(bad[0]['detail']) if bad[0].get('detail') else ''})") + ". Nothing found there is not a clean result.")
        if lost:
            out.append(f"{server}: {len(lost)} file(s) of its {what} server log did not arrive or could not be read ({_printable(', '.join(lost))}). Nothing found there is not a clean result.")
        if not got:
            continue
        if not got["confirmed"]:
            out.append(f"{server}: the times in its {what} log could not be confirmed against the time the file was last written, so they are shown as written and joined to nothing.")
        if got["unread"]:
            out.append(f"{server}: {got['unread']:,} line(s) of its {what} log were not understood.")
        if got["cut"]:
            out.append(f"{server}: {got['cut']:,} older row(s) of its {what} log were not kept.")
        if what == "DNS" and not got["queries"]:
            out.append(f"{server}: its DNS log holds no query from a client, so it can show nobody who asked.")
    return out


def records(evidence: dict, address: str = "", name: str = "", most: int = 60) -> dict:
    """Who held an address, and who asked for a name, from every collected DHCP and DNS server."""
    leases, notes, servers, asked, maybe = [], [], set(), {}, set()
    whole = name.lower()
    for server, ev in sorted(evidence.items()):
        problems = _problems(server, ev)
        notes += problems
        if ev.dhcp or ev.dns_server or problems:
            servers.add(server)
        for what, got in (("DHCP", ev.dhcp), ("DNS", ev.dns_server)):
            if got and got["days"]:
                notes.append(f"{server}: its {what} log covers {got['days'][0]['at']} to {max((d['written'] for d in got['days']), key=timeutil.key)}.")
        for r in ev.dhcp.get("rows", []) if ev.dhcp else []:
            own = r["name"].lower().rstrip(".")
            if address and r["ip"] == address or whole and own and (own == whole or "." not in whole and own.split(".")[0] == whole):
                leases.append({**r, "server": server})
            elif whole and "." not in own and own and own == whole.split(".")[0]:
                maybe.add(_printable(r["name"]))
    leases.sort(key=lambda r: (not r["ts"], timeutil.key(r["ts"]), r["server"], r["file"], r["line"]))
    rows = asked_for(evidence, [name]) if name else []
    if address:
        rows += [{**r, "server": s, "wanted": "", "ref": f"{s} {r['file']} line {r['line']}"} for s, ev in evidence.items() for r in (ev.dns_server.get("rows", []) if ev.dns_server else []) if r["client"] == address]
    for r in rows:                              # one line for a client and a name, from its hours
        k = (r["server"], r["client"], r["name"])
        if k not in asked:
            asked[k] = {**r, "ref": f"{r['server']} {r['file']} line {r['line']}"}
            continue
        asked[k]["count"] += r["count"]
        asked[k]["last"] = max(asked[k]["last"], r["last"], key=timeutil.key)
    found = list(asked.values())
    if maybe:
        notes.append(f"Leases name {', '.join(sorted(maybe))} without a domain, which may be this machine. Ask for that name to see them.")
    if not servers:
        notes.append("No package in this case holds a DHCP or DNS server log. Collect the servers that give out the addresses and answer the names.")
    return {"address": address, "name": name, "servers": sorted(servers), "lease_count": len(leases), "leases": leases[-most:], "asked_count": len(found), "asked": found[:most], "notes": notes, "limits": LIMITS}
