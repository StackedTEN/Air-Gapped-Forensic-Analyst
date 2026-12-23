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
from datetime import datetime, timedelta, timezone

from . import timeutil

GIVEN, ENDED = {"10": "leased", "11": "renewed", "20": "leased (BOOTP)"}, {"12": "released", "13": "found in use by another machine", "16": "deleted", "17": "expired", "18": "expired"}
KEEP = 400_000                  # rows or client and name pairs kept per server; the rest is counted
AGREES = 600                    # seconds between a file's last line and its last write that still count as the same moment
WEEK = 8 * 86400                # Windows' usual lease; a longer silence says nothing about who holds an address
_DAY = re.compile(r"(\d{1,4})([/.-])(\d{1,2})\2(\d{1,4})")
_TIME = re.compile(r"(\d{1,2})[:.](\d\d)[:.](\d\d)(?: ?(AM|PM))?", re.I)
_QUERY = re.compile(r"(\d{1,4}[/.-]\d{1,2}[/.-]\d{1,4}) (\d{1,2}[:.]\d\d[:.]\d\d(?: [AP]M)?) +[0-9A-Fa-f]{1,8} PACKET +(?:[0-9A-Fa-f]{8,16} +)?(?:UDP|TCP) +(Rcv|Snd) +([0-9A-Fa-f:.%]{2,60}) +[0-9A-Fa-f]{4} (.) ([A-Z?]) \[[^\]]{0,60}\] +(\S{1,12}) +(\S{1,1200})\s*")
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
        at = (local - timedelta(minutes=minutes)).replace(tzinfo=timezone.utc) if local else None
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


def read_dhcp(files: list, meta: dict) -> dict:
    """[(name in the package, path, last write)] -> {"rows", "files", "confirmed", ...}"""
    rows, last, cut, unread = [], {}, 0, 0
    for name, path, _ in files:
        for n, line in _lines(path):
            p = line.split(",")
            if len(p) < 7 or not p[0].strip().isdigit() or not _DAY.fullmatch(p[1].strip()):
                unread += bool(line[:1].isdigit() and "," in line)
                continue
            code = p[0].strip().zfill(2)
            last[name] = (p[1].strip(), p[2].strip())
            if code not in GIVEN and code not in ENDED or not _address(p[4].strip()):
                continue
            if len(rows) >= KEEP:
                cut += 1
                continue
            rows.append({"date": p[1].strip(), "clock": p[2].strip(), "id": code, "what": GIVEN.get(code) or ENDED[code], "ip": _address(p[4].strip()), "name": _printable(p[5].strip()), "mac": _printable(p[6].strip(), 40), "file": name, "line": n, "ts": ""})
    offsets = _offsets(meta)
    order, by = _confirm(last, {f[0]: f[2] for f in files}, ["mdy"], offsets)
    for r in rows:
        r["ts"] = _utc(_local(r["date"], r["clock"], order), offsets) if order else ""
    return {"rows": rows, "files": [f[0] for f in files], "confirmed": bool(order), "by": by, "cut": cut, "unread": unread, "zone": str(meta.get("time_zone") or "")}


def read_dns(files: list, meta: dict) -> dict:
    pairs: dict = {}
    last, cut, unread, lines = {}, 0, 0, 0
    for name, path, _ in files:
        for n, line in _lines(path):
            if " PACKET " not in line:
                continue
            m = _QUERY.fullmatch(line)
            if not m:
                unread += 1
                continue
            lines += 1
            last[name] = (m.group(1), m.group(2))
            if m.group(3) != "Rcv" or m.group(5) == "R" or m.group(6) != "Q":
                continue
            who, what = _address(m.group(4)), dns_name(m.group(8))
            if not who or not what:
                unread += 1
                continue
            seen = pairs.get((who, what))
            at = (m.group(1), m.group(2), name, n)
            if seen:
                seen["count"] += 1
                seen["to"] = at
            elif len(pairs) >= KEEP:
                cut += 1
            else:
                pairs[who, what] = {"client": who, "name": _printable(what), "count": 1, "from": at, "to": at}
    offsets, mine = _offsets(meta), _order(str(meta.get("short_date") or ""))
    order, by = _confirm(last, {f[0]: f[2] for f in files}, list(dict.fromkeys([mine] if mine else ["mdy", "dmy", "ymd"])), offsets)
    rows = []
    for p in pairs.values():
        first, end = (_utc(_local(at[0], at[1], order), offsets) if order else "" for at in (p["from"], p["to"]))
        if first and end and timeutil.key(first) > timeutil.key(end):        # the log starts over in one file, or the files were not read in time order
            first, end, p["from"], p["to"] = end, first, p["to"], p["from"]
        rows.append({"client": p["client"], "name": p["name"], "count": p["count"], "first": first, "last": end, "written": " ".join(p["from"][:2]), "file": p["from"][2], "line": p["from"][3]})
    return {"rows": rows, "files": [f[0] for f in files], "confirmed": bool(order), "by": by, "cut": cut, "unread": unread, "queries": lines, "zone": str(meta.get("time_zone") or "")}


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
        except (OSError, ValueError, MemoryError) as exc:
            ev.parsed_files[source] = {"file": files[0][0], "parsed": False, "error": f"{type(exc).__name__}: {exc}"}


def holder(evidence: dict, address: str, ts: str) -> dict:
    """The lease that covers this address at this moment: {name, mac, server, ts, ref}, {} when no log settles it."""
    if not address or not timeutil.parse(ts):
        return {}
    found = []
    for server, ev in evidence.items():
        index = ev.dhcp.get("_by_ip") if ev.dhcp else None
        if index is None and ev.dhcp:
            index = {}
            for r in ev.dhcp["rows"]:
                if r["ts"]:
                    index.setdefault(r["ip"], []).append(r)
            for rows in index.values():
                rows.sort(key=lambda r: (timeutil.key(r["ts"]), r["file"], r["line"]))
            ev.dhcp["_by_ip"] = index
        before = [r for r in (index or {}).get(address, []) if timeutil.seconds_between(ts, r["ts"]) >= 0]
        if before and before[-1]["id"] in GIVEN and timeutil.seconds_between(ts, before[-1]["ts"]) <= WEEK:
            r = before[-1]
            found.append({"name": r["name"], "mac": r["mac"], "server": server, "ts": r["ts"], "ref": f"{server} {r['file']} line {r['line']}: address {r['what']} to {r['name'] or 'a machine without a name'} ({r['mac'] or 'no MAC'}) at {r['ts']}"})
    return found[0] if found and len({f["mac"].lower() for f in found}) == 1 else {}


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


def records(evidence: dict, address: str = "", name: str = "", most: int = 60) -> dict:
    """Who held an address, and who asked for a name, from every collected DHCP and DNS server."""
    from .coverage import source_state
    leases, notes, servers = [], [], []
    for server, ev in sorted(evidence.items()):
        for what, got, key in (("DHCP", ev.dhcp, "DHCP server log"), ("DNS", ev.dns_server, "DNS server log")):
            state = source_state(ev, key)
            if not got:
                if state not in ("absent", "not collected", ""):
                    servers.append(server)
                    notes.append(f"{server}: its {what} server log was not read ({state}). Nothing found there is not a clean result.")
                continue
            servers.append(server)
            if state == "partial":
                notes.append(f"{server}: its {what} server log was read only in part.")
            if not got["confirmed"]:
                notes.append(f"{server}: the times in its {what} log could not be confirmed against the time the file was last written, so they are shown as written and joined to nothing.")
            if got["unread"]:
                notes.append(f"{server}: {got['unread']:,} line(s) of its {what} log were not understood.")
            if got["cut"]:
                notes.append(f"{server}: {got['cut']:,} more row(s) of its {what} log were not kept.")
        for r in ev.dhcp.get("rows", []) if ev.dhcp else []:
            if address and r["ip"] == address or name and r["name"].lower().split(".")[0] == name.lower().split(".")[0]:
                leases.append({**r, "server": server})
    leases.sort(key=lambda r: (not r["ts"], timeutil.key(r["ts"]), r["server"], r["file"], r["line"]))
    asked = asked_for(evidence, [name]) if name else []
    if address:
        asked += [{**r, "server": s, "wanted": "", "ref": f"{s} {r['file']} line {r['line']}"} for s, ev in evidence.items() for r in (ev.dns_server.get("rows", []) if ev.dns_server else []) if r["client"] == address]
    if not servers:
        notes.append("No package in this case holds a DHCP or DNS server log. Collect the servers that give out the addresses and answer the names.")
    return {"address": address, "name": name, "servers": sorted(set(servers)), "lease_count": len(leases), "leases": leases[-most:], "asked_count": len(asked), "asked": asked[:most], "notes": notes, "limits": LIMITS}
