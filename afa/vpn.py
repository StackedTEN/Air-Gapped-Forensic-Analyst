"""VPN logs, and the Windows logons that came through them.

A VPN hands each client an inside address. When a Windows logon (4624) comes from that address while the
session held it, the session's login says who was behind it and from which outside address. That is how a
case can go back to the VPN login.

Read, line by line, from the text each device writes (syslog or its export):

  Cisco ASA         722051, 713228, 751025 (address assigned), 113039, 716001, 113019, 716002 (end), 113005,
                    113015, 716039 (rejected). Cisco Secure Firewall ASA Series Syslog Messages
  FortiGate         key=value event logs of subtype vpn: tunnel-up, tunnel-down, ssl-login-fail.
                    FortiOS Log Message Reference 39947, 39948, 39426
  GlobalProtect     PAN-OS GLOBALPROTECT syslog, in the documented order of its fields; Event Descriptions for the
                    GlobalProtect Logs in PAN-OS
  SonicWall         id=firewall key=value: m=1080, 237, 139 (login), 263, 24 (logout), 140, 32, 33, 1585 (denied).
                    SonicOS 6.5.4 Log Events Reference Guide
  NetScaler         SSLVPN LOGIN and LOGOUT, AAA LOGIN_FAILED. Citrix CTX464125, CTX550269

What a log leaves out is said, never filled in. A time without a zone, or without a year, is not a time that
can be compared: such lines are listed with the time as written, and joined to a logon only when the operator
gives the zone or the year. A login or a logout whose other half is missing is said to be so. SonicOS's guide has no message that ties a user to the address the client got.
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import io
import re
import zlib
from bisect import bisect_right
from collections import Counter
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatch
from ipaddress import ip_address
from pathlib import Path

from . import timeutil

SLACK = 300                         # s: how far outside a session a logon may lie and still be shown, marked as such
OPEN_FOR = 24 * 3600                # s: how long a session without a recorded end is followed
ONE_LOGIN = 300                     # s: how far apart the lines of one login may lie
SAME_END = 120                      # s: how far an end's own duration may miss the login it belongs to
ACCOUNT_LEAD = 7 * 24 * 3600        # s: how long before an account first moved a VPN logon with it is still pointed out
MAX_LINE = 1 << 16
MONTHS = {m: i for i, m in enumerate("jan feb mar apr may jun jul aug sep oct nov dec".split(), 1)}
_ISO = re.compile(r"\b(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?!\d)(?:\.\d{1,9}(?!\d))?(?:\s?(Z\b|UTC\b|GMT\b|[+-]\d\d:?\d\d(?!\d)))?")
_NAMED = re.compile(r"\b(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\s{1,3}(\d{1,2})\s{1,3}(?:(\d{4})\s)?(\d\d):(\d\d):(\d\d)(?:\.\d{1,9})?(?:\s(UTC|GMT)\b)?", re.I)
_SLASHED = re.compile(r"\b(\d{4})/(\d\d)/(\d\d) (\d\d):(\d\d):(\d\d)")
_US = re.compile(r"\b(?:(\d\d)/(\d\d)/(\d{4})|(\d{4})/(\d\d)/(\d\d)):(\d\d):(\d\d):(\d\d)(?:\s(GMT|UTC))?")
_PAIR = re.compile(r'(\w{1,40})=(?:"([^"]*)"|(\S*))')
_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def zone_of(text: str):
    """'+02:00', '-0600', 'UTC' or a zone name such as 'America/Chicago'."""
    t = (text or "").strip()
    if not t:
        return None
    if t.upper() in ("UTC", "GMT", "Z"):
        return timezone.utc
    m = re.fullmatch(r"([+-])(\d\d):?(\d\d)", t)
    if m:
        minutes = (int(m[2]) * 60 + int(m[3])) * (-1 if m[1] == "-" else 1)
        if abs(minutes) <= 14 * 60:
            return timezone(timedelta(minutes=minutes))
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(t)
    except Exception:
        raise ValueError(f"'{text}' is not a time zone. Use an offset such as -06:00, or UTC, or a name such as America/Chicago") from None


class _Clock:
    """Turns a line's own time into an instant, or says what is missing."""

    def __init__(self, zone: str = "", year: int | None = None) -> None:
        self.zone, self.year = zone_of(zone), year                 # year: only whether one was given. _years() settles which, once a file is read
        self.missing: Counter = Counter()

    def make(self, y, mo, d, h, mi, s, zone="") -> tuple[str, str]:
        stated = (f"{y:04d}-" if y else "") + f"{mo:02d}-{d:02d} {h:02d}:{mi:02d}:{s:02d}" + (f" {zone}" if zone else "")
        if not y:
            if not self.year:
                self.missing["year"] += 1
            return "", stated
        try:
            tz = zone_of(zone) if zone else self.zone
        except ValueError:
            self.missing["valid date"] += 1
            return "", stated
        if tz is None:
            self.missing["zone"] += 1
            return "", stated
        try:
            return datetime(y, mo, d, h, mi, s, tzinfo=tz).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), stated
        except (ValueError, OverflowError):
            self.missing["valid date"] += 1
            return "", stated

    def find(self, text: str) -> tuple[str, str]:
        """The device's own time in a line's head: the last one before the message, a full one first."""
        best = None
        for m in _ISO.finditer(text):
            best = (2 if m[7] else 1, m.start(), (*map(int, m.groups()[:6]), m[7] or ""))
        for m in _NAMED.finditer(text):
            rank = (2 if m[7] else 1) if m[3] else 0
            if best is None or rank >= best[0]:
                best = (rank, m.start(), (int(m[3] or 0), MONTHS[m[1].lower()], int(m[2]), int(m[4]), int(m[5]), int(m[6]), m[7] or ""))
        if best is None:
            self.missing["time"] += 1
            return "", ""
        return self.make(*best[2])


def _ip(v: str) -> str:
    """An address in one written form; '' for a blank, a placeholder or anything else."""
    try:
        a = ip_address((v or "").strip().strip('"[]<>').split("%")[0])
    except ValueError:
        return ""
    a = getattr(a, "ipv4_mapped", None) or a
    return "" if a.is_unspecified else str(a)


def _seconds(v: str) -> int | None:
    """'3h:20m:00s', '1d 2h:03m:04s', '03:20:00' or '12000' in seconds."""
    v = (v or "").strip()
    if re.fullmatch(r"[0-9]{1,9}", v):
        return int(v)
    m = re.fullmatch(r"(?:(\d{1,4})d,?\s)?(\d{1,4})h:(\d{1,2})m:(\d{1,2})s|(\d{1,4}):(\d\d):(\d\d)", v)
    if not m:
        return None
    d, h, mi, s = (m[1], m[2], m[3], m[4]) if m[2] else (0, m[5], m[6], m[7])
    return int(d or 0) * 86400 + int(h) * 3600 + int(mi) * 60 + int(s)


def _event(vendor, kind, clock_pair, user="", public="", assigned="", key="", **more) -> dict:
    ts, stated = clock_pair
    return {"vendor": vendor, "kind": kind, "ts": ts, "stated": stated, "user": user.strip().strip('"*<>'), "public_ip": _ip(public),
            "assigned_ip": _ip(assigned), "key": key, **more}


# --------------------------------------------------------------------------
# one function per vendor: a line -> an event, or None when the line is not about a VPN login
# --------------------------------------------------------------------------
_ASA = re.compile(r"%(?:ASA|FTD)(?:-\w{1,10})?-\d-(\d{6}):\s*(.*)")
# the last "IP <...>" is the device's own: a user name can hold the same words
_ASA_WHO = re.compile(r"Group\s?=?\s?<?(.{0,200}?)>?,?\sUser(?:name)?\s?=?\s?<?(.{0,200})>?,?\sIP\s?=?\s?<?([0-9A-Fa-f.:]{2,45})>?(?=[,:\s]|$)")
_ASA_IKE2 = re.compile(r"Local:\S{1,60}\sRemote:([0-9A-Fa-f.:]{2,45}):\d{1,5}\sUsername:(.{0,200})\sGroup:(.{0,200}?)\sIPv4 Address=([\d.]{7,15})")
_ASA_IDS = {"722051": "assigned", "713228": "assigned", "751025": "assigned", "113039": "login", "716001": "login", "113019": "logout", "716002": "logout",
            "113005": "failed", "113015": "failed", "716039": "failed"}


def _asa(line: str, clock: _Clock) -> dict | None:
    m = _ASA.search(line)
    if not m or m[1] not in _ASA_IDS:
        return None
    number, kind, text, head = m[1], _ASA_IDS[m[1]], m[2], line[:m.start()]
    when = clock.find(head)
    named = re.search(r"([\w.-]{1,100})\s?:?\s?$", _NAMED.sub(" ", _ISO.sub(" ", head[-300:])))         # "<166>TIME fw-01 : %ASA-..."; many lines name no device
    device = named[1] if named else ""
    if number in ("113005", "113015"):
        head, _, tail = text.rpartition("user IP")
        ip = re.match(r"\s?=\s?([0-9A-Fa-f.:]{2,45})", tail)
        user = re.search(r":\s?user\s?=\s?(.{0,200})", head or text)
        why = re.search(r"reason\s?=\s?([^:]{0,200})", text)
        return _event("Cisco ASA", "failed", when, user[1].strip(" :") if user else "", ip[1].rstrip(":") if ip else "", reason=why[1].strip() if why else "", device=device)
    if number == "751025":
        w = _ASA_IKE2.match(text)
        return _event("Cisco ASA", kind, when, w[2], w[1], w[4], key=f"{w[2].lower()}|{_ip(w[1])}", group=w[3], device=device) if w else None
    w = _ASA_WHO.match(text)                                        # each of these messages starts with its group
    if not w:
        return None
    user, ip = w[2].rstrip(">,"), w[3].rstrip(":,.")
    got = re.match(r"\s?IPv4 Address\s?<?([\d.]{7,15})|,?\s?Assigned private IP address\s([\d.]{7,15})", text[w.end():]) if kind == "assigned" else None
    long = re.search(r"Duration:\s?([^,]{1,40})", text[w.end():])
    why = re.search(r"Reason:\s?(.{0,200})$", text)
    return _event("Cisco ASA", kind, when, user, ip, (got[1] or got[2]) if got else "", key=f"{user.lower()}|{_ip(ip)}", group=w[1], reason=why[1] if why else "",
                  seconds=_seconds(long[1]) if long else None, device=device, form=number)


def _pairs(line: str) -> dict:
    """key=value fields. The first one counts: a user name can hold text of the same form. An address given twice, differently, is not used."""
    out: dict[str, str] = {}
    for k, a, b in _PAIR.findall(line):
        k, v = k.lower(), a or b
        if out.setdefault(k, v) != v and k in ("remip", "src", "tunnelip", "assignip"):
            out[k] = ""
    return out


def _fortigate(line: str, clock: _Clock) -> dict | None:
    if "subtype=" not in line or not re.search(r'subtype="?vpn"?', line):
        return None
    f = _pairs(line)
    kind = {"tunnel-up": "login", "tunnel-down": "logout", "ssl-login-fail": "failed"}.get(f.get("action", ""))
    user = next((u for u in (f.get("user", ""), f.get("xauthuser", "")) if u not in ("", "N/A")), "")       # IPsec dial-up names the user in xauthuser
    if not kind or not user and kind != "failed":
        return None
    tick = f.get("eventtime", "")
    if re.fullmatch(r"[0-9]+", tick) and len(tick) in (10, 13, 16, 19):             # since 1970 UTC, in s, ms, us or ns
        when = (datetime.fromtimestamp(int(tick[:10]), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), f"{f.get('date', '')} {f.get('time', '')} {f.get('tz', '')}".strip())
    else:
        when = clock.find(f"{f.get('date', '')} {f.get('time', '')}{f.get('tz', '')}")
    inside = _ip(f.get("tunnelip", "")) or _ip(f.get("assignip", ""))
    if kind == "login" and inside:
        kind = "assigned"
    tunnel, device = f.get("tunnelid", ""), f.get("devname", "") or f.get("devid", "")
    return _event("FortiGate", kind, when, user, f.get("remip", ""), inside, key=tunnel if tunnel not in ("", "0") else "", group=f.get("group", ""),
                  reason=f.get("reason", ""), device=device, seconds=_seconds(f.get("duration", "")) if kind == "logout" else None)


# the documented order of a GLOBALPROTECT log's fields, from 0
_GP = {"event": 8, "stage": 9, "user": 12, "machine": 14, "public": 15, "private": 17, "reason": 25, "error": 26, "status": 28, "high_res": 36, "device": 47}

_GP_LOGIN = {"gateway-auth", "gateway-register", "gateway-getconfig", "gateway-setup-ssl", "gateway-setup-ipsec", "gateway-connected", "clientlessvpn-login"}
_GP_END = {"gateway-logout", "gateway-config-release", "clientlessvpn-logout"}
_GP_ASKS = {"portal-prelogin", "portal-auth", "gateway-prelogin", "gateway-auth", "clientlessvpn-prelogin", "clientlessvpn-login"}      # a failure here is a rejected login


def _globalprotect(line: str, clock: _Clock) -> dict | None:
    if ",GLOBALPROTECT," not in line:
        return None
    try:
        f = next(csv.reader(io.StringIO(line)))
    except (csv.Error, StopIteration):
        return None
    if len(f) < 29 or f[3] != "GLOBALPROTECT":
        return None

    def g(k):
        return f[_GP[k]].strip() if len(f) > _GP[k] else ""
    user, event, ok = g("user"), g("event").lower(), g("status").lower() == "success"
    kind = "logout" if event in _GP_END else "failed" if event in _GP_ASKS and not ok else "login" if event in _GP_LOGIN and ok else ""
    if not user or not kind:
        return None
    when = clock.find(g("high_res")) if _ISO.search(g("high_res")) else ("", "")
    if not when[0]:
        m = _SLASHED.search(f[6]) or _SLASHED.search(f[1])
        when = clock.make(*map(int, m.groups())) if m else ("", "")
    if kind == "login" and _ip(g("private")):
        kind = "assigned"
    return _event("GlobalProtect", kind, when, user, g("public"), g("private"), key=f"{user.lower()}|{g('machine').lower()}", reason=g("reason") or g("error"),
                  machine=g("machine"), device=g("device"), form=event)


_SONIC = {"1080": "login", "237": "login", "139": "login", "263": "logout", "24": "logout", "140": "failed", "32": "failed", "33": "failed", "1585": "failed",
          "1110": "address", "1219": "address"}


def _sonicwall(line: str, clock: _Clock) -> dict | None:
    if "id=" not in line or " m=" not in line or "sn=" not in line:
        return None
    f = _pairs(line)
    kind = _SONIC.get(f.get("m", ""))
    user = f.get("usr") or f.get("user") or ""
    if not kind or not user:
        return None
    if kind == "logout" and f.get("sess", "").lower() not in ("sslvpnc", "vpnc", "portal", ""):
        return None
    when = clock.find(f.get("time", ""))
    assigned = ""
    if kind == "address":                                          # only when the line itself names both
        m = re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", f.get("msg", "") + " " + f.get("note", ""))
        if not m:
            return None
        kind, assigned = "assigned", m[0]
    return _event("SonicWall", kind, when, user, f.get("src", "").split(":")[0], assigned, key=user.lower(), reason=f.get("msg", ""),
                  seconds=_seconds(f.get("dur", "")) if kind == "logout" else None, device=f.get("sn", ""))


_NS = re.compile(r"PPE-\d{1,4} :\s{0,2}(?:\w{1,40} )?(SSLVPN LOGIN|SSLVPN LOGOUT|AAA LOGIN_FAILED) \d{1,20} \d{1,20} :\s?(.*)")


def _netscaler(line: str, clock: _Clock) -> dict | None:
    m = _NS.search(line)
    if not m:
        return None
    head, text, t = line[:m.start()], m[2][:4000], None
    for t in _US.finditer(head):
        pass
    if t:                                                          # MM/DD or DD/MM is a setting of the device: settled at the end of the file (_settle)
        when = ("", t[0])
        raw = (int(t[1] or 0), int(t[2] or 0), int(t[3] or 0), (int(t[4]), int(t[5]), int(t[6])) if t[4] else None, int(t[7]), int(t[8]), int(t[9]), t[10] or "")
    else:
        when, raw = clock.find(head), None

    def g(name):
        x = re.findall(rf"(?:^|\s|-){name}\s\"?([^\"\s]{{1,200}})", text)
        return x[0] if len(set(x)) == 1 or x and name == "User" else ""     # an address given twice, differently, is not used
    context = re.match(r"Context\s?\*?\s?([^\s@]{1,200})@", text)
    session = re.search(r"[Ss]essionId:\s?(\d{1,20})", text)
    device = re.search(r"(\S{1,100}) (?:\d{1,4}-)?$", head[-200:])
    kind = {"SSLVPN LOGIN": "login", "SSLVPN LOGOUT": "logout", "AAA LOGIN_FAILED": "failed"}[m[1]]
    inside = _ip(g("Nat_ip"))                                      # "Mapped Ip" when the client got no address of its own
    if kind == "login" and inside:
        kind = "assigned"
    why = re.search(r"Failure_reason\s\"([^\"]{0,300})", text)
    return _event("NetScaler", kind, when, g("User") or (context[1] if context else ""), g("Client_ip"), inside, key=session[1] if session else "", device=device[1] if device else "",
                  reason=why[1] if why else "", seconds=_seconds(g("Duration")) if kind == "logout" else None, raw=raw)


def _settle(events: list[dict], clock: _Clock) -> str:
    """Give NetScaler lines their time once the whole file is read: a number above 12 shows which one is the day."""
    todo = [e for e in events if e.get("raw")]
    slashed = [e["raw"] for e in todo if not e["raw"][3]]
    day_first = any(r[0] > 12 for r in slashed) and not any(r[1] > 12 for r in slashed)
    for e in todo:
        a, b, y, whole, h, mi, sec, zone = e.pop("raw")
        y, mo, d = whole or ((y, b, a) if day_first else (y, a, b))
        e["ts"], e["stated"] = clock.make(y, mo, d, h, mi, sec, zone)
    if day_first:
        return "Its dates are written day first."
    return "" if not slashed or any(r[1] > 12 for r in slashed) else "Nothing in it shows whether the month or the day comes first in its dates. They were read month first."


# What comes first in a line says which device wrote it. Text further on can be a user name that someone typed to look like another line.
_MARK = re.compile(r"(?P<asa>%(?:ASA|FTD)-)|(?P<gp>,GLOBALPROTECT,)|(?P<sonic>\bid=\"?[\w.-]{1,64}\"? sn=)|(?P<forti>\b(?:date|devname|devid|logid|eventtime)=)|(?P<ns>\bPPE-\d)")
VENDORS = {"asa": _asa, "gp": _globalprotect, "sonic": _sonicwall, "forti": _fortigate, "ns": _netscaler}


def _read(line: str, clock: _Clock) -> dict | None:
    m = _MARK.search(line)
    return VENDORS[m.lastgroup](line, clock) if m else None


def _at(e: dict) -> tuple[bool, float] | None:
    """(whether it is a real instant, seconds): a time without its zone or year can still be compared with another one of its own kind."""
    if e["ts"]:
        return True, timeutil.parse(e["ts"]).timestamp()
    m = re.match(r"(?:(\d{4})-)?(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)", e["stated"])
    try:
        return (False, datetime(int(m[1] or 2000), *map(int, m.groups()[1:]), tzinfo=timezone.utc).timestamp()) if m else None
    except ValueError:
        return None


def _gap(later, earlier) -> float | None:
    return later[1] - earlier[1] if later and earlier and later[0] == earlier[0] else None


def _year_for(name: str, year) -> int | None:
    """--vpn-year is one year, or 'pattern=year' parts for files of different years: '2026,vpn-2027*=2027'."""
    found = None
    for part in str(year or "").split(","):
        pattern, _, y = part.strip().rpartition("=")
        if y and not re.fullmatch(r"(19|20)[0-9]{2}", y):
            raise ValueError(f"'{part.strip()}' is not a year. Use 2026, or 2026,vpn-2027*=2027 when the files are of different years")
        if y and (not pattern and found is None or pattern and (fnmatch(name, pattern) or fnmatch(name.rsplit("/", 1)[-1], pattern))):
            found = int(y)
    return found


def _years(events: list[dict], year: int, clock: _Clock) -> str:
    """Date the lines that give no year. The operator's year is that of the file's first line. A file is read oldest or newest line first,
    whichever makes it span the shorter time, and a step against that direction is a new year's eve. Says how it was read."""
    todo = [(e, re.match(r"(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)(?: (\S+))?$", e["stated"])) for e in events if not e["ts"]]
    todo = [(e, [int(x) for x in m.groups()[:5]], m[6] or "") for e, m in todo if m]
    if not todo:
        return ""

    def run(way):
        y, last, out = year, None, []
        for _, (mo, d, h, mi, sec), _ in todo:
            day = mo * 31 + d
            if last is not None and (day - last) * way < -2:         # two days of disorder are not a new year
                y += way
            last = day
            out.append(y)
        return out, abs((out[-1] - out[0]) * 372 + last - (todo[0][1][0] * 31 + todo[0][1][1]))
    up, down = run(1), run(-1)
    years, _ = down if down[1] < up[1] else up
    for (e, parts, zone), y in zip(todo, years):
        e["ts"], full = clock.make(y, *parts, zone)
        e["stated"] = e["stated"] if e["ts"] else full
    dated = [e["ts"] for e, *_ in todo if e["ts"]]
    return f"With the year {year} for its first line, its lines run from {min(dated)} to {max(dated)}. Check that this is right." if dated else ""


CANNOT = {"SonicWall": "SonicOS's log reference has no message that ties a user to the inside address the client got, so its logins cannot be joined to Windows logons by address"}


def _open(p: Path):
    return gzip.open(p, "rb") if p.suffix.lower() == ".gz" else p.open("rb")


def load(paths, zone: str = "", year: int | str | None = None) -> dict:
    """Read VPN logs: {"files", "events", "sessions", "failed", "notes", "first", "last"}. A bad line or file is counted and never costs the rest."""
    clock = _Clock(zone, _year_for("", "" if "=" in str(year or "") else year))
    files, events, notes, seen = [], [], [], {}
    todo: list[tuple[str, Path]] = []
    for p in map(Path, paths if isinstance(paths, (list, tuple)) else [paths]):
        if not p.exists():
            raise FileNotFoundError(f"no such file or folder: {p}")
        todo += [(x.relative_to(p).as_posix(), x) for x in sorted(p.rglob("*")) if x.is_file()] if p.is_dir() else [(p.name, p)]
    names = Counter(n for n, _ in todo)
    known, spans, repeated, broken = set(), [], 0, 0
    for name, p in todo:
        name = _CONTROL.sub(" ", str(p) if names[name] > 1 else name)
        h, n, mine = hashlib.sha256(), 0, []
        entry = {"name": name, "sha256": "", "lines": 0, "used": 0, "error": ""}
        files.append(entry)
        clock.year = _year_for(name, year)
        try:
            with p.open("rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            entry["sha256"] = h.hexdigest().upper()
            if entry["sha256"] in seen:
                entry["error"] = f"is the same file as {seen[entry['sha256']]} and was read once"
                continue
            seen[entry["sha256"]] = name
            with _open(p) as f:
                while raw := f.readline(MAX_LINE):
                    n += 1
                    line = _CONTROL.sub(" ", raw.decode("utf-8", "replace")).strip()
                    try:
                        e = _read(line, clock)
                    except (ValueError, IndexError, OverflowError):
                        broken += 1
                        continue
                    if e:
                        mine.append({**e, "source": f"{name} line {n}", "line": line[:600], "mark": hashlib.sha256(line.encode()).digest()})
        except (OSError, EOFError, zlib.error) as exc:
            entry["error"] = f"could not be read to its end: {exc}"
        if settled := _settle(mine, clock):
            notes.append(f"{name}: {settled}")
        if clock.year and (settled := _years(mine, clock.year, clock)):
            notes.append(f"{name}: {settled}")
            spans += [(min(d), max(d), name) for d in [[e["ts"] for e in mine if e["ts"]]]]
        entry.update(lines=n, used=len(mine))
        for e in mine:
            e["at"] = _at(e)
        steps = [_gap(b["at"], a["at"]) or 0 for a, b in zip(mine, mine[1:])]
        if sum(x < 0 for x in steps) > sum(x > 0 for x in steps):         # an export with the newest line first
            mine.reverse()
        fresh = [e for e in mine if e["mark"] not in known]               # rotated or repeated exports overlap; within one file, equal lines are separate events
        repeated += len(mine) - len(fresh)
        known |= {e.pop("mark") for e in mine}
        events += fresh
    for a, b in zip(sorted(spans), sorted(spans)[1:]):
        if (timeutil.seconds_between(b[0], a[1]) or 0) > 180 * 86400:
            notes.append(f"{a[2]} and {b[2]} lie more than half a year apart with the year given. If one follows the other, give each its year: --vpn-year 2026,{b[2]}=2027.")
    if repeated:
        notes.append(f"{repeated:,} line(s) are in more than one file and were counted once.")
    if broken:
        notes.append(f"{broken:,} line(s) are damaged and were left out.")
    events.sort(key=lambda e: timeutil.key(e["ts"]))
    sessions, lost = _sessions(events)
    dated = [e["ts"] for e in events if e["ts"]]
    if not files:
        notes.append("The folder holds no file, so no VPN log was read. That is not a clean result.")
    for f in files:
        if f["error"]:
            notes.append(f"{f['name']} {f['error']}.")
        elif not f["used"]:
            notes.append(f"{f['name']}: none of its {f['lines']:,} lines is a VPN login that AFA knows. That is not a clean result.")
    if dated:
        notes.append(f"The VPN lines run from {dated[0]} to {dated[-1]}. Nothing outside that time was seen.")
    if events and not sessions:
        notes.append("No successful VPN login is in what was read.")
    if lost:
        notes.append(f"{lost:,} logout(s) have no login in the log and no duration to date it by. They are not listed.")
    if clock.missing["zone"]:
        notes.append(f"{clock.missing['zone']:,} line(s) give a time without a zone. They are shown as written and joined to nothing. Give the device's zone (--vpn-zone) to use them.")
    if clock.missing["year"]:
        notes.append(f"{clock.missing['year']:,} line(s) give a time without a year. They are shown as written and joined to nothing. Give the year (--vpn-year) to use them.")
    if clock.missing["time"] + clock.missing["valid date"]:
        notes.append(f"{clock.missing['time'] + clock.missing['valid date']:,} line(s) have no time that can be read.")
    if zone or year:
        notes.append("Where the log gives none, " + " and ".join(x for x in (f"the zone {zone}" if zone else "", f"the year ({year}) of each file's first line" if year else "") if x)
                     + " is the operator's statement.")
    for v in sorted({e["vendor"] for e in events} & set(CANNOT)):
        if not any(e["vendor"] == v and e["assigned_ip"] for e in events):
            notes.append(CANNOT[v] + ".")
    return {"files": files, "events": events, "sessions": sessions, "failed": _failed(events), "notes": notes, "first": dated[0] if dated else "", "last": dated[-1] if dated else ""}


def _fits(s: dict, e: dict) -> bool:
    """A line that may speak of this session: nothing it names is contradicted."""
    return all(not a or not b or a.lower() == b.lower() for a, b in ((s["user"], e["user"]), (s["public_ip"], e["public_ip"]), (s["assigned_ip"], e["assigned_ip"])))


def _back(ts: str, seconds: int) -> str:
    d = timeutil.parse(ts)
    return (d - timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ") if d else ""


def _sessions(events: list[dict]) -> tuple[list[dict], int]:
    """Logins with the address they got and their end, and how many ends found no login. One user can hold several
    sessions at a time (two devices behind one address), so an end goes to the login its own duration points at. When
    nothing in it tells two open sessions apart, both are marked, and neither is ended."""
    out, live, closed, lost = [], {}, {}, 0

    def new(e, start, at, held):
        s = {"vendor": e["vendor"], "device": e.get("device", ""), "user": e["user"], "public_ip": e["public_ip"], "assigned_ip": e["assigned_ip"], "start": start, "stated": e["stated"], "at": at,
             "held_from": held, "cut": "", "ended": False, "end": "", "end_stated": "", "end_reason": "", "unsure": "", "note": "", "sources": [e["source"]], "line": e["line"],
             "machine": e.get("machine", ""), "group": e.get("group", "")}
        out.append(s)
        return s

    for e in events:
        k = (e["vendor"], e.get("device", ""), e["key"] or f"{e['user'].lower()}|{e['public_ip']}")
        opened, one_client = live.setdefault(k, []), e["vendor"] == "GlobalProtect" and e.get("machine")

        def since(s):
            return _gap(e["at"], s["at"])

        if e["kind"] in ("login", "assigned"):
            s = next((s for s in reversed(opened) if _fits(s, e)), None)
            gap = since(s) if s else None
            if gap is not None and (gap <= ONE_LOGIN or gap <= OPEN_FOR and (e["assigned_ip"] and not s["assigned_ip"] or one_client and not e["assigned_ip"])):
                s["assigned_ip"] = s["assigned_ip"] or e["assigned_ip"]          # the same login, told in more than one line
                s["public_ip"] = s["public_ip"] or e["public_ip"]
                s["sources"].append(e["source"])
                if e["assigned_ip"] and not s["held_from"]:
                    s["held_from"] = e["ts"]
                continue
            if one_client:                                                        # one machine holds one tunnel: connecting again ends the one before
                for s in opened:
                    s["cut"] = e["ts"]
                opened.clear()
            opened.append(new(e, e["ts"], e["at"], e["ts"] if e["assigned_ip"] else ""))
        elif e["kind"] == "logout":
            fit, long, done = [s for s in opened if _fits(s, e)], e.get("seconds"), closed.setdefault(k, [])
            told = [(s, form) for s, at, form in done[-4:] if form != e.get("form", "") and abs(SAME_END + 1 if (g := _gap(e["at"], at)) is None else g) <= SAME_END and _fits(s, e)]
            if long is not None and any(since(s) is not None for s in fit + [s for s, _ in told]):
                near = [s for s in fit if since(s) is not None and abs(since(s) - long) <= SAME_END]
                if not near and any(since(s) is not None and abs(since(s) - long) <= SAME_END for s, _ in told):
                    continue                                                      # the same end, told in a second line
                first = min(near, key=lambda s: abs(since(s) - long), default=None)
                # with the same address again after a reconnect: one client, one end
                fit = [s for s in fit if s is first or (first["assigned_ip"] and s["assigned_ip"] == first["assigned_ip"] and abs(_gap(s["at"], first["at"]) or 0) <= OPEN_FOR)] if first else []
                if first:
                    for s in opened:                                              # a line without a duration spoke of this same end just before
                        if s["unsure"] and abs(timeutil.seconds_between(e["ts"], s["unsure"]) or 0) <= SAME_END:
                            s["unsure"] = ""
            elif told:
                continue
            else:
                fit = [s for s in fit if (since(s) or 0) <= OPEN_FOR] or fit       # a session whose logout was lost long ago does not claim this one
            addresses = {s["assigned_ip"] for s in fit}
            if len(fit) == 1 or (fit and len(addresses) == 1 and "" not in addresses):
                for s in fit:
                    s.update(ended=True, end=e["ts"], end_stated=e["stated"], end_reason=e.get("reason", ""))
                    s["sources"].append(e["source"])
                    opened.remove(s)
                    done.append((s, e["at"], e.get("form", "")))
            elif fit:
                for s in fit:
                    s["unsure"] = s["unsure"] or e["ts"] or e["stated"]
                    s["sources"].append(e["source"])
            elif long and e["ts"] and e["user"]:
                began = _back(e["ts"], long)
                s = new(e, began, (True, e["at"][1] - long), began if e["assigned_ip"] else "")
                s.update(note="its login is not in the log; the start is the logout less its duration", ended=True, end=e["ts"], end_stated=e["stated"], end_reason=e.get("reason", ""))
                done.append((s, e["at"], e.get("form", "")))
            else:
                lost += 1
    return out, lost


def _failed(events: list[dict]) -> list[dict]:
    """Rejected logins per outside address: how many, for how many users, when."""
    by: dict[str, dict] = {}
    for e in events:
        if e["kind"] == "failed":
            r = by.setdefault(e["public_ip"] or "address not recorded", {"public_ip": e["public_ip"], "count": 0, "users": set(), "first": e["ts"], "last": e["ts"], "sources": []})
            r["count"] += 1
            r["users"].add(e["user"].lower())
            r["first"], r["last"] = r["first"] or e["ts"], e["ts"] or r["last"]
            if len(r["sources"]) < 3:
                r["sources"].append(e["source"])
    return sorted(({**r, "users": sorted(r["users"])[:20], "user_count": len(r["users"])} for r in by.values()), key=lambda r: -r["count"])


def _periods(sessions: list[dict]) -> dict[str, list[tuple[list, list]]]:
    """Per inside address and VPN device, who held it from when to when. A device gives an address to one client at a time, so the next holder ends the one before.
    Lines that name no device count as one device per vendor."""
    by_ip: dict[tuple, list] = {}
    for s in sessions:
        at = timeutil.parse(s["held_from"]) if s["assigned_ip"] and s["held_from"] else None
        if at:
            by_ip.setdefault((s["assigned_ip"], s["vendor"], s["device"]), []).append((at.timestamp(), s))
    out: dict[str, list] = {}
    for (ip, *_), rows in by_ip.items():
        rows.sort(key=lambda r: r[0])
        spans = []
        for i, (start, s) in enumerate(rows):
            end, again = timeutil.parse(s["end"]) if s["end"] else None, timeutil.parse(s["cut"]) if s["cut"] else None
            until, how = (end.timestamp(), "logged") if end else (start + OPEN_FOR, "its end is in the log without a usable time, so it is followed for a day" if s["ended"]
                                                                   else "no end is in the log, so it is followed for a day")
            if s["unsure"]:
                how = f"one of this user's open sessions ended at {s['unsure']} and the log does not say which"
            if again and again.timestamp() < until:
                until, how = again.timestamp(), "the same machine then connected again"
            if i + 1 < len(rows) and rows[i + 1][0] < until:
                until, how = rows[i + 1][0], "the address then went to another login"
            spans.append((start, until, how, s))
        out.setdefault(ip, []).append(([x[0] for x in spans], spans))
    return out


def _holders(devices, at: float) -> list[tuple]:
    """[(session, how its end is known, whether the time lies outside it)]: one, or one per VPN device that had given the address out at that time."""
    inside, near = [], []
    for starts, spans in devices:
        i = bisect_right(starts, at) - 1
        if i >= 0 and at <= spans[i][1]:
            inside.append((spans[i][3], spans[i][2], False))
            continue
        if i >= 0 and at - spans[i][1] <= SLACK:
            near.append((at - spans[i][1], (spans[i][3], spans[i][2], True)))
        if i + 1 < len(spans) and spans[i + 1][0] - at <= SLACK:
            near.append((spans[i + 1][0] - at, (spans[i + 1][3], spans[i + 1][2], True)))
    return inside or [x for _, x in sorted(near, key=lambda n: n[0])[:1]]


def _name(account: str) -> str:
    return (account or "").split("\\")[-1].split("@")[0].lower()


def join(vpn: dict, hosts: list[tuple[str, str, list[dict]]]) -> list[dict]:
    """Successful Windows logons (4624) from an address while a VPN session held it. Each logon goes to one session,
    unless two VPN devices had given out the same address: then each is named and said to be one of two.
    `hosts` is (host, package, events), on the case's corrected clock."""
    held = _periods(vpn["sessions"])
    out: dict[tuple, dict] = {}
    for host, package, events in hosts if held else ():
        for e in events:
            ip = _ip(e.get("src_ip") or "") if e.get("event_id") == 4624 else ""
            when = timeutil.parse(e.get("ts")) if ip in held else None
            account = (e.get("user") or "").split("\\")[-1]
            found = _holders(held[ip], when.timestamp()) if when and account and not account.endswith("$") else []
            for s, how, outside in found:
                r = out.setdefault((id(s), host, account.lower()), {
                    "user": s["user"], "vendor": s["vendor"], "public_ip": s["public_ip"], "assigned_ip": ip, "vpn_login": s["start"], "vpn_end": s["end"], "end_known": how, "note": s["note"],
                    "machine": s["machine"], "vpn_source": s["sources"][0], "host": host, "package": package, "account": account, "same_name": _name(s["user"]) == _name(account),
                    "first": e["ts"], "last": e["ts"], "logons": 0, "outside": 0, "times": [], "types": set(),
                    "evidence": f"{e.get('ts')} {host} event 4624: {e.get('detail', '')}" + (f" [{e['source']}]" if e.get("source") else "")})
                r["logons"] += 1
                r["times"].append((when.timestamp(), e["ts"]))
                if len(found) > 1:
                    r["note"] = "another VPN device had given out the same address at that time: the logon is from one of " + " and ".join(sorted({f"{x['user']} ({x['device'] or x['vendor']})" for x, *_ in found}))
                r["outside"] += outside
                r["types"].add(str(e.get("logon_type") or ""))
                r["first"], r["last"] = min(r["first"], e["ts"], key=timeutil.key), max(r["last"], e["ts"], key=timeutil.key)
    return sorted(({**r, "types": sorted(r["types"])} for r in out.values()), key=lambda r: timeutil.key(r["first"]))


def relate(vpn: dict, campaign: dict, joined: list[dict]) -> dict:
    """The case's VPN section: every joined logon, which of them may be how the intrusion began (first in the list), and what else the same outside address did.
    A logon after the thing it would explain is never a start."""
    entry, began = campaign.get("entry_host") or "", campaign.get("entry_ts") or ""
    moved: dict[str, str] = {}
    for p in campaign.get("pivot_chain") or []:
        if p.get("kind") == "pivot" and p.get("ts") and p.get("account") not in (None, "", "?"):
            moved[_name(p["account"])] = min(moved.get(_name(p["account"]), p["ts"]), p["ts"], key=timeutil.key)
    others: dict[str, list] = {}
    for s in vpn["sessions"]:
        if s["public_ip"]:
            others.setdefault(s["public_ip"], []).append(s)
    refused = {f["public_ip"]: f for f in vpn["failed"] if f["public_ip"]}
    owners = {ip: h["host"] for h in campaign.get("hosts") or [] for ip in h.get("ips") or [] if ip not in h.get("ips_shared", [])}
    for r in joined:
        if r["assigned_ip"] in owners:
            r["note"] = "; ".join(x for x in (r["note"], f"{owners[r['assigned_ip']]} had this address when it was collected, so the logon may have come from there") if x)
        times = sorted(r.pop("times", []))

        def lead_to(event):
            """Seconds from the last of these logons that is not after the event."""
            at = timeutil.parse(event) if event else None
            i = bisect_right(times, (at.timestamp(), "~")) - 1 if at else -1
            return at.timestamp() - times[i][0] if i >= 0 else None
        lead = lead_to(began)
        r["why"] = []
        if r["host"] == entry and lead is not None and lead <= OPEN_FOR:
            r["why"].append(f"it reached {entry}, where the intrusion is traced back to, {_ago(lead)} the first activity there")
        lead = lead_to(moved.get(_name(r["account"]), ""))
        if lead is not None and lead <= ACCOUNT_LEAD:
            r["why"].append(f"it used an account named {r['account']}, {_ago(lead)} an account of that name first moved between the hosts")
        if r["why"]:
            r["others"] = [{"user": s["user"], "start": s["start"] or s["stated"], "assigned_ip": s["assigned_ip"], "source": s["sources"][0]} for s in others.get(r["public_ip"], ())
                           if s["sources"][0] != r["vpn_source"]][:20]
            r["rejected"] = refused.get(r["public_ip"], {}).get("count", 0)
    joined = sorted(joined, key=lambda r: not r["why"])
    limits = ["The VPN device's clock was not measured, so a session's times can be off by its clock error.",
              "An address joins a logon to a session. It does not show who sat at the client: a stolen password looks the same."]
    return {"count": len(joined), "items": joined, "starts": [r for r in joined if r["why"]], "sessions": len(vpn["sessions"]),
            "with_address": sum(bool(s["assigned_ip"] and s["held_from"]) for s in vpn["sessions"]), "failed": vpn["failed"][:20], "failed_addresses": len(vpn["failed"]),
            "files": vpn["files"], "notes": vpn["notes"], "limits": limits}


def _ago(seconds: float) -> str:
    return f"{timeutil.duration(seconds)} before"


def sentence(r: dict) -> str:
    """One joined logon in one plain sentence."""
    who = f"an account of the same name ({r['account']})" if r["same_name"] else r["account"]
    s = (f"{r['user']} logged in to the VPN ({r['vendor']}) at {r['vpn_login']} from {r['public_ip'] or 'an address that is not in the log'} and got {r['assigned_ip']}. From that address, "
         f"{who} logged on to {r['host']} {r['logons']} time(s), first at {r['first']}")
    if r["outside"]:
        s += f", {'' if r['outside'] == r['logons'] else str(r['outside']) + ' of them '}within five minutes outside the session as logged"
    if r["note"]:
        s += f" ({r['note']})"
    if r["end_known"] != "logged":
        s += f" ({r['end_known']})"
    return s + f" [{r['vpn_source']}]"
