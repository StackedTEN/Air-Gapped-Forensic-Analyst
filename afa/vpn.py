"""VPN logs, and the Windows logons that came through them.

A VPN hands each client an inside address. When a Windows logon (4624) comes from that address while the
session held it, the session's login says who was behind it and from which outside address. That is how a
case can go back to the VPN login.

Read, line by line, from the text each device writes (syslog or its export):

  Cisco ASA         722051 (address assigned), 113039, 716001, 113019, 716002 (end), 113005, 113015, 716039
                    (rejected). Cisco Secure Firewall ASA Series Syslog Messages
  FortiGate         key=value event logs of subtype vpn: tunnel-up, tunnel-down, ssl-login-fail.
                    FortiOS Log Message Reference 39947, 39948, 39426
  GlobalProtect     PAN-OS GLOBALPROTECT syslog, in the documented order of its fields
  SonicWall         id=firewall key=value: m=1080, 237, 139 (login), 263, 24 (logout), 140, 32, 33, 1585 (denied).
                    SonicOS 6.5.4 Log Events Reference Guide
  NetScaler         SSLVPN LOGIN and LOGOUT, AAA LOGIN_FAILED. Citrix CTX464125, CTX550269

What a log leaves out is said, never filled in. A time without a zone, or without a year, is not a time that
can be compared: such lines are listed with the time as written, and joined to a logon only when the operator
gives the zone or the year. SonicOS's guide has no message that ties a user to the address the client got.
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import io
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path

from . import timeutil

SLACK = 300                         # s: how far outside a session a logon may lie and still be shown, marked as such
OPEN_FOR = 24 * 3600                # s: how long a session without a recorded end is followed
MAX_LINE = 1 << 16
MONTHS = {m: i for i, m in enumerate("jan feb mar apr may jun jul aug sep oct nov dec".split(), 1)}
_ISO = re.compile(r"\b(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:\.\d{1,9})?\s?(Z|UTC|GMT|[+-]\d\d:?\d\d)?(?![\d:])")
_NAMED = re.compile(r"\b(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\s{1,3}(\d{1,2})\s{1,3}(?:(\d{4})\s)?(\d\d):(\d\d):(\d\d)(?:\.\d{1,9})?(?:\s(UTC|GMT)\b)?", re.I)
_SLASHED = re.compile(r"\b(\d{4})/(\d\d)/(\d\d) (\d\d):(\d\d):(\d\d)")
_US = re.compile(r"\b(\d\d)/(\d\d)/(\d{4}):(\d\d):(\d\d):(\d\d)(?:\s(GMT|UTC))?")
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
        self.zone, self.year = zone_of(zone), year
        self.missing: Counter = Counter()

    def make(self, y, mo, d, h, mi, s, zone="") -> tuple[str, str]:
        stated = (f"{y:04d}-" if y else "") + f"{mo:02d}-{d:02d} {h:02d}:{mi:02d}:{s:02d}" + (f" {zone}" if zone else "")
        if not y:
            y = self.year
            if not y:
                self.missing["year"] += 1
                return "", stated
        tz = zone_of(zone) if zone else self.zone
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
    return "" if a.is_unspecified else str(a)


def _event(vendor, kind, clock_pair, user="", public="", assigned="", key="", **more) -> dict:
    ts, stated = clock_pair
    return {"vendor": vendor, "kind": kind, "ts": ts, "stated": stated, "user": user.strip().strip('"*<>'), "public_ip": _ip(public),
            "assigned_ip": _ip(assigned), "key": key, **more}


# --------------------------------------------------------------------------
# one function per vendor: a line -> an event, or None when the line is not about a VPN login
# --------------------------------------------------------------------------
_ASA = re.compile(r"%(?:ASA|FTD)(?:-\w{1,10})?-\d-(\d{6}):\s*(.*)")
_ASA_WHO = re.compile(r"Group\s*=?\s*<?(.{0,200}?)>?,?\s+User(?:name)?\s*=?\s*<?(.{0,200}?)>?,?\s+IP\s*=?\s*<?([0-9A-Fa-f.:]+)>?")


def _asa(line: str, clock: _Clock) -> dict | None:
    m = _ASA.search(line)
    if not m or m[1] not in _ASA_IDS:
        return None
    kind, text = _ASA_IDS[m[1]], m[2]
    when = clock.find(line[:m.start()])
    if kind == "failed" and m[1] != "716039":
        user, ip = re.search(r"\buser\s*=\s*(\S+)", text), re.search(r"user IP\s*=\s*([0-9A-Fa-f.:]+)", text)
        why = re.search(r"reason\s*=\s*(.*?)\s*:", text)
        return _event("Cisco ASA", "failed", when, user[1].rstrip(":") if user else "", ip[1].rstrip(":") if ip else "", reason=why[1] if why else "")
    w = _ASA_WHO.match(text)                                        # each of these messages starts with its group
    if not w:
        return None
    ip = w[3].rstrip(":,.")
    got = re.search(r"IPv4 Address\s*<?([\d.]+)>?", text) if kind == "assigned" else None
    why = re.search(r"Reason:\s*(.*)$", text)
    return _event("Cisco ASA", kind, when, w[2], ip, got[1] if got else "", key=f"{w[2].lower()}|{_ip(ip)}", group=w[1], reason=why[1] if why else "")


_ASA_IDS = {"722051": "assigned", "113039": "login", "716001": "login", "113019": "logout", "716002": "logout", "113005": "failed", "113015": "failed", "716039": "failed"}


def _pairs(line: str) -> dict:
    return {k.lower(): (a if a else b) for k, a, b in _PAIR.findall(line)}


def _fortigate(line: str, clock: _Clock) -> dict | None:
    if "subtype=" not in line or not re.search(r'subtype="?vpn"?', line):
        return None
    f = _pairs(line)
    kind = {"tunnel-up": "login", "tunnel-down": "logout", "ssl-login-fail": "failed"}.get(f.get("action", ""))
    if not kind or f.get("user", "N/A") in ("", "N/A") and kind != "failed":
        return None
    tick = f.get("eventtime", "")
    if tick.isdigit() and len(tick) in (10, 13, 16, 19):             # since 1970 UTC, in s, ms, us or ns
        when = (datetime.fromtimestamp(int(tick[:10]), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), f"{f.get('date', '')} {f.get('time', '')} {f.get('tz', '')}".strip())
    else:
        when = clock.find(f"{f.get('date', '')} {f.get('time', '')}{f.get('tz', '')}")
    inside = _ip(f.get("tunnelip", "")) or _ip(f.get("assignip", ""))
    if kind == "login" and inside:
        kind = "assigned"
    tunnel = f.get("tunnelid", "")
    return _event("FortiGate", kind, when, f.get("user", ""), f.get("remip", ""), inside, key=tunnel if tunnel not in ("", "0") else "", group=f.get("group", ""),
                  reason=f.get("reason", ""), device=f.get("devname", ""))


# the documented order of a GLOBALPROTECT log's fields, from 0
_GP = {"event": 8, "stage": 9, "user": 12, "machine": 14, "public": 15, "private": 17, "reason": 25, "error": 26, "status": 28, "high_res": 36, "device": 47}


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
    user = g("user")
    if not user:
        return None
    when = clock.find(g("high_res")) if _ISO.search(g("high_res")) else ("", "")
    if not when[0]:
        m = _SLASHED.search(f[6]) or _SLASHED.search(f[1])
        when = clock.make(*map(int, m.groups())) if m else ("", "")
    event, ok = g("event").lower(), g("status").lower() == "success"
    kind = "logout" if "logout" in event else "failed" if not ok else "assigned" if _ip(g("private")) else "login"
    return _event("GlobalProtect", kind, when, user, g("public"), g("private"), key=f"{user.lower()}|{g('machine').lower()}", reason=g("reason") or g("error"),
                  machine=g("machine"), device=g("device"), step=f"{g('event')} ({g('stage')})")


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
    return _event("SonicWall", kind, when, user, f.get("src", "").split(":")[0], assigned, key=user.lower(), reason=f.get("msg", ""), seconds=f.get("dur", ""), device=f.get("sn", ""))


_NS = re.compile(r"\b(SSLVPN LOGIN|SSLVPN LOGOUT|AAA LOGIN_FAILED) \d+ \d+ :\s*(.*)")


def _netscaler(line: str, clock: _Clock) -> dict | None:
    m = _NS.search(line)
    if not m:
        return None
    t = None
    for t in _US.finditer(line[:m.start()]):
        pass
    when = clock.make(int(t[3]), int(t[1]), int(t[2]), int(t[4]), int(t[5]), int(t[6]), t[7] or "") if t else clock.find(line[:m.start()])
    text = m[2]

    def g(name):
        x = re.search(rf"\b{name}\s+\"?([^\"\s]+)", text)
        return x[1] if x else ""
    context = re.search(r"Context\s*\*?\s*(\S+?)@", text)
    session = re.search(r"[Ss]essionId:\s*(\d+)", text)
    kind = {"SSLVPN LOGIN": "login", "SSLVPN LOGOUT": "logout", "AAA LOGIN_FAILED": "failed"}[m[1]]
    inside = _ip(g("Nat_ip"))                                      # "Mapped Ip" when the client got no address of its own
    if kind == "login" and inside:
        kind = "assigned"
    why = re.search(r"Failure_reason\s+\"([^\"]*)", text)
    return _event("NetScaler", kind, when, g("User") or (context[1] if context else ""), g("Client_ip"), inside, key=session[1] if session else "", reason=why[1] if why else "")


VENDORS = (_asa, _fortigate, _globalprotect, _netscaler, _sonicwall)
CANNOT = {"SonicWall": "SonicOS's log reference has no message that ties a user to the inside address the client got, so its logins cannot be joined to Windows logons by address"}


def _open(p: Path):
    return gzip.open(p, "rb") if p.suffix.lower() == ".gz" else p.open("rb")


def load(paths, zone: str = "", year: int | None = None) -> dict:
    """Read VPN logs: {"files", "events", "sessions", "failed", "notes"}. Never raises on a bad line."""
    clock = _Clock(zone, year)
    files, events = [], []
    todo: list[Path] = []
    for p in map(Path, paths if isinstance(paths, (list, tuple)) else [paths]):
        if not p.exists():
            raise FileNotFoundError(f"no such file or folder: {p}")
        todo += sorted(x for x in p.rglob("*") if x.is_file()) if p.is_dir() else [p]
    for p in todo:
        h, n, found = hashlib.sha256(), 0, 0
        entry = {"name": p.name, "sha256": "", "lines": 0, "used": 0, "error": ""}
        files.append(entry)
        with p.open("rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        entry["sha256"] = h.hexdigest().upper()
        try:
            with _open(p) as f:
                while raw := f.readline(MAX_LINE):
                    n += 1
                    line = _CONTROL.sub(" ", raw.decode("utf-8", "replace")).strip()
                    e = next((x for v in VENDORS if (x := v(line, clock))), None)
                    if e:
                        found += 1
                        events.append({**e, "source": f"{p.name} line {n}", "line": line[:600]})
        except (OSError, EOFError) as exc:
            entry["error"] = f"could not be read to its end: {exc}"
        entry.update(lines=n, used=found)
    events.sort(key=lambda e: timeutil.key(e["ts"]))
    notes = []
    for f in files:
        if f["error"]:
            notes.append(f"{f['name']} {f['error']}.")
        elif not f["used"]:
            notes.append(f"{f['name']}: none of its {f['lines']:,} lines is a VPN login that AFA knows. That is not a clean result.")
    if clock.missing["zone"]:
        notes.append(f"{clock.missing['zone']:,} line(s) give a time without a zone. They are shown as written and joined to nothing. Give the device's zone (--vpn-zone) to use them.")
    if clock.missing["year"]:
        notes.append(f"{clock.missing['year']:,} line(s) give a time without a year. They are shown as written and joined to nothing. Give the year (--vpn-year) to use them.")
    if clock.missing["time"] + clock.missing["valid date"]:
        notes.append(f"{clock.missing['time'] + clock.missing['valid date']:,} line(s) have no time that can be read.")
    if zone or year:
        notes.append("Where the log gives none, " + " and ".join(x for x in (f"the zone {zone}" if zone else "", f"the year {year}" if year else "") if x) + " is the operator's statement.")
    for v in sorted({e["vendor"] for e in events} & set(CANNOT)):
        if not any(e["vendor"] == v and e["assigned_ip"] for e in events):
            notes.append(CANNOT[v] + ".")
    return {"files": files, "events": events, "sessions": _sessions(events), "failed": _failed(events), "notes": notes}


def _sessions(events: list[dict]) -> list[dict]:
    """Logins with the address they got and their end. An end belongs to the latest open session of the same key."""
    out, live = [], {}
    for e in events:
        k = (e["vendor"], e["key"] or f"{e['user'].lower()}|{e['public_ip']}")
        s = live.get(k)
        if e["kind"] in ("login", "assigned"):
            if s and (not e["assigned_ip"] or s["assigned_ip"] in ("", e["assigned_ip"])) and (e["user"].lower() == s["user"].lower()):
                s["assigned_ip"] = s["assigned_ip"] or e["assigned_ip"]          # the same login, told in more than one line
                s["public_ip"] = s["public_ip"] or e["public_ip"]
                s["sources"].append(e["source"])
                if e["assigned_ip"] and not s["held_from"]:
                    s["held_from"] = e["ts"]
                continue
            s = {"vendor": e["vendor"], "user": e["user"], "public_ip": e["public_ip"], "assigned_ip": e["assigned_ip"], "start": e["ts"], "stated": e["stated"],
                 "held_from": e["ts"] if e["assigned_ip"] else "", "end": "", "end_reason": "", "sources": [e["source"]], "line": e["line"],
                 "machine": e.get("machine", ""), "group": e.get("group", "")}
            out.append(s)
            live[k] = s
        elif e["kind"] == "logout" and s:
            s.update(end=e["ts"], end_reason=e.get("reason", ""))
            s["sources"].append(e["source"])
            del live[k]
    # an address belongs to one client at a time: a new holder ends an open session
    holders: dict[str, dict] = {}
    for s in sorted((s for s in out if s["held_from"]), key=lambda s: timeutil.key(s["held_from"])):
        before = holders.get(s["assigned_ip"])
        if before and not before["end"]:
            before["replaced_at"] = s["held_from"]
        holders[s["assigned_ip"]] = s
    return out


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


def _until(s: dict) -> tuple[str, str]:
    """(when the session stopped holding its address, how that is known)"""
    if s["end"]:
        return s["end"], "logged"
    if s.get("replaced_at"):
        return s["replaced_at"], "the address went to another login"
    d = timeutil.parse(s["held_from"])
    return ((d + timedelta(seconds=OPEN_FOR)).strftime("%Y-%m-%dT%H:%M:%SZ") if d else ""), "no end is in the log, so it is followed for a day"


def join(vpn: dict, hosts: list[tuple[str, str, list[dict]]]) -> list[dict]:
    """Successful Windows logons (4624) from an address while a VPN session held it.
    `hosts` is (host, package, events), on the case's corrected clock."""
    by_ip: dict[str, list[dict]] = {}
    for s in vpn["sessions"]:
        if s["assigned_ip"] and s["held_from"]:
            by_ip.setdefault(s["assigned_ip"], []).append(s)
    out: dict[tuple, dict] = {}
    for host, package, events in hosts:
        for e in events:
            ip = _ip(e.get("src_ip") or "") if e.get("event_id") == 4624 else ""
            for s in by_ip.get(ip, ()):
                end, how = _until(s)
                before, after = timeutil.seconds_between(s["held_from"], e.get("ts")), timeutil.seconds_between(e.get("ts"), end)
                if before is None or after is None or before > SLACK or after > SLACK:
                    continue
                account = (e.get("user") or "").split("\\")[-1]
                if account.endswith("$") or not account:
                    continue
                k = (id(s), host, account.lower())
                r = out.setdefault(k, {"user": s["user"], "vendor": s["vendor"], "public_ip": s["public_ip"], "assigned_ip": ip, "vpn_login": s["start"], "vpn_end": s["end"],
                                       "end_known": how, "machine": s["machine"], "vpn_source": s["sources"][0], "host": host, "package": package, "account": account,
                                       "same_account": s["user"].split("\\")[-1].split("@")[0].lower() == account.split("@")[0].lower(), "first": e["ts"], "last": e["ts"], "logons": 0,
                                       "types": set(), "edge": True, "evidence": f"{e.get('ts')} {host} event 4624: {e.get('detail', '')}" + (f" [{e['source']}]" if e.get("source") else "")})
                r["logons"] += 1
                r["types"].add(str(e.get("logon_type") or ""))
                r["edge"] = r["edge"] and (before > 0 or after > 0)
                if timeutil.key(e["ts"]) < timeutil.key(r["first"]):
                    r["first"] = e["ts"]
                if timeutil.key(e["ts"]) > timeutil.key(r["last"]):
                    r["last"] = e["ts"]
    return sorted(({**r, "types": sorted(r["types"])} for r in out.values()), key=lambda r: timeutil.key(r["first"]))


def relate(vpn: dict, campaign: dict, joined: list[dict]) -> dict:
    """The case's VPN section: every joined logon, which of them may be how the intrusion began, and what else the same login or address did."""
    entry, began = campaign.get("entry_host") or "", campaign.get("entry_ts") or ""
    used = {str(s.get("account") or "").lower() for s in campaign.get("pivot_chain") or [] if s.get("kind") == "pivot"}
    starts = []
    for r in joined:
        lead = timeutil.seconds_between(began, r["first"]) if began else None
        why = []
        if r["host"] == entry and lead is not None and -SLACK <= lead <= OPEN_FOR:
            why.append(f"it reached {entry}, where the intrusion is traced back to, {_ago(lead)} the first activity there")
        if r["account"].lower() in used:
            why.append(f"it used {r['account']}, the account that later moved between the hosts")
        r["why"] = why
        if why:
            starts.append(r)
    for r in starts:
        r["others"] = [{"user": s["user"], "start": s["start"] or s["stated"], "assigned_ip": s["assigned_ip"], "source": s["sources"][0]} for s in vpn["sessions"]
                       if s["public_ip"] and s["public_ip"] == r["public_ip"] and s["sources"][0] != r["vpn_source"]][:20]
        r["failed_before"] = next((f["count"] for f in vpn["failed"] if f["public_ip"] == r["public_ip"]), 0)
    limits = ["The VPN device's clock was not measured, so a session's times can be off by its clock error.",
              "An address joins a logon to a session. It does not show who sat at the client: a stolen password looks the same."]
    return {"count": len(joined), "items": joined, "starts": starts, "sessions": len(vpn["sessions"]), "with_address": sum(bool(s["assigned_ip"] and s["held_from"]) for s in vpn["sessions"]),
            "failed": vpn["failed"][:20], "files": vpn["files"], "notes": vpn["notes"], "limits": limits}


def _ago(seconds: float) -> str:
    return f"{timeutil.duration(abs(seconds))} {'before' if seconds >= 0 else 'after'}"


def sentence(r: dict) -> str:
    """One joined logon in one plain sentence."""
    s = (f"{r['user']} logged in to the VPN ({r['vendor']}) at {r['vpn_login']} from {r['public_ip'] or 'an address that is not in the log'} and got {r['assigned_ip']}. From that address, "
         f"{'the same account' if r['same_account'] else r['account']} logged on to {r['host']} {r['logons']} time(s), first at {r['first']}")
    if r["edge"]:
        s += ", within five minutes outside the session as logged"
    if r["end_known"] != "logged":
        s += f" ({r['end_known']})"
    return s + f" [{r['vpn_source']}]"
