"""vCenter Server: who signed in and from where, and what was stopped, removed or allowed (v3.0 items 3 and 4).

Two files are read, from copies the operator gives:

  audit_events.log   the appliance's own record of sign-ins and changes to its accounts, under
                     /var/log/audit/sso-events/. A UTC time, a space, then one JSON object with user, client,
                     timestamp, description, eventSeverity and type.
                     https://knowledge.broadcom.com/external/article/423205/how-to-find-vcenter-server-login-record.html
                     https://williamlam.com/2019/04/enhanced-vcenter-server-audit-event-logging-in-vsphere-6-7-update-2.html
  an event export    vCenter's events through PowerCLI's Get-VIEvent, as CSV or JSON. The field guide has the command:
                     it keeps the event's type and writes UTC. Another export works where it has those columns.
                     https://knowledge.broadcom.com/external/article/435250
                     https://developer.broadcom.com/xapis/virtual-infrastructure-json-api/latest/data-structures/Event/
                     event types and their texts: https://www.virten.net/vmware/vcenter-events/

  AFA's own file     what afa/vcapi.py brought through vCenter's interface: the events in the form of an export, and beside them who has
                     which role, the ESXi hosts, the virtual machines, and how far vCenter's clock was off

An event is known by its type only, never by its text, which vCenter translates. Everything here is a lead:
an administrator stops servers, opens SSH and gives rights on any patch night. A login never becomes a pivot.
A time without a zone is shown as written and compared with nothing. Rejected logins keep no user name, because
people type passwords there.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import timeutil
from .findings import item

MANY, NIGHT, KEEP, MOST = 5, 3600, 5000, 1 << 28          # different machines; seconds; changes listed; bytes of a JSON file
HOW = {"log": "vCenter, in its sign-in log", "export": "vCenter, in its events"}
TYPES = {
    **dict.fromkeys(("userloginsessionevent", "com.vmware.sso.loginsuccess"), "login"),
    **dict.fromkeys(("badusernamesessionevent", "noaccessuserevent", "com.vmware.sso.loginfailure"), "rejected"),
    "vmpoweredoffevent": "stop", "vmremovedevent": "removed", "datastorefiledeletedevent": "deleted",
    **dict.fromkeys(("esx.audit.ssh.enabled", "esx.audit.shell.enabled", "remotetsmenabledevent", "localtsmenabledevent"), "ssh"),
    "esx.audit.lockdownmode.disabled": "lockdown",
    **dict.fromkeys(("permissionaddedevent", "permissionupdatedevent", "roleaddedevent", "roleupdatedevent", "com.vmware.cis.createglobalpermission", "com.vmware.cis.createpermission",
                     "com.vmware.sso.rolemanagement"), "rights"),
    **dict.fromkeys(("accountcreatedevent", "accountupdatedevent", "com.vmware.sso.principalmanagement"), "account"),
    **dict.fromkeys(("com.vmware.sso.identitysourcemanagement", "com.vmware.sso.domainmanagement", "com.vmware.sso.lockoutpolicy", "com.vmware.sso.passwordpolicy", "com.vmware.sso.configurationmanagement"), "signin"),
}
MEANS = {"removed": ("virtual machines were removed", "what was removed, and who asked for it"), "deleted": ("files were deleted from a datastore", "which files, and whether a backup job did it"),
         "ssh": ("SSH or the shell of an ESXi host was switched on", "who asked for it, and the ESXi host's own logs"), "lockdown": ("lockdown mode of an ESXi host was switched off", "the change record"),
         "rights": ("rights or roles were given or changed", "the change record, and who holds them now"), "account": ("an account was created or changed", "the change record for this account"),
         "signin": ("the way people sign in to vCenter was changed", "the change record, and the identity sources as they are now")}
LIMITS = ["Where vCenter's clock was not measured, the times can be off by its clock error.",
          "vCenter keeps events for 30 days unless that was changed, and an export holds only the period it was asked for. What is not in it is not shown to be absent.",
          "Snapshots and changed disks show in events only as tasks in vCenter's own language, and are not read here. The ESXi hosts' own logs show removed snapshots.",
          "One sign-in can stand in both files. They are listed apart and not added up."]
_SSO = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:?\d\d)?) +(\{.{2,65000}\})\s*")
_FROM = re.compile(r"[^\s@]{1,256}@([0-9A-Fa-f.:]{3,45}) logged in\b")
_EPOCH = re.compile(r"/Date\((-?\d{1,16})(?:[+-]\d{4})?\)/")
_COLUMNS = {"ts": ("time", "createdtime"), "type": ("eventtypeid", "type", "_typename"), "user": ("username", "user"), "ip": ("ipaddress", "client"), "vm": ("vm",), "host": ("host",), "text": ("fullformattedmessage", "message"), "agent": ("useragent",)}


def _clean(v, most: int = 400) -> str:
    if isinstance(v, dict):
        v = v.get("Name") or v.get("name") or ""
    return "" if v is None else "".join(c if c.isprintable() else " " for c in str(v)[:most]).strip()


def _utc(d: datetime | None) -> str:
    """'' for a time no event can have: .NET writes the year 1 where it has none."""
    if d is None or not 1990 <= d.year <= 2200:
        return ""
    return d.astimezone(timezone.utc).replace(microsecond=0, tzinfo=None).isoformat() + "Z"


def _time(v) -> tuple[str, str]:
    """(UTC, as written). UTC is '' when the text names no zone."""
    for x in (v.get("value"), v.get("DateTime")) if isinstance(v, dict) else (v,):
        s = _clean(x, 60)
        if m := _EPOCH.fullmatch(s):
            try:
                return _utc(datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(milliseconds=int(m.group(1)))), s
            except OverflowError:
                return "", s
        if re.fullmatch(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:?\d\d)", s):
            return _utc(timeutil.parse(s.replace(" ", "T", 1))), s
    return "", s


def _ip(v) -> str:
    from .esxi import _ip as read
    return read(_clean(v, 60))


def _row(source: str, time, kind: str, user, ip, text, vm="", host="", agent="", how="") -> dict:
    kind = _clean(kind, 200).removeprefix("VMware.Vim.").removeprefix("vim.event.")
    what = TYPES.get(kind.lower(), "")
    ts, stated = _time(time)
    text = _clean(text)
    if what == "login" and not ip and (m := _FROM.search(text)):
        ip = m.group(1)
    return {"ts": ts, "stated": stated, "what": what, "type": kind, "user": "" if what == "rejected" else _clean(user, 200), "ip": _ip(ip), "vm": _clean(vm, 200), "at": _clean(host, 200),
            "text": "" if what == "rejected" else text, "how": how, "agent": _clean(agent, 120), "source": source}


def _sso(lines, name: str):
    """Rows of audit_events.log, None for a line that was not understood."""
    for n, line in enumerate(lines, 1):
        if not line.strip():
            continue
        m = _SSO.fullmatch(line)
        try:
            d = json.loads(m.group(2)) if m else None
        except (ValueError, RecursionError):
            d = None
        yield _row(f"{name} line {n}", m.group(1), d.get("type"), d.get("user"), d.get("client"), d.get("description"), how=HOW["log"]) if isinstance(d, dict) and d.get("type") else None


def _export(rows, name: str, label: str):
    """Rows of an event export. The columns are found by their names; without a type an event is not known."""
    for n, r in enumerate(rows, 1):
        if not isinstance(r, dict) or None in r or None in r.values() and label == "row":      # a CSV row with more or fewer fields than the head
            yield None
            continue
        low = {str(k).lower().strip(): v for k, v in r.items() if k}
        got = {k: next((low[c] for c in cols if low.get(c) not in (None, "")), "") for k, cols in _COLUMNS.items()}
        yield _row(f"{name} {label} {n}", got["ts"], got["type"], got["user"], got["ip"], got["text"], got["vm"], got["host"], got["agent"], how=HOW["export"]) if got["type"] and got["ts"] else None


def _own(d: dict, name: str) -> tuple[list[str], list[str], int, bool]:
    """(facts, notes, seconds that its clock was ahead, whether that was measured) of a file that afa/vcapi.py made. Each part may be missing or damaged."""
    def rows(k):
        v = d.get(k)
        return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []

    def some(names, most=20):
        names = sorted({_clean(n, 100) for n in names if n})
        return ", ".join(names[:most]) + (f" and {len(names) - most} more" if len(names) > most else "")
    clock = d.get("clock") if isinstance(d.get("clock"), dict) else {}
    whole = all(type(clock.get(k)) is int for k in ("offset", "tolerance"))
    odd = whole and not (0 <= clock["tolerance"] <= 3600 and abs(clock["offset"]) < 10**9)
    whole = whole and not odd
    ahead = clock["offset"] if whole and abs(clock["offset"]) > clock["tolerance"] else 0
    about = d.get("about") if isinstance(d.get("about"), dict) else {}
    facts, notes = [f"{_clean(about.get('fullName'), 200) or 'vCenter Server'}, read by AFA at {_clean(d.get('collected_at'), 40) or 'a time not recorded'} as {_clean(d.get('account'), 200) or 'an account not named'}. That sign-in is in the events too."], []
    if admins := [p for p in rows("permissions") if str(p.get("role_id")) == "-1"]:
        facts.append(f"The role of an administrator: {some(str(p.get('principal') or '') + (' (a group)' if p.get('group') is True else '') for p in admins)}. Check that each of them should have it. The list holds what this account may see, and global permissions may be missing in it: look at them in the vSphere Client, under Administration.")
    if hosts := rows("hosts"):
        facts.append(f"{len(hosts)} ESXi host(s): " + some(f"{h.get('name') or h.get('id')}{', ' + str(h['runtime.connectionState']) if h.get('runtime.connectionState') not in ('connected', None, '') else ''}{', started ' + _shifted(h['runtime.bootTime'], ahead) if h.get('runtime.bootTime') else ''}" for h in hosts) + ".")
    if machines := rows("machines"):
        off = [m.get("name") for m in machines if m.get("runtime.powerState") == "poweredOff"]
        facts.append(f"{len(machines)} virtual machine(s), {len(off)} of them switched off" + (f": {some(off)}" if off else "") + ".")
    for k, called in (("hosts", "ESXi host"), ("machines", "virtual machine"), ("permissions", "role of anybody")):
        if d.get(k) == []:
            notes.append(f"{name}: vCenter showed this account no {called}. An account that may see everything would have shown them.")
    for x in rows("not_read"):
        notes.append(f"{name}: {_clean(x.get('what'), 40)} could not be read ({_clean(x.get('why'))}). Nothing is said about that.")
    if d.get("cut"):
        notes.append(f"{name} holds the newest {_clean(d['cut'], 12)} events. Older ones of the days that were asked for were not read.")
    if d.get("stopped") is True:
        notes.append(f"{name}: the collection was stopped before its end.")
    notes.append(f"{name}: vCenter's clock was {abs(ahead):,} second(s) {'ahead of' if ahead > 0 else 'behind'} the computer that collected it. All times from this file are corrected by that." if ahead else
                 f"{name}: vCenter's clock agreed with the computer that collected it, to within {clock['tolerance']} seconds." if whole else f"{name}: vCenter's clock was so far off that its times are left as they were written." if odd else f"{name}: vCenter's clock could not be measured.")
    return facts, notes, ahead, whole


def _shifted(v, ahead: int) -> str:
    ts = _time(v)[0]
    return timeutil.shift(ts, -ahead) if ts else "at a time not recorded"


def read(path: Path) -> dict:
    """One file: {"rows", "file", "kind", "notes"}; rows only of the types AFA knows. ValueError when it is none of the two."""
    name = _clean(path.name, 200) or "a file without a name"
    with path.open("rb") as f:
        mark = f.read(2)
    code = "utf-16" if mark in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    with path.open(encoding=code, errors="replace", newline="") as f:
        head = [x for x in (f.readline(1 << 17) for _ in range(50)) if x.strip()]
    if not head:
        raise ValueError(f"{name} is empty")
    skip = head[0].startswith("#TYPE")
    columns = {c.strip(' "\r\n').lower() for c in head[1 if skip and len(head) > 1 else 0].split(",")}
    rows, lines, unread, undated, span, notes = [], 0, 0, 0, ["", ""], []
    facts, ahead, measured = [], 0, False
    with path.open(encoding=code, errors="replace", newline="") as f:
        listed = head[0].lstrip()[:1] in ("[", "{") or bool({"type", "eventtypeid"} & columns)       # first: an event's text can look like a line of the log
        if not listed and any(_SSO.fullmatch(x) for x in head):
            kind, found = "log", _sso(f, name)
        elif head[0].lstrip()[:1] in ("[", "{"):
            kind = "export"
            if path.stat().st_size > MOST:
                raise ValueError(f"{name} is larger than {MOST >> 20} MB, too large to read as JSON. Export it as CSV")
            try:
                data = json.load(f)
            except (ValueError, RecursionError) as exc:
                raise ValueError(f"{name} could not be read as JSON: {type(exc).__name__}") from exc
            if isinstance(data, dict) and str(data.get("afa") or "").startswith("afa vcenter "):
                facts, said, ahead, measured = _own(data, name)
                notes += said
            found = _export(data if isinstance(data, list) else data["value"] if isinstance(data, dict) and isinstance(data.get("value"), list) else [data], name, "event")
        elif {"type", "eventtypeid"} & columns:
            kind = "export"
            if skip:
                f.readline()
            csv.field_size_limit(1 << 24)
            found = _export(csv.DictReader(f), name, "row")
        else:
            raise ValueError(f"{name} is neither an audit_events.log nor an event export with a Type column (the field guide has the command)")
        try:
            for r in found:
                lines += 1
                if not r:
                    unread += 1
                    continue
                if ahead and r["ts"]:
                    r["written"] = r["ts"]              # what another export of the same event would say
                    r["ts"] = timeutil.shift(r["ts"], -ahead)
                if t := r["ts"]:
                    span = [t if not span[0] or timeutil.key(t) < timeutil.key(span[0]) else span[0], t if not span[1] or timeutil.key(t) > timeutil.key(span[1]) else span[1]]
                else:
                    undated += 1
                if r["what"]:
                    rows.append(r)
        except (csv.Error, UnicodeError) as exc:
            notes.append(f"{name}: reading stopped after {lines:,} entries ({type(exc).__name__}). What comes after is not known.")
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    if unread:
        notes.append(f"{name}: {unread:,} of {lines:,} entries were not understood.")
    if undated:
        notes.append(f"{name}: {undated:,} entries give no usable time with a zone. They are shown as written and compared with nothing.")
    if not lines:
        notes.append(f"{name} holds no entry.")
    return {"rows": rows, "kind": kind, "known": lines - unread, "span": span, "file": {"name": name, "sha256": h.hexdigest().upper(), "lines": lines, "used": len(rows)}, "notes": notes, "facts": facts, "measured": measured}


def _cite(e: dict) -> str:
    return f"{e['ts'] or e['stated'] + ' (as written)'} {e['user'] or 'no user named'}: {e['type']}{', ' + e['vm'] if e['vm'] else ''}{', on ' + e['at'] if e['at'] else ''}{': ' + e['text'] if e['text'] else ''} [{e['source']}]"


def _stops(rows: list[dict], name: str) -> list[dict]:
    """Many different machines powered off within an hour, by whom."""
    out, by = [], {}
    for e in rows:
        if e["what"] == "stop" and e["ts"]:
            by.setdefault(e["user"].lower(), []).append((timeutil.parse(e["ts"]).timestamp(), e["vm"] or e["text"] or e["source"], e))
    for es in by.values():
        es.sort(key=lambda x: x[0])
        i = j = 0
        held: Counter = Counter()
        while i < len(es):
            while j < len(es) and es[j][0] <= es[i][0] + NIGHT:
                held[es[j][1]] += 1
                j += 1
            if len(held) >= MANY:
                part = [e for _, _, e in es[i:j]]
                out.append(item("vcenter_stop", "", "lead", part[0]["ts"], f"on {name}, {len(held)} different virtual machines were powered off within an hour, as {part[0]['user'] or 'no user named'}, {part[0]['ts']} to {part[-1]['ts']}",
                                [_cite(e) for e in part[:5]] + ([f"and {len(part) - 5} more"] if len(part) > 5 else []), "A planned shutdown looks the same.", ["whether this was planned maintenance", "the ESXi hosts' own logs for that hour"]))
                i = j
                held.clear()
            else:
                held[es[i][1]] -= 1
                if not held[es[i][1]]:
                    del held[es[i][1]]
                i += 1
    return out


def assess(name: str, rows: list[dict], files: list[dict], notes: list[str], kinds: dict | None = None, span: tuple = ("", ""), lost: bool = False) -> dict:
    from .esxi import _logins
    rows = sorted(rows, key=lambda e: (not e["ts"], timeutil.key(e["ts"])))
    leads = _stops(rows, name)
    for what, (meaning, needs) in MEANS.items():
        if es := [e for e in rows if e["what"] == what]:
            who = sorted({e["user"] for e in es if e["user"]})
            leads.append(item(f"vcenter_{what}", "", "lead", next((e["ts"] for e in es if e["ts"]), ""), f"on {name}, {meaning} ({len(es)} record(s){', by ' + ', '.join(who[:5]) if who else ''}{' and others' if len(who) > 5 else ''})",
                              [_cite(e) for e in es[:5]] + ([f"and {len(es) - 5} more"] if len(es) > 5 else []), needs=[needs]))
    leads.sort(key=lambda x: (not x["ts"], timeutil.key(x["ts"])))
    acts = [e for e in rows if e["what"] not in ("", "login", "rejected")]
    undated = sum(not e["ts"] for e in acts)
    kinds = kinds or {}
    if files and not kinds.get("export"):
        notes = [*notes, "No event export was read, so stopped or removed machines, SSH and most rights are not known. That is not a clean result."]
    if files and not kinds.get("log"):
        notes = [*notes, "No sign-in log (audit_events.log) was read. Sign-ins are known only as far as the events show them."]
    return {"host": name, "names": [], "reach": {"records": tuple(span)} if span[0] else {}, "quiet": f"{len(acts):,} virtual machine(s) were powered off{f', {undated:,} without a usable time' if undated else ''}. That is not enough for a lead." if acts else
            "None of the changes AFA looks for is in what was read" + (", and part of it could not be read." if lost else ".") if kinds.get("export") else "Whether anything was changed is not known: no event export could be read.", "logins": _logins(rows, "login"), "rejected": sorted(({**x, "users": [], "user_count": 0} for x in _logins(rows, "rejected")), key=lambda x: -x["count"]),
            "commands": [{"ts": e["ts"] or e["stated"], "user": e["user"], "text": f"{e['type']} {e['vm']}".strip(), "does": e["text"], "how": e["how"], "source": e["source"]} for e in acts[:KEEP]], "command_count": len(acts),
            "findings": [], "leads": leads, "notes": notes, "files": files}


def load(paths) -> list[dict]:
    """A folder is one vCenter Server; single files given together are one as well."""
    units: list[tuple[str, list[Path], str]] = []
    single = []
    for p in map(Path, paths):
        if p.is_dir():
            units.append((p.name or "vCenter", sorted(f for f in p.rglob("*") if f.is_file() and not f.is_symlink()), str(p)))
        elif p.is_file():
            single.append(p)
        else:
            raise FileNotFoundError(f"not found: {p}")
    if single:
        units.append(("vCenter", single, str(single[0])))
    out = []
    for name, files, at in units:
        rows, used, notes, kinds, spans, lost, had, facts, measured = [], [], [], {}, [], False, set(), [], []
        got = []
        for f in files:
            try:
                got.append(read(f))
            except (ValueError, OSError) as exc:
                notes.append(f"{_clean(exc)}. It was not used.")
                lost = True
        for r in sorted(got, key=lambda r: not r["measured"]):         # of the same event in two files, the one with a measured clock counts
            if r["kind"] == "export":          # the same event in two exports is one event
                key = [(e.pop("written", "") or e["ts"] or e["stated"], e["type"], e["user"], e["ip"], e["vm"], e["text"]) for e in r["rows"]]
                fresh = [e for e, k in zip(r["rows"], key) if k not in had]
                if len(fresh) < len(key):
                    r["notes"].append(f"{r['file']['name']}: {len(key) - len(fresh):,} of its events are in another export too and are counted once.")
                had.update(key)
                r["rows"] = fresh
            lost = lost or r["file"]["lines"] > r["known"]
            rows += r["rows"]
            used.append(r["file"])
            kinds[r["kind"]] = kinds.get(r["kind"], 0) + r["known"]
            spans += [t for t in r["span"] if t]
            notes += r["notes"]
            facts += r["facts"]
            if not r["measured"] and any(x["measured"] for x in got):
                notes.append(f"{r['file']['name']}: its times are as vCenter wrote them. Its clock was measured for the file that AFA collected, and only that one is corrected.")
            measured.append(r["measured"])
        if not used:
            notes.append("No file of this vCenter Server could be read, so nothing is known about it. That is not a clean result.")
        spans.sort(key=timeutil.key)
        out.append({**assess(_clean(name, 100), rows, used, notes, kinds, (spans[0], spans[-1]) if spans else ("", ""), lost), "facts": facts, "clock": {"measured": bool(measured) and all(measured)}, "collection": at})
    return out


def relate(hosts: list[dict], campaign: dict, vpn: dict | None = None) -> list[dict]:
    """Where each login came from, when the case knows the address. It is shown beside the attack path and never becomes part of it."""
    from .esxi import relate as place
    place(hosts, campaign, vpn)
    for r in hosts:
        for x in r["logins"] + r["rejected"]:
            x["from"] = [t.replace("the ESXi host's", "vCenter's") for t in x.get("from") or []]
    return hosts


def summary(hosts: list[dict]) -> dict:
    return {"count": sum(len(h["leads"]) for h in hosts), "hosts": hosts, "limits": LIMITS[1:] if hosts and all((h.get("clock") or {}).get("measured") for h in hosts) else LIMITS}


def lines(h: dict) -> list[str]:
    from .esxi import lines as said
    out = [x.replace("records.log ", "").replace(" for 0 user(s)", "") for x in said(h) if not x.endswith("command(s) were typed or sent")]
    if not h["leads"]:
        out.append(h["quiet"])
    out[1:1] = h.get("facts") or []
    if h["command_count"] > KEEP:
        out.append(f"{h['command_count']:,} changes were read. The first {KEEP:,} are listed; the leads count all of them.")
    return out
