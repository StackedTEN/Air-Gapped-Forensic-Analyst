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

An event is known by its type only, never by its text, which vCenter translates. Everything here is a lead:
an administrator stops servers, opens SSH and gives rights on any patch night. A login never becomes a pivot.
A time without a zone is shown as written and compared with nothing. Rejected logins keep no user name, because
people type passwords there.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from bisect import bisect_right
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import timeutil
from .findings import item

MANY, NIGHT, KEEP, MOST = 5, 3600, 500, 1 << 28          # different machines; seconds; rows kept; bytes read of one file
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
LIMITS = ["vCenter's clock was not measured, so its times can be off by its clock error.",
          "vCenter keeps events for 30 days unless that was changed, and an export holds only the period it was asked for. What is not in it is not shown to be absent.",
          "Snapshots and changed disks show in events only as tasks in vCenter's own language, and are not read here. The ESXi hosts' own logs show removed snapshots.",
          "One sign-in can stand in both files. They are listed apart and not added up."]
_SSO = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:?\d\d)?) +(\{.{2,65000}\})\s*")
_FROM = re.compile(r"[^\s@]{1,256}@([0-9A-Fa-f.:]{3,45}) logged in\b")
_EPOCH = re.compile(r"/Date\((-?\d{1,16})(?:[+-]\d{4})?\)/")
_COLUMNS = {"ts": ("time", "createdtime"), "type": ("type", "eventtypeid", "_typename"), "user": ("username", "user"), "ip": ("ipaddress", "client"), "vm": ("vm",), "host": ("host",), "text": ("fullformattedmessage", "message"), "agent": ("useragent",)}


def _clean(v, most: int = 400) -> str:
    if isinstance(v, dict):
        v = v.get("Name") or v.get("name") or ""
    return "" if v is None else "".join(c if c.isprintable() else " " for c in str(v)[:most]).strip()


def _time(v) -> tuple[str, str]:
    """(UTC, as written). UTC is '' when the text names no zone."""
    s = _clean(v.get("DateTime") or v.get("value") if isinstance(v, dict) else v, 60)
    if m := _EPOCH.fullmatch(s):
        try:
            return (datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(milliseconds=int(m.group(1)))).strftime("%Y-%m-%dT%H:%M:%SZ"), s
        except OverflowError:
            return "", s
    if re.search(r"T\d\d:\d\d.{0,20}(?:Z|[+-]\d\d:?\d\d)$", s) and (d := timeutil.parse(s)):
        return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), s
    return "", s


def _ip(v) -> str:
    from .esxi import _ip as read
    return read(_clean(v, 60))


def _row(source: str, time, kind: str, user, ip, text, vm="", host="", agent="") -> dict | None:
    kind = _clean(kind, 200).removeprefix("VMware.Vim.").removeprefix("vim.event.")
    what = TYPES.get(kind.lower(), "")
    ts, stated = _time(time)
    text = _clean(text)
    if what == "login" and not ip and (m := _FROM.search(text)):
        ip = m.group(1)
    return {"ts": ts, "stated": stated, "what": what, "type": kind, "user": "" if what == "rejected" else _clean(user, 200), "ip": _ip(ip), "vm": _clean(vm, 200), "at": _clean(host, 200),
            "text": "" if what == "rejected" else text, "how": f"vCenter ({'SSO' if kind.lower().startswith('com.vmware.sso') else 'event'})", "agent": _clean(agent, 120), "source": source}


def _sso(text: str, name: str):
    """Rows of audit_events.log, and how many lines were not understood."""
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        m = _SSO.fullmatch(line)
        try:
            d = json.loads(m.group(2)) if m else None
        except (ValueError, RecursionError):
            d = None
        yield _row(f"{name} line {n}", m.group(1), d.get("type"), d.get("user"), d.get("client"), d.get("description")) if isinstance(d, dict) and d.get("type") else None


def _export(text: str, name: str):
    """Rows of an event export. The columns are found by their names; without a type an event is not known."""
    if text.lstrip()[:1] in ("[", "{"):
        data = json.loads(text)
        rows = data if isinstance(data, list) else data["value"] if isinstance(data.get("value"), list) else [data]
        label = "event"
    else:
        lines = text.splitlines()
        rows = list(csv.DictReader(io.StringIO("\n".join(lines[1:] if lines and lines[0].startswith("#TYPE") else lines))))
        label = "row"
    for n, r in enumerate(rows, 1):
        if not isinstance(r, dict):
            yield None
            continue
        low = {str(k).lower().strip(): v for k, v in r.items() if k}
        got = {k: next((low[c] for c in cols if low.get(c) not in (None, "")), "") for k, cols in _COLUMNS.items()}
        yield _row(f"{name} {label} {n}", got["ts"], got["type"], got["user"], got["ip"], got["text"], got["vm"], got["host"], got["agent"]) if got["type"] and got["ts"] else None


def read(path: Path) -> dict:
    """One file: {"rows", "file", "notes"}. ValueError when it is none of the two."""
    raw = path.read_bytes()[:MOST]
    text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", "replace")
    first = next((x for x in text.splitlines()[:50] if x.strip()), "")
    if _SSO.fullmatch(first):
        found = _sso(text, path.name)
    elif first.lstrip()[:1] in ("[", "{") or {"type", "eventtypeid"} & {c.strip(' "').lower() for x in text.splitlines()[:2] for c in x.split(",")}:
        found = _export(text, path.name)
    else:
        raise ValueError(f"{path.name} is neither an audit_events.log nor an event export with a Type column (the field guide has the command)")
    rows, lines, unread = [], 0, 0
    try:
        for r in found:
            lines += 1
            unread += r is None
            if r:
                rows.append(r)
    except (ValueError, KeyError, AttributeError, csv.Error, RecursionError) as exc:
        raise ValueError(f"{path.name} could not be read: {type(exc).__name__}") from exc
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    notes = [f"{path.name}: {unread:,} of {lines:,} entries were not understood."] if unread else []
    notes += [f"{path.name}: only its first {MOST >> 20} MB were read."] if path.stat().st_size > MOST else []
    if undated := sum(not r["ts"] for r in rows):
        notes.append(f"{path.name}: {undated:,} entries give no time zone. They are shown as written and compared with nothing.")
    if not lines:
        notes.append(f"{path.name} is empty.")
    return {"rows": rows, "file": {"name": path.name, "sha256": h.hexdigest().upper(), "lines": lines, "used": sum(bool(r["what"]) for r in rows)}, "notes": notes}


def _cite(e: dict) -> str:
    return f"{e['ts'] or e['stated'] + ' (as written)'} {e['user'] or 'no user named'}: {e['type']}{', ' + e['vm'] if e['vm'] else ''}{', on ' + e['at'] if e['at'] else ''}{': ' + e['text'] if e['text'] else ''} [{e['source']}]"


def _stops(rows: list[dict], name: str) -> list[dict]:
    """Many different machines powered off within an hour, by whom."""
    out, by = [], {}
    for e in rows:
        if e["what"] == "stop" and e["ts"]:
            by.setdefault(e["user"].lower(), []).append((timeutil.parse(e["ts"]).timestamp(), e))
    for es in by.values():
        es.sort(key=lambda x: x[0])
        times, i = [t for t, _ in es], 0
        while i < len(es):
            part = [e for _, e in es[i:bisect_right(times, times[i] + NIGHT)]]
            machines = {e["vm"] or e["text"] or e["source"] for e in part}
            if len(machines) >= MANY:
                out.append(item("vcenter_stop", "", "lead", part[0]["ts"], f"on {name}, {len(machines)} different virtual machines were powered off within an hour, as {part[0]['user'] or 'no user named'}, {part[0]['ts']} to {part[-1]['ts']}",
                                [_cite(e) for e in part[:5]] + ([f"and {len(part) - 5} more"] if len(part) > 5 else []), "A planned shutdown looks the same.", ["whether this was planned maintenance", "the ESXi hosts' own logs for that hour"]))
                i += len(part)
            else:
                i += 1
    return out


def assess(name: str, rows: list[dict], files: list[dict], notes: list[str]) -> dict:
    from .esxi import _logins
    rows = sorted(rows, key=lambda e: (not e["ts"], timeutil.key(e["ts"])))
    leads = _stops(rows, name)
    for what, (meaning, needs) in MEANS.items():
        if es := [e for e in rows if e["what"] == what]:
            who = sorted({e["user"] for e in es if e["user"]})
            leads.append(item(f"vcenter_{what}", "", "lead", next((e["ts"] for e in es if e["ts"]), ""), f"on {name}, {meaning} ({len(es)} record(s){', by ' + ', '.join(who[:5]) if who else ''}{' and others' if len(who) > 5 else ''})",
                              [_cite(e) for e in es[:5]] + ([f"and {len(es) - 5} more"] if len(es) > 5 else []), needs=[needs]))
    leads.sort(key=lambda x: (not x["ts"], timeutil.key(x["ts"])))
    dated = [e["ts"] for e in rows if e["ts"]]
    acts = [e for e in rows if e["what"] not in ("", "login", "rejected")]
    return {"host": name, "names": [], "reach": {"records": (dated[0], dated[-1])} if dated else {}, "logins": _logins(rows, "login"), "rejected": sorted(({**x, "users": [], "user_count": 0} for x in _logins(rows, "rejected")), key=lambda x: -x["count"]),
            "commands": [{"ts": e["ts"] or e["stated"], "user": e["user"], "text": f"{e['type']} {e['vm']}".strip(), "does": e["text"], "how": e["how"], "source": e["source"]} for e in acts[:KEEP]], "command_count": len(acts),
            "findings": [], "leads": leads, "notes": notes, "files": files}


def load(paths) -> list[dict]:
    """A folder is one vCenter Server; single files given together are one as well."""
    units: list[tuple[str, list[Path]]] = []
    single = []
    for p in map(Path, paths):
        if p.is_dir():
            units.append((p.name or "vCenter", sorted(f for f in p.rglob("*") if f.is_file() and not f.is_symlink())))
        elif p.is_file():
            single.append(p)
        else:
            raise FileNotFoundError(f"not found: {p}")
    if single:
        units.append(("vCenter", single))
    out = []
    for name, files in units:
        rows, used, notes = [], [], []
        for f in files:
            try:
                r = read(f)
            except (ValueError, OSError) as exc:
                notes.append(f"{_clean(exc)}. It was not used.")
                continue
            rows += r["rows"]
            used.append(r["file"])
            notes += r["notes"]
        if not used:
            notes.append("No file of this vCenter Server could be read, so nothing is known about it. That is not a clean result.")
        out.append(assess(_clean(name, 100), rows, used, notes))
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
    return {"count": sum(len(h["leads"]) for h in hosts), "hosts": hosts, "limits": LIMITS}


def lines(h: dict) -> list[str]:
    from .esxi import lines as said
    out = [x.replace("records.log ", "").replace(" for 0 user(s)", "") for x in said(h) if not x.endswith("command(s) were typed or sent")]
    if h["files"] and not h["leads"]:
        out.append("none of the changes AFA looks for is in what was read")
    return out
